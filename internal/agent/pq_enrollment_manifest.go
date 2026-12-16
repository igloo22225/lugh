package agent

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"
)

// The manifest and its two public-data banks are disjoint from the 5fa1xx
// seed objects. Publication writes and verifies the inactive bank before
// switching the manifest to it.
const (
	cardManifestObject        = uint32(0x5fa200)
	cardManifestBank0         = uint32(0x5fa201)
	cardManifestBank1         = uint32(0x5fa241)
	cardManifestObjectMax     = 3052
	cardManifestNameMax       = 40
	cardManifestPublicMax     = 2900
	cardManifestMaxSlots      = 25
	cardManifestMaxBlobs      = 50
	cardManifestMaxShards     = 50
	cardManifestMagic         = "lugh.local/lugh/enrollment/v1/manifest\x00"
	cardManifestShardMagic    = "lugh.local/lugh/enrollment/v1/public\x00"
	cardManifestPending       = byte(1)
	cardManifestBank          = byte(2)
	cardManifestNativeSigning = byte(4)
	cardManifestExternal      = byte(8)
	cardManifestCertificate   = uint16(0x8000)
)

// Yubico documents approximately 3052 bytes of custom-object contents.
// https://docs.yubico.com/yesdk/users-manual/application-piv/piv-objects.html
// https://docs.yubico.com/yesdk/users-manual/application-piv/cert-size.html
const cardManifestShardHeader = len(cardManifestShardMagic) + 4 + 1 + 1 + 2 + sha256.Size
const cardManifestShardPayload = cardManifestObjectMax - cardManifestShardHeader

// Blob descriptors retain the v1 uint16 length and digest. The high bit
// instead marks a certificate reference, whose low byte is the physical slot;
// its digest still covers the complete canonical SSH public key.
type cardManifestBlob struct {
	length      int
	slot        byte
	certificate bool
	digest      [sha256.Size]byte
}

type cardManifest struct {
	pins       enrollmentPins
	bank       byte
	shards     int
	blobs      []cardManifestBlob
	slotRefs   []byte
	recordRefs []byte
	raw        []byte
}

func cardManifestShardTag(bank byte, index int) uint32 {
	base := cardManifestBank0
	if bank == 1 {
		base = cardManifestBank1
	}
	return base + uint32(index)
}

func cardManifestOtherBank(bank byte) byte {
	return 1 - bank
}

// Small enums keep the manifest bounded even for a full card.
func cardManifestEnum(value string, choices ...string) (byte, error) {
	for i, choice := range choices {
		if value == choice {
			return byte(i), nil
		}
	}
	return 0, fmt.Errorf("unsupported enrollment value %q", value)
}

func cardManifestEnumValue(value byte, choices ...string) (string, error) {
	if int(value) >= len(choices) {
		return "", errors.New("invalid enrollment enum")
	}
	return choices[value], nil
}

func cardManifestSlotEnums(s enrollmentSlot) ([6]byte, error) {
	var values [6]byte
	var err error
	values[0], err = cardManifestEnum(string(s.Purpose), string(PurposeSignature), string(PurposeEncryption))
	if err != nil {
		return values, err
	}
	values[1], err = cardManifestEnum(s.Provider, "", "legacy", "split", "hardware")
	if err != nil {
		return values, err
	}
	values[2], err = cardManifestEnum(string(s.Role), "", string(PostQuantumPQ), string(PostQuantumClassical))
	if err != nil {
		return values, err
	}
	switch s.KEMCurve {
	case "":
		values[3] = 0
	case "p384":
		values[3] = 2 // Value 1 was used by the removed P-256 suite.
	default:
		return values, fmt.Errorf("unsupported enrollment value %q", s.KEMCurve)
	}
	values[4], err = cardManifestEnum(s.SignatureAlgorithm, "", pqwire.KeyAlgoMLDSA87P384, ssh.KeyAlgoECDSA384)
	if err != nil {
		return values, err
	}
	if s.SkipTouch {
		values[5] = 1
	}
	return values, nil
}

// normalizeCardManifestPins preserves the public bytes while applying the same
// slot and algorithm normalization used by the runtime's enrollment parser.
func normalizeCardManifestPins(p *enrollmentPins) (*enrollmentPins, error) {
	if p == nil || p.Version != 1 || p.Serial == 0 ||
		len(p.Slots)+len(p.NativeReplacements)+len(p.PendingClassical)+len(p.ExternalReplacements) > cardManifestMaxSlots || len(p.Records) > cardManifestMaxSlots {
		return nil, errors.New("invalid card enrollment metadata")
	}
	q := &enrollmentPins{Version: p.Version, Serial: p.Serial, Pending: p.Pending}
	q.Slots = append(q.Slots, p.Slots...)
	q.Records = append(q.Records, p.Records...)
	q.NativeReplacements = append(q.NativeReplacements, p.NativeReplacements...)
	if len(q.NativeReplacements) != 0 && !q.Pending {
		return nil, errors.New("native replacements require a pending enrollment")
	}
	q.PendingClassical = append(q.PendingClassical, p.PendingClassical...)
	if len(q.PendingClassical) != 0 && !q.Pending {
		return nil, errors.New("classical replacements require a pending enrollment")
	}
	q.ExternalReplacements = append(q.ExternalReplacements, p.ExternalReplacements...)
	if len(q.ExternalReplacements) != 0 && !q.Pending {
		return nil, errors.New("external replacements require a pending enrollment")
	}
	var slots []slotConfig
	if len(q.Slots) == 0 {
		if !q.Pending {
			return nil, errors.New("empty card enrollment")
		}
	} else {
		var err error
		slots, err = q.configs()
		if err != nil {
			return nil, err
		}
	}
	for _, replacement := range q.NativeReplacements {
		classical, pq := replacement.configs()
		if classical.Slot.Key == 0 || pq.Slot.Key == 0 || len(pq.Name) > cardManifestNameMax ||
			!pq.validSignatureProfile(pq.SignatureAlgorithm) ||
			!validPQPINPolicy(replacement.PINPolicy) || !validPQTouchPolicy(replacement.TouchPolicy) {
			return nil, errors.New("invalid pending native pair")
		}
		slots = append(slots, classical, pq)
	}
	classicalStart := len(slots)
	for _, r := range q.PendingClassical {
		sc := r.config()
		if sc.Slot.Key == 0 || len(r.Name) > cardManifestNameMax ||
			!validPQPINPolicy(r.PINPolicy) || !validPQTouchPolicy(r.TouchPolicy) {
			return nil, errors.New("invalid pending classical slot")
		}
		slots = append(slots, sc)
	}
	for i, r := range q.ExternalReplacements {
		conflicts := slots
		if r.CertificateOnly {
			conflicts = slots[:classicalStart]
		}
		slot, ok := lookupSlotID(uint32(r.Slot))
		if !ok || r.Binding == ([sha256.Size]byte{}) ||
			slices.ContainsFunc(q.ExternalReplacements[:i], func(old externalHybridReplacement) bool { return old.Slot == r.Slot }) ||
			slices.ContainsFunc(conflicts, func(sc slotConfig) bool { return sc.Slot == slot }) ||
			slices.ContainsFunc(q.Records, func(old enrollmentRecord) bool { return old.Slot == r.Slot }) {
			return nil, errors.New("invalid pending external hybrid replacement")
		}
	}
	if err := checkSetupLayout(slots); err != nil {
		return nil, err
	}
	for i, sc := range slots[:len(q.Slots)] {
		s := &q.Slots[i]
		s.Slot, s.Pair = sc.Slot.Key, sc.PairedSlot.Key
		s.KEMCurve, s.SignatureAlgorithm = sc.KEMCurve, sc.SignatureAlgorithm
		if len(s.Name) > cardManifestNameMax {
			return nil, errors.New("enrollment slot or socket name exceeds card manifest limits")
		}
		if _, err := cardManifestSlotEnums(*s); err != nil {
			return nil, err
		}
	}
	return q, nil
}

// Complete pins must have a matching public record for every split slot.
// Other valid records can be dormant and must remain available for recovery.
func validateCardManifestPins(p *enrollmentPins) error {
	var slots []slotConfig
	if len(p.Slots) != 0 {
		var err error
		slots, err = p.configs()
		if err != nil {
			return err
		}
	}
	if len(p.Records) > 0 {
		f := &pqIndex{Serial: p.Serial}
		for _, r := range p.Records {
			if len(r.Public) == 0 || len(r.Public) > cardManifestPublicMax {
				return errors.New("invalid card enrollment record length")
			}
			if _, ok := lookupSlotID(uint32(r.Slot)); !ok {
				return errors.New("invalid card enrollment record slot")
			}
			f.Keys = append(f.Keys, pqRecord{Slot: r.Slot, Pub: r.Public})
		}
		if err := validatePQIndex(f); err != nil {
			return fmt.Errorf("invalid public enrollment records: %w", err)
		}
	}
	used := make([]bool, len(p.Records))
	for i, sc := range slots {
		pub := p.Slots[i].Public
		if sc.componentOnly() {
			if len(pub) != 0 {
				return errors.New("component slot contains an enrollment public key")
			}
			continue
		}
		if len(pub) == 0 || len(pub) > cardManifestPublicMax {
			return errors.New("invalid card enrollment public key length")
		}
		if !sc.isSplit() {
			continue
		}
		wantSlot := byte(sc.Slot.Key)
		found := false
		for j, r := range p.Records {
			if r.Slot == wantSlot && bytes.Equal(r.Public, pub) {
				if used[j] {
					return errors.New("duplicate split enrollment record reference")
				}
				f := &pqIndex{Serial: p.Serial, Keys: []pqRecord{{Slot: r.Slot, Pub: r.Public}}}
				if _, err := sc.pqRecord(f); err != nil {
					return err
				}
				used[j], found = true, true
				break
			}
		}
		if !found {
			return errors.New("split enrollment is missing its public record")
		}
	}
	return nil
}

func cardManifestSamePins(a, b *enrollmentPins) bool {
	if a == nil || b == nil || a.Version != b.Version || a.Serial != b.Serial || a.Pending != b.Pending ||
		len(a.Slots) != len(b.Slots) || len(a.Records) != len(b.Records) ||
		!slices.Equal(a.NativeReplacements, b.NativeReplacements) || !slices.Equal(a.PendingClassical, b.PendingClassical) ||
		!slices.Equal(a.ExternalReplacements, b.ExternalReplacements) {
		return false
	}
	for i := range a.Slots {
		if !a.Slots[i].sameMetadata(b.Slots[i]) || !bytes.Equal(a.Slots[i].Public, b.Slots[i].Public) {
			return false
		}
	}
	for i := range a.Records {
		if a.Records[i].Slot != b.Records[i].Slot || !bytes.Equal(a.Records[i].Public, b.Records[i].Public) {
			return false
		}
	}
	return true
}

func cardManifestEncode(p *enrollmentPins, bank byte) ([]byte, [][]byte, error) {
	if bank > 1 {
		return nil, nil, errors.New("invalid enrollment bank")
	}
	q, err := normalizeCardManifestPins(p)
	if err != nil {
		return nil, nil, err
	}
	if err := validateCardManifestPins(q); err != nil {
		return nil, nil, err
	}
	type blobKey struct {
		public string
		slot   byte
	}
	type encodedBlob struct {
		public []byte
		slot   byte
	}
	var blobs []encodedBlob
	refs := make(map[blobKey]byte)
	ref := func(public []byte, slot byte) byte {
		if len(public) == 0 {
			return 0
		}
		key := blobKey{public: string(public), slot: slot}
		if index := refs[key]; index != 0 {
			return index
		}
		blobs = append(blobs, encodedBlob{public: public, slot: slot})
		index := byte(len(blobs))
		refs[key] = index
		return index
	}
	slotRefs := make([]byte, len(q.Slots))
	for i, s := range q.Slots {
		var slot byte
		if s.Provider == "split" {
			slot = byte(s.Slot)
		}
		slotRefs[i] = ref(s.Public, slot)
	}
	recordRefs := make([]byte, len(q.Records))
	for i, r := range q.Records {
		recordRefs[i] = ref(r.Public, r.Slot)
	}
	var public []byte
	for _, blob := range blobs {
		if blob.slot == 0 {
			public = append(public, blob.public...)
		}
	}
	count := (len(public) + cardManifestShardPayload - 1) / cardManifestShardPayload
	flags := bank << 1
	if q.Pending {
		flags |= cardManifestPending
	}
	if slices.ContainsFunc(q.Slots, nativeSigningPin) {
		flags |= cardManifestNativeSigning
	}
	if len(q.ExternalReplacements) != 0 {
		flags |= cardManifestExternal
	}
	b := cryptobyte.NewBuilder(nil)
	b.AddBytes([]byte(cardManifestMagic))
	b.AddUint32(q.Serial)
	b.AddUint8(flags)
	b.AddUint8(byte(count))
	b.AddUint8(byte(len(blobs)))
	b.AddUint8(byte(len(q.Slots) + len(q.NativeReplacements) + len(q.PendingClassical)))
	b.AddUint8(byte(len(q.Records)))
	for _, blob := range blobs {
		var descriptor uint16
		if blob.slot != 0 {
			descriptor = cardManifestCertificate | uint16(blob.slot)
		} else {
			descriptor = uint16(len(blob.public))
		}
		b.AddUint16(descriptor)
		digest := sha256.Sum256(blob.public)
		b.AddBytes(digest[:])
	}
	addSlot := func(s enrollmentSlot, ref byte) error {
		e, err := cardManifestSlotEnums(s)
		if err != nil {
			return err
		}
		b.AddUint8(byte(s.Slot))
		b.AddUint8(byte(s.Pair))
		b.AddBytes(e[:])
		b.AddUint8(byte(len(s.Name)))
		b.AddUint8(ref)
		b.AddBytes([]byte(s.Name))
		return nil
	}
	for i, s := range q.Slots {
		if err := addSlot(s, slotRefs[i]); err != nil {
			return nil, nil, err
		}
	}
	// In a pending manifest, a native PQ slot with no public reference
	// reserves both slots for regeneration. The paired slot is implicit.
	for _, replacement := range q.NativeReplacements {
		_, pq := replacement.configs()
		if err := addSlot(pinSlot(pq, nil), 0); err != nil {
			return nil, nil, err
		}
		b.AddUint8(byte(replacement.PINPolicy))
		b.AddUint8(byte(replacement.TouchPolicy))
	}
	// A pending classical slot with no public reference reserves its slot
	// and key policies until publication completes.
	for _, replacement := range q.PendingClassical {
		if err := addSlot(pinSlot(replacement.config(), nil), 0); err != nil {
			return nil, nil, err
		}
		b.AddUint8(byte(replacement.PINPolicy))
		b.AddUint8(byte(replacement.TouchPolicy))
	}
	for i, r := range q.Records {
		b.AddUint8(r.Slot)
		b.AddUint8(recordRefs[i])
	}
	// Pending external authorizations outlive their certificates, so store
	// their old key bindings inline rather than as certificate references.
	if len(q.ExternalReplacements) != 0 {
		b.AddUint8(byte(len(q.ExternalReplacements)))
		for _, r := range q.ExternalReplacements {
			slot := r.Slot
			if r.CertificateOnly {
				slot &^= 0x80 // Physical slots here all have the high bit set.
			}
			b.AddUint8(slot)
			b.AddBytes(r.Binding[:])
		}
	}
	data := b.BytesOrPanic()
	digest := sha256.Sum256(data)
	data = append(data, digest[:]...)
	if len(data) > cardManifestObjectMax {
		return nil, nil, errors.New("card enrollment manifest exceeds object size")
	}
	shards := make([][]byte, 0, count)
	for i := range count {
		start, end := i*cardManifestShardPayload, (i+1)*cardManifestShardPayload
		if end > len(public) {
			end = len(public)
		}
		part := public[start:end]
		shard := cryptobyte.NewBuilder(nil)
		shard.AddBytes([]byte(cardManifestShardMagic))
		shard.AddUint32(q.Serial)
		shard.AddUint8(bank)
		shard.AddUint8(byte(i))
		shard.AddUint16(uint16(len(part)))
		sum := sha256.Sum256(part)
		shard.AddBytes(sum[:])
		shard.AddBytes(part)
		shards = append(shards, shard.BytesOrPanic())
	}
	return data, shards, nil
}

// readCardManifestUint8s reads one byte into each of out, in order.
func readCardManifestUint8s(s *cryptobyte.String, out ...*uint8) bool {
	for _, v := range out {
		if !s.ReadUint8(v) {
			return false
		}
	}
	return true
}

func parseCardManifest(data []byte, serial uint32) (*cardManifest, error) {
	min := len(cardManifestMagic) + 9 + sha256.Size
	if serial == 0 || len(data) < min || len(data) > cardManifestObjectMax || !bytes.HasPrefix(data, []byte(cardManifestMagic)) {
		return nil, errors.New("foreign or malformed card enrollment manifest")
	}
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], data[len(body):]) {
		return nil, errors.New("card enrollment manifest digest mismatch")
	}
	s := cryptobyte.String(body[len(cardManifestMagic):])
	var storedSerial uint32
	var flags, shards, blobs, slots, records uint8
	if !s.ReadUint32(&storedSerial) || !readCardManifestUint8s(&s, &flags, &shards, &blobs, &slots, &records) {
		return nil, errors.New("invalid card enrollment manifest header")
	}
	if storedSerial != serial || flags & ^byte(cardManifestPending|cardManifestBank|cardManifestNativeSigning|cardManifestExternal) != 0 ||
		shards > cardManifestMaxShards || blobs > cardManifestMaxBlobs || slots > cardManifestMaxSlots || records > cardManifestMaxSlots {
		return nil, errors.New("invalid card enrollment manifest header")
	}
	errTruncated := errors.New("truncated card enrollment manifest")
	m := &cardManifest{pins: enrollmentPins{Version: 1, Serial: serial, Pending: flags&cardManifestPending != 0}, bank: (flags & cardManifestBank) >> 1, shards: int(shards), raw: bytes.Clone(data)}
	total := 0
	for range blobs {
		var descriptor uint16
		var blob cardManifestBlob
		if !s.ReadUint16(&descriptor) || !s.CopyBytes(blob.digest[:]) {
			return nil, errTruncated
		}
		if descriptor&cardManifestCertificate != 0 {
			blob.slot = byte(descriptor)
			blob.certificate = true
			if descriptor&0x7f00 != 0 || blob.slot == 0 {
				return nil, errors.New("invalid card enrollment certificate reference")
			}
			if _, ok := lookupSlotID(uint32(blob.slot)); !ok {
				return nil, errors.New("invalid card enrollment certificate slot")
			}
		} else {
			blob.length = int(descriptor)
			if blob.length == 0 || blob.length > cardManifestPublicMax {
				return nil, errors.New("invalid card enrollment blob length")
			}
			total += blob.length
		}
		m.blobs = append(m.blobs, blob)
	}
	if (total+cardManifestShardPayload-1)/cardManifestShardPayload != m.shards {
		return nil, errors.New("invalid card enrollment shard count")
	}
	for range slots {
		var slot, pair, purposeID, providerID, roleID, curveID, algorithmID, skipTouch, nameLength, ref uint8
		if !readCardManifestUint8s(&s, &slot, &pair, &purposeID, &providerID, &roleID, &curveID, &algorithmID, &skipTouch, &nameLength, &ref) {
			return nil, errTruncated
		}
		purpose, err := cardManifestEnumValue(purposeID, string(PurposeSignature), string(PurposeEncryption))
		if err != nil {
			return nil, err
		}
		provider, err := cardManifestEnumValue(providerID, "", "legacy", "split", "hardware")
		if err != nil {
			return nil, err
		}
		role, err := cardManifestEnumValue(roleID, "", string(PostQuantumPQ), string(PostQuantumClassical))
		if err != nil {
			return nil, err
		}
		var curve string
		switch curveID {
		case 0:
		case 2:
			curve = "p384"
		default:
			return nil, errors.New("invalid enrollment enum")
		}
		algorithm, err := cardManifestEnumValue(algorithmID, "", pqwire.KeyAlgoMLDSA87P384, ssh.KeyAlgoECDSA384)
		if err != nil {
			return nil, err
		}
		if skipTouch > 1 || nameLength > cardManifestNameMax || int(ref) > len(m.blobs) {
			return nil, errors.New("invalid card enrollment slot encoding")
		}
		var name []byte
		if !s.ReadBytes(&name, int(nameLength)) {
			return nil, errTruncated
		}
		if m.pins.Pending && ref == 0 && provider == "hardware" && role == string(PostQuantumPQ) {
			var pin, touch uint8
			if !readCardManifestUint8s(&s, &pin, &touch) {
				return nil, errTruncated
			}
			m.pins.NativeReplacements = append(m.pins.NativeReplacements, nativeReplacement{
				PQ: slot, Classical: pair, Name: string(name), Purpose: SlotPurpose(purpose),
				KEMCurve: curve, SignatureAlgorithm: algorithm, SkipTouch: skipTouch == 1,
				PINPolicy: piv.PINPolicy(pin), TouchPolicy: piv.TouchPolicy(touch),
			})
			continue
		}
		if m.pins.Pending && ref == 0 && provider == "legacy" && purpose == string(PurposeSignature) &&
			algorithm == ssh.KeyAlgoECDSA384 && pair == 0 && role == "" {
			var pin, touch uint8
			if !readCardManifestUint8s(&s, &pin, &touch) {
				return nil, errTruncated
			}
			m.pins.PendingClassical = append(m.pins.PendingClassical, classicalReplacement{
				Slot: slot, Name: string(name), SkipTouch: skipTouch == 1,
				PINPolicy: piv.PINPolicy(pin), TouchPolicy: piv.TouchPolicy(touch),
			})
			continue
		}
		m.pins.Slots = append(m.pins.Slots, enrollmentSlot{Slot: uint32(slot), Pair: uint32(pair), Purpose: SlotPurpose(purpose), Provider: provider, Role: PostQuantumRole(role), KEMCurve: curve, SignatureAlgorithm: algorithm, SkipTouch: skipTouch == 1, Name: string(name)})
		m.slotRefs = append(m.slotRefs, ref)
	}
	if slices.ContainsFunc(m.pins.Slots, nativeSigningPin) != (flags&cardManifestNativeSigning != 0) {
		return nil, errors.New("native ML-DSA requires a current on-card enrollment")
	}
	for range records {
		var slot, ref uint8
		if !readCardManifestUint8s(&s, &slot, &ref) {
			return nil, errTruncated
		}
		if ref == 0 || int(ref) > len(m.blobs) {
			return nil, errors.New("invalid card enrollment record reference")
		}
		blob := m.blobs[ref-1]
		if !blob.certificate || slot != blob.slot {
			return nil, errors.New("card enrollment record requires a certificate reference for its slot")
		}
		m.pins.Records = append(m.pins.Records, enrollmentRecord{Slot: slot})
		m.recordRefs = append(m.recordRefs, ref)
	}
	if flags&cardManifestExternal != 0 {
		var count uint8
		if !m.pins.Pending || !s.ReadUint8(&count) || count == 0 || int(slots)+int(count) > cardManifestMaxSlots {
			return nil, errors.New("invalid pending external hybrid replacement count")
		}
		for range count {
			var r externalHybridReplacement
			if !s.ReadUint8(&r.Slot) || !s.CopyBytes(r.Binding[:]) {
				return nil, errTruncated
			}
			if r.Slot&0x80 == 0 {
				r.Slot |= 0x80
				r.CertificateOnly = true
			}
			m.pins.ExternalReplacements = append(m.pins.ExternalReplacements, r)
		}
	}
	if !s.Empty() {
		return nil, errors.New("trailing card enrollment manifest data")
	}
	for i, ref := range m.slotRefs {
		slot := m.pins.Slots[i]
		if slot.Provider == "split" && (ref == 0 || !m.blobs[ref-1].certificate) {
			return nil, errors.New("split enrollment slot requires a certificate reference")
		}
		if ref == 0 || !m.blobs[ref-1].certificate {
			continue
		}
		blob := m.blobs[ref-1]
		// The record and slot share one canonical certificate reference.
		if slot.Provider != "split" || slot.Slot != uint32(blob.slot) {
			return nil, errors.New("card enrollment certificate slot reference does not match its slot")
		}
		matched := false
		for j, recordRef := range m.recordRefs {
			if recordRef == ref && m.pins.Records[j].Slot == blob.slot {
				matched = true
				break
			}
		}
		if !matched {
			return nil, errors.New("card enrollment certificate slot has no matching record")
		}
	}
	for i, record := range m.pins.Records {
		for j, slot := range m.pins.Slots {
			if slot.Provider == "split" && slot.Slot == uint32(record.Slot) && m.slotRefs[j] != m.recordRefs[i] {
				return nil, errors.New("card enrollment split slot and certificate record differ")
			}
		}
	}
	return m, nil
}

func parseCardManifestShard(data []byte, serial uint32, bank byte, index int) ([]byte, error) {
	if len(data) < cardManifestShardHeader || len(data) > cardManifestObjectMax || !bytes.HasPrefix(data, []byte(cardManifestShardMagic)) {
		return nil, errors.New("foreign or malformed card enrollment public object")
	}
	s := cryptobyte.String(data[len(cardManifestShardMagic):])
	var storedSerial uint32
	var storedBank, storedIndex uint8
	var length uint16
	var digest []byte
	if !s.ReadUint32(&storedSerial) || !readCardManifestUint8s(&s, &storedBank, &storedIndex) ||
		!s.ReadUint16(&length) || !s.ReadBytes(&digest, sha256.Size) {
		return nil, errors.New("invalid card enrollment public object header")
	}
	// s now holds only the payload.
	if storedSerial != serial || storedBank != bank || int(storedIndex) != index || length == 0 || int(length) != len(s) {
		return nil, errors.New("invalid card enrollment public object header")
	}
	sum := sha256.Sum256(s)
	if !bytes.Equal(sum[:], digest) {
		return nil, errors.New("card enrollment public object digest mismatch")
	}
	return []byte(s), nil
}

// A missing referenced certificate is corruption, not an absent enrollment.
// In particular, do not propagate ErrNotFound to callers that probe for a root.
func cardManifestCertificatePublic(card pqObjectReader, slotID byte, digest [sha256.Size]byte) ([]byte, error) {
	reader, ok := card.(interface {
		Certificate(piv.Slot) (*x509.Certificate, error)
	})
	if !ok {
		return nil, errors.New("card enrollment requires a certificate reader")
	}
	slot, ok := lookupSlotID(uint32(slotID))
	if !ok || slotID == 0 {
		return nil, errors.New("invalid card enrollment certificate slot")
	}
	record, err := readHybridRecord(reader, slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, fmt.Errorf("%w: referenced card enrollment certificate for slot %02x is missing", errInconsistentEnrollment, slotID)
	}
	if err != nil {
		return nil, fmt.Errorf("reading card enrollment certificate for slot %02x: %w", slotID, err)
	}
	if sha256.Sum256(record.Pub) != digest {
		return nil, errors.New("card enrollment public key digest mismatch")
	}
	return record.Pub, nil
}

func readCardManifest(card pqObjectReader, serial uint32, allowPending bool) (*cardManifest, error) {
	data, err := card.ReadObject(cardManifestObject)
	if err != nil {
		return nil, fmt.Errorf("reading card enrollment manifest: %w", err)
	}
	m, err := parseCardManifest(data, serial)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errInconsistentEnrollment, err)
	}
	return resolveCardManifest(card, m, allowPending)
}

func resolveCardManifest(card pqObjectReader, m *cardManifest, allowPending bool) (*cardManifest, error) {
	serial := m.pins.Serial
	if m.pins.Pending && !allowPending {
		return nil, fmt.Errorf("YubiKey %d: %w", serial, errPendingEnrollment)
	}
	var payload []byte
	for i := range m.shards {
		data, err := card.ReadObject(cardManifestShardTag(m.bank, i))
		if errors.Is(err, piv.ErrNotFound) {
			return nil, fmt.Errorf("%w: referenced card enrollment public object %d is missing", errInconsistentEnrollment, i)
		}
		if err != nil {
			return nil, fmt.Errorf("reading card enrollment public object %d: %w", i, err)
		}
		part, err := parseCardManifestShard(data, serial, m.bank, i)
		if err != nil {
			return nil, fmt.Errorf("%w: public object %d: %v", errInconsistentEnrollment, i, err)
		}
		if i+1 < m.shards && len(part) != cardManifestShardPayload {
			return nil, errors.New("invalid card enrollment public shard size")
		}
		payload = append(payload, part...)
	}
	blobs := make([][]byte, len(m.blobs))
	for i, blob := range m.blobs {
		if blob.certificate {
			var err error
			blobs[i], err = cardManifestCertificatePublic(card, blob.slot, blob.digest)
			if err != nil {
				if m.pins.Pending {
					return nil, fmt.Errorf("interrupted enrollment changed a saved certificate; inspect the card before retrying: %w", err)
				}
				return nil, err
			}
		} else {
			if blob.length > len(payload) {
				return nil, errors.New("truncated card enrollment public data")
			}
			blobs[i], payload = payload[:blob.length], payload[blob.length:]
			if sha256.Sum256(blobs[i]) != blob.digest {
				return nil, errors.New("card enrollment public key digest mismatch")
			}
		}
	}
	if len(payload) != 0 {
		return nil, errors.New("trailing card enrollment public data")
	}
	used := make([]bool, len(blobs))
	for i, ref := range m.slotRefs {
		if ref != 0 {
			m.pins.Slots[i].Public = bytes.Clone(blobs[ref-1])
			used[ref-1] = true
		}
	}
	for i, ref := range m.recordRefs {
		m.pins.Records[i].Public = bytes.Clone(blobs[ref-1])
		used[ref-1] = true
	}
	for _, ok := range used {
		if !ok {
			return nil, errors.New("unreferenced card enrollment public blob")
		}
	}
	q, err := normalizeCardManifestPins(&m.pins)
	if err != nil {
		return nil, err
	}
	if err := validateCardManifestPins(q); err != nil {
		return nil, err
	}
	m.pins = *q
	return m, nil
}

var errInconsistentEnrollment = errors.New("inconsistent on-card enrollment")

func readEnrollmentPins(yk runtimeToken, serial uint32) (*enrollmentPins, error) {
	pins, err := readEnrollmentPinsForSetup(yk, serial, false)
	if errors.Is(err, errPendingEnrollment) || errors.Is(err, errInconsistentEnrollment) {
		err = setupRecoveryHint(yk, err)
	}
	return pins, err
}

func readEnrollmentPinsForSetup(yk runtimeToken, serial uint32, allowPending bool) (*enrollmentPins, error) {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return nil, errCardPQObjectReadRequired
	}
	m, err := readCardManifest(card, serial, allowPending)
	if err != nil {
		return nil, err
	}
	return &m.pins, nil
}

func checkCardManifestBank(card pqObjectReader, serial uint32, bank byte, count int) error {
	for i := range count {
		data, err := card.ReadObject(cardManifestShardTag(bank, i))
		if errors.Is(err, piv.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking card enrollment public object %d: %w", i, err)
		}
		if _, err := parseCardManifestShard(data, serial, bank, i); err != nil {
			return fmt.Errorf("refusing to overwrite card enrollment public object %d: %w", i, err)
		}
	}
	return nil
}

func preflightEnrollmentPins(yk runtimeToken, serial uint32, slots []slotConfig, old *enrollmentPins) error {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return errCardPQObjectReadRequired
	}
	if serial == 0 || len(slots) == 0 || len(slots) > cardManifestMaxSlots {
		return errors.New("invalid card enrollment layout")
	}
	candidate := &enrollmentPins{Version: 1, Serial: serial}
	for _, sc := range slots {
		candidate.Slots = append(candidate.Slots, pinSlot(sc, nil))
	}
	candidate, err := normalizeCardManifestPins(candidate)
	if err != nil {
		return err
	}
	normalized, err := candidate.configs()
	if err != nil {
		return err
	}
	blobCount, shardBlobs, recordCount, nameBytes := 0, 0, 0, 0
	for i, sc := range normalized {
		nameBytes += len(candidate.Slots[i].Name)
		if !sc.componentOnly() {
			blobCount++
			if !sc.isSplit() {
				shardBlobs++
			}
		}
		if sc.isSplit() {
			recordCount++
		}
	}
	// Existing certificate references can remain dormant.
	if old != nil {
		blobCount += len(old.Records)
		recordCount += len(old.Records)
	}
	if recordCount > cardManifestMaxSlots {
		recordCount = cardManifestMaxSlots
	}
	if blobCount > cardManifestMaxBlobs {
		return errors.New("too many card enrollment public blobs")
	}
	manifestMax := len(cardManifestMagic) + 9 + sha256.Size + blobCount*(2+sha256.Size) + len(slots)*10 + nameBytes + recordCount*2
	count := (shardBlobs*cardManifestPublicMax + cardManifestShardPayload - 1) / cardManifestShardPayload
	if manifestMax > cardManifestObjectMax || count > cardManifestMaxShards {
		return errors.New("card enrollment layout exceeds object limits")
	}
	current, err := readCardManifest(card, serial, true)
	if errors.Is(err, piv.ErrNotFound) {
		if old != nil {
			return errors.New("card enrollment disappeared during setup")
		}
		current = nil
	} else if err != nil {
		return err
	} else {
		if old == nil {
			return errors.New("unexpected existing card enrollment")
		}
		expected, err := normalizeCardManifestPins(old)
		if err != nil {
			return err
		}
		if !cardManifestSamePins(expected, &current.pins) {
			return errors.New("card enrollment changed during setup")
		}
	}
	bank := byte(1)
	if current != nil {
		bank = cardManifestOtherBank(current.bank)
	}
	return checkCardManifestBank(card, serial, bank, count)
}

func writeCardManifestObject(card pqObjectCard, mgmt []byte, tag uint32, data []byte) error {
	if len(data) > cardManifestObjectMax {
		return fmt.Errorf("card enrollment object %#x contents are %d bytes; maximum is %d", tag, len(data), cardManifestObjectMax)
	}
	if err := card.WriteObject(mgmt, tag, data); err != nil {
		return fmt.Errorf("writing card enrollment object %#x (%d bytes): %w", tag, len(data), err)
	}
	got, err := card.ReadObject(tag)
	if err != nil {
		return fmt.Errorf("reading back card enrollment object %#x: %w", tag, err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("card enrollment object %#x read-back mismatch", tag)
	}
	return nil
}

func writeEnrollmentPins(card pqObjectCard, mgmt []byte, p *enrollmentPins, replace bool) error {
	if card == nil || p == nil || p.Version != 1 || p.Serial == 0 {
		return errors.New("invalid card enrollment write")
	}
	current, err := readCardManifest(card, p.Serial, true)
	if errors.Is(err, piv.ErrNotFound) {
		current = nil
	} else if err != nil {
		return err
	}
	if current != nil && !replace {
		return errors.New("card enrollment already exists")
	}
	if p.Pending {
		if current == nil {
			return publishEnrollmentPins(card, mgmt, p, 0)
		}
		// Keep the active bank when the pending marker retains all pins.
		expected, err := normalizeCardManifestPins(p)
		if err != nil {
			return err
		}
		currentPins := current.pins
		currentPins.Pending = true
		if cardManifestSamePins(expected, &currentPins) {
			data := bytes.Clone(current.raw)
			data[len(cardManifestMagic)+4] |= cardManifestPending
			sum := sha256.Sum256(data[:len(data)-sha256.Size])
			copy(data[len(data)-sha256.Size:], sum[:])
			return writeCardManifestObject(card, mgmt, cardManifestObject, data)
		}
	}
	bank := byte(1)
	if current != nil {
		bank = cardManifestOtherBank(current.bank)
	}
	return publishEnrollmentPins(card, mgmt, p, bank)
}

func publishEnrollmentPins(card pqObjectCard, mgmt []byte, p *enrollmentPins, bank byte) error {
	data, shards, err := cardManifestEncode(p, bank)
	if err != nil {
		return err
	}
	if err := checkManifestCertificates(card, p); err != nil {
		return err
	}
	if err := checkCardManifestBank(card, p.Serial, bank, len(shards)); err != nil {
		return err
	}
	return writeManifestAndShards(card, mgmt, p, bank, data, shards)
}

// Publish the root last. A nil shard is an exact match already on the card.
func writeManifestAndShards(card pqObjectCard, mgmt []byte, p *enrollmentPins, bank byte, data []byte, shards [][]byte) error {
	for i, shard := range shards {
		if shard == nil {
			continue
		}
		if err := writeCardManifestObject(card, mgmt, cardManifestShardTag(bank, i), shard); err != nil {
			return err
		}
	}
	if err := writeCardManifestObject(card, mgmt, cardManifestObject, data); err != nil {
		return err
	}
	return verifyPublishedEnrollment(card, p)
}

// Recovery may find the public shards from an earlier attempt. Prefer a
// complete matching bank; never replace an existing PIV object.
func selectRecoveredEnrollmentBank(card pqObjectReader, p *enrollmentPins) (byte, []byte, [][]byte, error) {
	if _, err := card.ReadObject(cardManifestObject); err == nil {
		return 0, nil, nil, errors.New("card enrollment already exists")
	} else if !errors.Is(err, piv.ErrNotFound) {
		return 0, nil, nil, fmt.Errorf("checking card enrollment manifest: %w", err)
	}
	if err := checkManifestCertificates(card, p); err != nil {
		return 0, nil, nil, err
	}
	var fallbackBank byte
	var fallbackData []byte
	var fallbackShards [][]byte
	var found bool
banks:
	for _, bank := range [...]byte{1, 0} {
		data, shards, err := cardManifestEncode(p, bank)
		if err != nil {
			return 0, nil, nil, err
		}
		complete := true
		for i, shard := range shards {
			got, err := card.ReadObject(cardManifestShardTag(bank, i))
			if errors.Is(err, piv.ErrNotFound) {
				complete = false
				continue
			} else if err != nil {
				return 0, nil, nil, fmt.Errorf("checking card enrollment public object %d: %w", i, err)
			} else if !bytes.Equal(got, shard) {
				continue banks
			}
			shards[i] = nil
		}
		if complete {
			return bank, data, shards, nil
		}
		if !found {
			fallbackBank, fallbackData, fallbackShards = bank, data, shards
			found = true
		}
	}
	if found {
		return fallbackBank, fallbackData, fallbackShards, nil
	}
	return 0, nil, nil, errors.New("neither enrollment public bank can be recovered without overwriting an existing PIV object")
}

func preflightRecoveredEnrollmentPins(card pqObjectReader, p *enrollmentPins) error {
	_, _, _, err := selectRecoveredEnrollmentBank(card, p)
	return err
}

func createRecoveredEnrollmentPins(card pqObjectCard, mgmt []byte, p *enrollmentPins) error {
	bank, data, shards, err := selectRecoveredEnrollmentBank(card, p)
	if err != nil {
		return err
	}
	return writeManifestAndShards(card, mgmt, p, bank, data, shards)
}

func checkManifestCertificates(card pqObjectReader, p *enrollmentPins) error {
	// Verify candidate references before publishing pins to a missing or
	// changed certificate.
	for _, record := range p.Records {
		if _, err := cardManifestCertificatePublic(card, record.Slot, sha256.Sum256(record.Public)); err != nil {
			return err
		}
	}
	return nil
}

func verifyPublishedEnrollment(card pqObjectReader, p *enrollmentPins) error {
	published, err := readCardManifest(card, p.Serial, p.Pending)
	if err != nil {
		return fmt.Errorf("reading published card enrollment: %w", err)
	}
	expected, err := normalizeCardManifestPins(p)
	if err != nil {
		return err
	}
	if !cardManifestSamePins(expected, &published.pins) {
		return errors.New("published card enrollment mismatch")
	}
	return nil
}
