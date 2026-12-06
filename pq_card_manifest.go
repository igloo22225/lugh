package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/cryptobyte"
)

// The manifest and its two public-data banks are disjoint from the 5fa1xx
// seed objects. A pending manifest retains the active bank; publication writes
// and verifies the inactive bank before switching the manifest to it.
const (
	cardManifestObject        = uint32(0x5fa200)
	cardManifestBank0         = uint32(0x5fa201)
	cardManifestBank1         = uint32(0x5fa241)
	cardManifestObjectMax     = 3052
	cardManifestReadMax       = 3072
	cardManifestNameMax       = 40
	cardManifestPublicMax     = 2900
	cardManifestMaxSlots      = 25
	cardManifestMaxBlobs      = 50
	cardManifestMaxShards     = 50
	cardManifestMagic         = "filippo.io/yubikey-agent/enrollment/v1/manifest\x00"
	cardManifestShardMagic    = "filippo.io/yubikey-agent/enrollment/v1/public\x00"
	cardManifestPending       = byte(1)
	cardManifestBank          = byte(2)
	cardManifestNativeSigning = byte(4)
	cardManifestCertificate   = uint16(0x8000)
)

// Yubico documents approximately 3052 bytes of custom-object contents; 3072
// is the APDU buffer size, not the content limit. Keep the old read bound for
// objects published by earlier versions.
// https://docs.yubico.com/yesdk/users-manual/application-piv/piv-objects.html
// https://docs.yubico.com/yesdk/users-manual/application-piv/cert-size.html
const cardManifestShardHeader = len(cardManifestShardMagic) + 4 + 1 + 1 + 2 + sha256.Size
const cardManifestShardPayload = cardManifestObjectMax - cardManifestShardHeader
const cardManifestLegacyShardPayload = cardManifestReadMax - cardManifestShardHeader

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
	values[3], err = cardManifestEnum(s.KEMCurve, "", "p256", "p384")
	if err != nil {
		return values, err
	}
	values[4], err = cardManifestEnum(s.SignatureAlgorithm, "", KeyAlgoMLDSA87P384)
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
	if p == nil || p.Version != 1 || p.Serial == 0 || len(p.Slots) > cardManifestMaxSlots || len(p.Records) > cardManifestMaxSlots {
		return nil, errors.New("invalid card enrollment metadata")
	}
	q := &enrollmentPins{Version: p.Version, Serial: p.Serial, Pending: p.Pending}
	q.Slots = append(q.Slots, p.Slots...)
	q.Records = append(q.Records, p.Records...)
	if len(q.Slots) == 0 {
		if !q.Pending || len(q.Records) != 0 {
			return nil, errors.New("empty card enrollment")
		}
		return q, nil
	}
	slots, err := q.configs()
	if err != nil {
		return nil, err
	}
	if err := checkSetupLayout(slots); err != nil {
		return nil, err
	}
	for i, sc := range slots {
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
	if len(p.Slots) == 0 {
		return nil
	}
	slots, err := p.configs()
	if err != nil {
		return err
	}
	if len(p.Records) > 0 {
		f := &pqIndex{Serial: p.Serial}
		for _, r := range p.Records {
			if len(r.Public) == 0 || len(r.Public) > cardManifestPublicMax {
				return errors.New("invalid card enrollment record length")
			}
			if r.Certificate && r.Slot == 0 {
				return errors.New("certificate-backed enrollment record requires a physical slot")
			}
			if r.Slot != 0 {
				if _, ok := lookupSlot(fmt.Sprintf("%x", r.Slot)); !ok {
					return errors.New("invalid card enrollment record slot")
				}
			}
			f.Keys = append(f.Keys, pqRecord{Slot: r.Slot, Pub: r.Public, Certificate: r.Certificate})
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
		if sc.isPureSoftwareKEM() {
			wantSlot = 0
		}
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
	if a == nil || b == nil || a.Version != b.Version || a.Serial != b.Serial || a.Pending != b.Pending || len(a.Slots) != len(b.Slots) || len(a.Records) != len(b.Records) {
		return false
	}
	for i := range a.Slots {
		x, y := a.Slots[i], b.Slots[i]
		if x.Slot != y.Slot || x.Name != y.Name || x.Purpose != y.Purpose ||
			x.Provider != y.Provider || x.Role != y.Role || x.Pair != y.Pair ||
			x.KEMCurve != y.KEMCurve || x.SignatureAlgorithm != y.SignatureAlgorithm ||
			x.SkipTouch != y.SkipTouch || !bytes.Equal(x.Public, y.Public) {
			return false
		}
	}
	for i := range a.Records {
		if a.Records[i].Slot != b.Records[i].Slot || a.Records[i].Certificate != b.Records[i].Certificate || !bytes.Equal(a.Records[i].Public, b.Records[i].Public) {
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
		public      string
		slot        byte
		certificate bool
	}
	type encodedBlob struct {
		public      []byte
		slot        byte
		certificate bool
	}
	var blobs []encodedBlob
	refs := make(map[blobKey]byte)
	ref := func(public []byte, slot byte, certificate bool) byte {
		if len(public) == 0 {
			return 0
		}
		key := blobKey{public: string(public), slot: slot, certificate: certificate}
		if index := refs[key]; index != 0 {
			return index
		}
		blobs = append(blobs, encodedBlob{public: public, slot: slot, certificate: certificate})
		index := byte(len(blobs))
		refs[key] = index
		return index
	}
	slotRefs := make([]byte, len(q.Slots))
	for i, s := range q.Slots {
		var certificate bool
		if s.Provider == "split" {
			for _, r := range q.Records {
				if r.Certificate && uint32(r.Slot) == s.Slot && bytes.Equal(r.Public, s.Public) {
					certificate = true
					break
				}
			}
		}
		var slot byte
		if certificate {
			slot = byte(s.Slot)
		}
		slotRefs[i] = ref(s.Public, slot, certificate)
	}
	recordRefs := make([]byte, len(q.Records))
	for i, r := range q.Records {
		var slot byte
		if r.Certificate {
			slot = r.Slot
		}
		recordRefs[i] = ref(r.Public, slot, r.Certificate)
	}
	var public []byte
	for _, blob := range blobs {
		if !blob.certificate {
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
	b := cryptobyte.NewBuilder(nil)
	b.AddBytes([]byte(cardManifestMagic))
	b.AddUint32(q.Serial)
	b.AddUint8(flags)
	b.AddUint8(byte(count))
	b.AddUint8(byte(len(blobs)))
	b.AddUint8(byte(len(q.Slots)))
	b.AddUint8(byte(len(q.Records)))
	for _, blob := range blobs {
		var descriptor uint16
		if blob.certificate {
			descriptor = cardManifestCertificate | uint16(blob.slot)
		} else {
			descriptor = uint16(len(blob.public))
		}
		b.AddUint16(descriptor)
		digest := sha256.Sum256(blob.public)
		b.AddBytes(digest[:])
	}
	for i, s := range q.Slots {
		e, err := cardManifestSlotEnums(s)
		if err != nil {
			return nil, nil, err
		}
		b.AddUint8(byte(s.Slot))
		b.AddUint8(byte(s.Pair))
		b.AddBytes(e[:])
		b.AddUint8(byte(len(s.Name)))
		b.AddUint8(slotRefs[i])
		b.AddBytes([]byte(s.Name))
	}
	for i, r := range q.Records {
		b.AddUint8(r.Slot)
		b.AddUint8(recordRefs[i])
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
	if serial == 0 || len(data) < min || len(data) > cardManifestReadMax || !bytes.HasPrefix(data, []byte(cardManifestMagic)) {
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
	if storedSerial != serial || flags & ^byte(cardManifestPending|cardManifestBank|cardManifestNativeSigning) != 0 ||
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
			if _, ok := lookupSlot(fmt.Sprintf("%x", blob.slot)); !ok {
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
	if (total+cardManifestShardPayload-1)/cardManifestShardPayload != m.shards &&
		(total+cardManifestLegacyShardPayload-1)/cardManifestLegacyShardPayload != m.shards {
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
		curve, err := cardManifestEnumValue(curveID, "", "p256", "p384")
		if err != nil {
			return nil, err
		}
		algorithm, err := cardManifestEnumValue(algorithmID, "", KeyAlgoMLDSA87P384)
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
		if blob.certificate && slot != blob.slot {
			return nil, errors.New("card enrollment certificate record refers to a different slot")
		}
		m.pins.Records = append(m.pins.Records, enrollmentRecord{Slot: slot, Certificate: blob.certificate})
		m.recordRefs = append(m.recordRefs, ref)
	}
	if !s.Empty() {
		return nil, errors.New("trailing card enrollment manifest data")
	}
	for i, ref := range m.slotRefs {
		if ref == 0 || !m.blobs[ref-1].certificate {
			continue
		}
		blob := m.blobs[ref-1]
		slot := m.pins.Slots[i]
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
		if !record.Certificate {
			continue
		}
		for j, slot := range m.pins.Slots {
			if slot.Provider == "split" && slot.Slot == uint32(record.Slot) && m.slotRefs[j] != m.recordRefs[i] {
				return nil, errors.New("card enrollment split slot and certificate record differ")
			}
		}
	}
	return m, nil
}

func parseCardManifestShard(data []byte, serial uint32, bank byte, index int) ([]byte, error) {
	if len(data) < cardManifestShardHeader || len(data) > cardManifestReadMax || !bytes.HasPrefix(data, []byte(cardManifestShardMagic)) {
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
	slot, ok := lookupSlot(fmt.Sprintf("%x", slotID))
	if !ok || slotID == 0 {
		return nil, errors.New("invalid card enrollment certificate slot")
	}
	record, err := readHybridRecord(reader, slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, fmt.Errorf("referenced card enrollment certificate for slot %02x is missing", slotID)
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
		return nil, err
	}
	if m.pins.Pending && !allowPending {
		return nil, fmt.Errorf("YubiKey %d: %w", serial, errPendingEnrollment)
	}
	var payload []byte
	var shardPayload int
	for i := range m.shards {
		data, err := card.ReadObject(cardManifestShardTag(m.bank, i))
		if errors.Is(err, piv.ErrNotFound) {
			return nil, fmt.Errorf("referenced card enrollment public object %d is missing", i)
		}
		if err != nil {
			return nil, fmt.Errorf("reading card enrollment public object %d: %w", i, err)
		}
		part, err := parseCardManifestShard(data, serial, m.bank, i)
		if err != nil {
			return nil, fmt.Errorf("public object %d: %w", i, err)
		}
		if m.shards > 1 {
			if i == 0 {
				// The first full shard identifies the layout actually written.
				shardPayload = len(part)
				if shardPayload != cardManifestShardPayload && shardPayload != cardManifestLegacyShardPayload {
					return nil, errors.New("invalid card enrollment public shard size")
				}
			}
			if (i+1 < m.shards && len(part) != shardPayload) || len(part) > shardPayload {
				return nil, errors.New("invalid card enrollment public shard size")
			}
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

func readEnrollmentPins(yk runtimeToken, serial uint32) (*enrollmentPins, error) {
	return readEnrollmentPinsForSetup(yk, serial, false)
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
			if !sc.isSplit() || sc.isPureSoftwareKEM() {
				shardBlobs++
			} else if old != nil && old.Pending {
				// An interrupted legacy setup may recover an unpinned raw
				// record; a known record is counted below instead.
				known := false
				for _, record := range old.Records {
					if record.Slot == byte(sc.Slot.Key) {
						known = true
						break
					}
				}
				if !known {
					shardBlobs++
				}
			}
		}
		if sc.isSplit() {
			recordCount++
		}
	}
	// Existing records can remain dormant. Physical split records generated
	// by current setup use certificate references; legacy records still need
	// shard capacity. Count possible dormant blobs before changing a PIV key.
	if old != nil {
		blobCount += len(old.Records)
		recordCount += len(old.Records)
		for _, record := range old.Records {
			if !record.Certificate {
				shardBlobs++
			}
		}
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
		bank = current.bank ^ 1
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
			marker := &enrollmentPins{Version: 1, Serial: p.Serial, Pending: true}
			data, _, err := cardManifestEncode(marker, 0)
			if err != nil {
				return err
			}
			return writeCardManifestObject(card, mgmt, cardManifestObject, data)
		}
		// A pending transition changes only the marker, never the active data.
		data := bytes.Clone(current.raw)
		data[len(cardManifestMagic)+4] |= cardManifestPending
		sum := sha256.Sum256(data[:len(data)-sha256.Size])
		copy(data[len(data)-sha256.Size:], sum[:])
		return writeCardManifestObject(card, mgmt, cardManifestObject, data)
	}
	bank := byte(1)
	if current != nil {
		bank = current.bank ^ 1
	}
	return publishEnrollmentPins(card, mgmt, p, bank)
}

// An approved replacement can invalidate the old certificate references.
// Require the exact pending marker written before mutation, not the old
// certificates, and still validate every candidate reference at publication.
func publishReplacementPins(card pqObjectCard, mgmt []byte, p *enrollmentPins, pendingRoot []byte) error {
	current, err := card.ReadObject(cardManifestObject)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, pendingRoot) {
		return errors.New("pending enrollment changed during replacement")
	}
	m, err := parseCardManifest(current, p.Serial)
	if err != nil {
		return err
	}
	if !m.pins.Pending {
		return errors.New("replacement has no pending enrollment")
	}
	return publishEnrollmentPins(card, mgmt, p, m.bank^1)
}

func publishEnrollmentPins(card pqObjectCard, mgmt []byte, p *enrollmentPins, bank byte) error {
	data, shards, err := cardManifestEncode(p, bank)
	if err != nil {
		return err
	}
	// Verify the candidate references before changing either bank or the root.
	// Otherwise a missing or changed certificate could publish broken pins.
	for _, record := range p.Records {
		if record.Certificate {
			if _, err := cardManifestCertificatePublic(card, record.Slot, sha256.Sum256(record.Public)); err != nil {
				return err
			}
		}
	}
	if err := checkCardManifestBank(card, p.Serial, bank, len(shards)); err != nil {
		return err
	}
	for i, shard := range shards {
		if err := writeCardManifestObject(card, mgmt, cardManifestShardTag(bank, i), shard); err != nil {
			return err
		}
	}
	if err := writeCardManifestObject(card, mgmt, cardManifestObject, data); err != nil {
		return err
	}
	published, err := readCardManifest(card, p.Serial, false)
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
