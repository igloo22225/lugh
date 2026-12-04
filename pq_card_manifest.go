package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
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
	data := append([]byte(cardManifestMagic), byte(q.Serial>>24), byte(q.Serial>>16), byte(q.Serial>>8), byte(q.Serial), flags, byte(count), byte(len(blobs)), byte(len(q.Slots)), byte(len(q.Records)))
	for _, blob := range blobs {
		var descriptor uint16
		if blob.certificate {
			descriptor = cardManifestCertificate | uint16(blob.slot)
		} else {
			descriptor = uint16(len(blob.public))
		}
		data = binary.BigEndian.AppendUint16(data, descriptor)
		digest := sha256.Sum256(blob.public)
		data = append(data, digest[:]...)
	}
	for i, s := range q.Slots {
		e, err := cardManifestSlotEnums(s)
		if err != nil {
			return nil, nil, err
		}
		data = append(data, byte(s.Slot), byte(s.Pair))
		data = append(data, e[:]...)
		data = append(data, byte(len(s.Name)), slotRefs[i])
		data = append(data, s.Name...)
	}
	for i, r := range q.Records {
		data = append(data, r.Slot, recordRefs[i])
	}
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
		shard := append([]byte(cardManifestShardMagic), byte(q.Serial>>24), byte(q.Serial>>16), byte(q.Serial>>8), byte(q.Serial), bank, byte(i))
		shard = binary.BigEndian.AppendUint16(shard, uint16(len(part)))
		sum := sha256.Sum256(part)
		shard = append(shard, sum[:]...)
		shard = append(shard, part...)
		shards = append(shards, shard)
	}
	return data, shards, nil
}

type cardManifestCursor struct{ data []byte }

func (c *cardManifestCursor) take(n int) ([]byte, error) {
	if n > len(c.data) {
		return nil, errors.New("truncated card enrollment manifest")
	}
	p := c.data[:n]
	c.data = c.data[n:]
	return p, nil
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
	header := body[len(cardManifestMagic) : len(cardManifestMagic)+9]
	c := cardManifestCursor{data: body[len(cardManifestMagic)+9:]}
	flags := header[4]
	if binary.BigEndian.Uint32(header[:4]) != serial || flags & ^byte(cardManifestPending|cardManifestBank|cardManifestNativeSigning) != 0 || int(header[5]) > cardManifestMaxShards || int(header[6]) > cardManifestMaxBlobs || int(header[7]) > cardManifestMaxSlots || int(header[8]) > cardManifestMaxSlots {
		return nil, errors.New("invalid card enrollment manifest header")
	}
	m := &cardManifest{pins: enrollmentPins{Version: 1, Serial: serial, Pending: flags&cardManifestPending != 0}, bank: (flags & cardManifestBank) >> 1, shards: int(header[5]), raw: bytes.Clone(data)}
	total := 0
	for range int(header[6]) {
		b, err := c.take(2 + sha256.Size)
		if err != nil {
			return nil, err
		}
		descriptor := binary.BigEndian.Uint16(b[:2])
		var blob cardManifestBlob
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
		copy(blob.digest[:], b[2:])
		m.blobs = append(m.blobs, blob)
	}
	if (total+cardManifestShardPayload-1)/cardManifestShardPayload != m.shards &&
		(total+cardManifestLegacyShardPayload-1)/cardManifestLegacyShardPayload != m.shards {
		return nil, errors.New("invalid card enrollment shard count")
	}
	for range int(header[7]) {
		b, err := c.take(10)
		if err != nil {
			return nil, err
		}
		purpose, err := cardManifestEnumValue(b[2], string(PurposeSignature), string(PurposeEncryption))
		if err != nil {
			return nil, err
		}
		provider, err := cardManifestEnumValue(b[3], "", "legacy", "split", "hardware")
		if err != nil {
			return nil, err
		}
		role, err := cardManifestEnumValue(b[4], "", string(PostQuantumPQ), string(PostQuantumClassical))
		if err != nil {
			return nil, err
		}
		curve, err := cardManifestEnumValue(b[5], "", "p256", "p384")
		if err != nil {
			return nil, err
		}
		algorithm, err := cardManifestEnumValue(b[6], "", KeyAlgoMLDSA87P384)
		if err != nil {
			return nil, err
		}
		if b[7] > 1 || int(b[8]) > cardManifestNameMax || int(b[9]) > len(m.blobs) {
			return nil, errors.New("invalid card enrollment slot encoding")
		}
		name, err := c.take(int(b[8]))
		if err != nil {
			return nil, err
		}
		m.pins.Slots = append(m.pins.Slots, enrollmentSlot{Slot: uint32(b[0]), Pair: uint32(b[1]), Purpose: SlotPurpose(purpose), Provider: provider, Role: PostQuantumRole(role), KEMCurve: curve, SignatureAlgorithm: algorithm, SkipTouch: b[7] == 1, Name: string(name)})
		m.slotRefs = append(m.slotRefs, b[9])
	}
	if slices.ContainsFunc(m.pins.Slots, nativeSigningPin) != (flags&cardManifestNativeSigning != 0) {
		return nil, errors.New("native ML-DSA requires a current on-card enrollment")
	}
	for range int(header[8]) {
		b, err := c.take(2)
		if err != nil {
			return nil, err
		}
		if b[1] == 0 || int(b[1]) > len(m.blobs) {
			return nil, errors.New("invalid card enrollment record reference")
		}
		blob := m.blobs[b[1]-1]
		if blob.certificate && b[0] != blob.slot {
			return nil, errors.New("card enrollment certificate record refers to a different slot")
		}
		m.pins.Records = append(m.pins.Records, enrollmentRecord{Slot: b[0], Certificate: blob.certificate})
		m.recordRefs = append(m.recordRefs, b[1])
	}
	if len(c.data) != 0 {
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
	b := data[len(cardManifestShardMagic):]
	length := int(binary.BigEndian.Uint16(b[6:8]))
	if binary.BigEndian.Uint32(b[:4]) != serial || b[4] != bank || int(b[5]) != index || length == 0 || length != len(data)-cardManifestShardHeader {
		return nil, errors.New("invalid card enrollment public object header")
	}
	payload := data[cardManifestShardHeader:]
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], b[8:8+sha256.Size]) {
		return nil, errors.New("card enrollment public object digest mismatch")
	}
	return payload, nil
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
