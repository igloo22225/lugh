package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/term"
)

// The hardware private-key slots are a separate allocation from this pool.
// https://docs.yubico.com/yesdk/users-manual/application-piv/cert-size.html
const pivStorageCapacity = 51200

type pivStorageToken interface {
	Version() piv.Version
	Serial() (uint32, error)
	KeyInfo(piv.Slot) (piv.KeyInfo, error)
}

type pivStorageSlot struct {
	name               string
	key                bool
	cert, data, public int
}

type pivStorageReport struct {
	version    piv.Version
	slots      [256]pivStorageSlot
	enrollment int // Root, inactive banks, and public bytes not attributed to a slot.
	other      int
	protected  int
	unreadable []uint32
	warnings   []string
}

func runPIVStorage() error {
	yk, err := openYK()
	if err != nil {
		return err
	}
	err = printPIVStorage(os.Stdout, yk, func() error {
		protectPQMemory()
		fmt.Fprint(os.Stderr, "PIV PIN: ")
		pin, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		defer clear(pin)
		if err != nil {
			return fmt.Errorf("reading PIV PIN: %w", err)
		}
		return yk.VerifyPIN(string(pin))
	})
	return errors.Join(err, yk.Close())
}

func collectPIVStorage(yk pivStorageToken, verifyPIN func() error) (*pivStorageReport, error) {
	v := yk.Version()
	if v.Major == 0 || v.Major >= 6 {
		return nil, fmt.Errorf("PIV storage reporting requires known firmware below 6; card reports %d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	card, ok := yk.(pqObjectReader)
	if !ok {
		return nil, errors.New("PIV storage reporting requires PIV object support; rebuild with make")
	}
	r := &pivStorageReport{version: v}
	var unlock func() error
	read := func(tag uint32) ([]byte, error) {
		data, err := card.ReadObject(tag)
		if unlock != nil && cardPQPINRequired(err) {
			clear(data)
			if err := unlock(); err != nil {
				return nil, fmt.Errorf("unlocking PIV storage: %w", err)
			}
			unlock = nil
			data, err = card.ReadObject(tag)
		}
		if err == nil {
			return data, nil
		}
		clear(data)
		switch {
		case errors.Is(err, piv.ErrNotFound):
			return nil, nil
		case cardPQPINRequired(err), metadataCommandUnsupported(err):
			r.unreadable = append(r.unreadable, tag)
			return nil, nil
		default:
			return nil, fmt.Errorf("reading storage object %#06x: %w", tag, err)
		}
	}
	slots := pivIdentitySlots()
	for _, slot := range slots {
		entry := &r.slots[slot.Key]
		data, err := read(slot.Object)
		if err != nil {
			return nil, err
		}
		// Count the stored certificate object rather than parsed certificate DER:
		// the card may store a compressed certificate and extra TLV fields.
		entry.cert = len(data)
		clear(data)
		if supportsKeyInfo(yk) {
			info, err := yk.KeyInfo(slot)
			switch {
			case err == nil:
				entry.key = info.PublicKey != nil
			case errors.Is(err, piv.ErrNotFound), metadataCommandUnsupported(err):
			default:
				return nil, fmt.Errorf("reading storage slot %s: %w", slot, err)
			}
		}
	}
	// All C2SP application-data IDs, including data from other applications.
	// The slot byte is the association even when no certificate is present.
	var associated [256]bool
	for _, slot := range slots {
		associated[slot.Key] = true
	}
	for id := range 256 {
		data, err := read(cardPQDataBase | uint32(id))
		if err != nil {
			return nil, err
		}
		if associated[id] || id == 0 && bytesHaveAgentSlotlessEntry(data) {
			r.slots[id].data = len(data)
		} else {
			r.other += len(data)
		}
		clear(data)
	}
	// Other public standard and vendor-defined three-byte objects.
	// https://docs.yubico.com/yesdk/users-manual/application-piv/piv-objects.html
	for _, tag := range []uint32{
		0x5fc102, 0x5fc106, 0x5fc107, 0x5fc10c, 0x5fc122, 0x5fc123,
		0x5fff00, 0x5fff01, 0x5fff10, 0x5fff11, 0x5fff12, 0x5fff13, 0x5fff14, 0x5fff15,
	} {
		data, err := read(tag)
		if err != nil {
			return nil, err
		}
		r.other += len(data)
		clear(data)
	}
	root, err := read(cardManifestObject)
	if err != nil {
		return nil, err
	}
	r.enrollment = len(root)
	var manifest *cardManifest
	if len(root) != 0 {
		serial, err := yk.Serial()
		if err != nil {
			return nil, fmt.Errorf("reading YubiKey serial: %w", err)
		}
		manifest, err = parseCardManifest(root, serial)
		if err != nil {
			r.warnings = append(r.warnings, "Enrollment manifest not recognized; its objects are counted as shared storage.")
		} else if manifest.pins.Pending {
			r.warnings = append(r.warnings, "Enrollment is pending; labels and public bytes describe the saved layout.")
		}
	}
	var active [][]byte
	if manifest != nil {
		active = make([][]byte, manifest.shards)
	}
	for bank := range byte(2) {
		for i := range cardManifestMaxShards {
			data, err := read(cardManifestShardTag(bank, i))
			if err != nil {
				return nil, err
			}
			r.enrollment += len(data)
			if manifest != nil && bank == manifest.bank && i < manifest.shards {
				active[i] = data
			}
		}
	}
	if manifest != nil {
		for _, slot := range manifest.pins.Slots {
			if slot.Name != "" {
				r.slots[slot.Slot].name = slot.Name
			}
		}
		if !r.attributePublic(manifest, active) {
			r.warnings = append(r.warnings, "Active public data could not be attributed to individual keys; measured bytes are counted as shared.")
		}
	}
	// Serial() can reselect PIV on older cards and clear PIN authorization.
	// Verify, if needed, only after all other card metadata has been read.
	unlock = verifyPIN
	for _, tag := range []uint32{0x5fc103, 0x5fc108, 0x5fc109, cardPQIrisObject} {
		data, err := read(tag)
		if err != nil {
			return nil, err
		}
		r.protected += len(data)
		clear(data)
	}
	return r, nil
}

func bytesHaveAgentSlotlessEntry(data []byte) bool {
	obj, err := parseCardPQObject(0, data)
	return err == nil && obj.owned >= 0
}

// Count each verified inline public blob once. A blob with multiple owners,
// the root, shard headers, and inactive or leftover shards remain shared.
func (r *pivStorageReport) attributePublic(m *cardManifest, active [][]byte) bool {
	if len(active) == 0 {
		return true
	}
	for i, data := range active {
		part, err := parseCardManifestShard(data, m.pins.Serial, m.bank, i)
		if err != nil {
			return false
		}
		active[i] = part
	}
	var sizes [256]int
	var owners [cardManifestMaxBlobs + 1]int // Slot + 1; zero is unset, -1 is ambiguous.
	add := func(ref, slot byte) {
		if ref == 0 {
			return
		}
		owner := int(slot) + 1
		if owners[ref] == 0 {
			owners[ref] = owner
		} else if owners[ref] != owner {
			owners[ref] = -1
		}
	}
	for i, ref := range m.slotRefs {
		add(ref, byte(m.pins.Slots[i].Slot))
	}
	for i, ref := range m.recordRefs {
		add(ref, m.pins.Records[i].Slot)
	}
	hash := sha256.New()
	var digest [sha256.Size]byte
	for i, blob := range m.blobs {
		if blob.certificate {
			continue
		}
		hash.Reset()
		for left := blob.length; left > 0; {
			if len(active) == 0 {
				return false
			}
			part := active[0]
			n := min(left, len(part))
			hash.Write(part[:n])
			left -= n
			if n == len(part) {
				active = active[1:]
			} else {
				active[0] = part[n:]
			}
		}
		hash.Sum(digest[:0])
		if digest != blob.digest {
			return false
		}
		if owner := owners[i+1]; owner > 0 {
			sizes[owner-1] += blob.length
		}
	}
	if len(active) != 0 {
		return false
	}
	for id, n := range sizes {
		r.slots[id].public = n
		r.enrollment -= n
	}
	return true
}

func printPIVStorage(out io.Writer, yk pivStorageToken, verifyPIN func() error) error {
	r, err := collectPIVStorage(yk, verifyPIN)
	if err != nil {
		return err
	}
	var report strings.Builder
	v := r.version
	fmt.Fprintf(&report, "PIV storage (firmware %d.%d.%d; bytes of stored object contents)\n", v.Major, v.Minor, v.Patch)
	table := tabwriter.NewWriter(&report, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "SLOT\tIDENTITY\tCERTIFICATE\tSLOT DATA\tPUBLIC SHARD DATA\tTOTAL")
	var keys int
	row := func(id uint32, slot, label string) {
		s := r.slots[id]
		n := s.cert + s.data + s.public
		if !s.key && n == 0 {
			return
		}
		if s.name != "" {
			label += " / " + strconv.QuoteToGraphic(s.name)
		}
		if !s.key && id != 0 {
			label += " (key not verified)"
		}
		keys += n
		fmt.Fprintf(table, "%s\t%s\t%d\t%d\t%d\t%d\n", slot, label, s.cert, s.data, s.public, n)
	}
	for _, slot := range pivIdentitySlots() {
		label := slotName(slot)
		if slot.Key >= 0x82 && slot.Key <= 0x95 {
			label = "Retired"
		}
		row(slot.Key, fmt.Sprintf("%02x", slot.Key), label)
	}
	row(0, "—", "Slotless software PQ")
	table.Flush()
	fmt.Fprintf(&report, "\nPer-key data: %d bytes\nShared enrollment objects: %d bytes\nOther scanned PIV objects: %d bytes\n", keys, r.enrollment, r.other)
	if r.protected != 0 {
		fmt.Fprintf(&report, "Protected PIV objects read: %d bytes\n", r.protected)
	}
	fmt.Fprintf(&report, "Measured PIV data: %d bytes (lower bound)\n", keys+r.enrollment+r.other+r.protected)
	if v.Major == 4 || v.Major == 5 {
		fmt.Fprintf(&report, "Nominal PIV data capacity: %d bytes\n", pivStorageCapacity)
	}
	if len(r.unreadable) != 0 {
		fmt.Fprint(&report, "Unreadable objects not counted:")
		for _, tag := range r.unreadable {
			fmt.Fprintf(&report, " %#06x", tag)
		}
		fmt.Fprintln(&report)
	}
	for _, warning := range r.warnings {
		fmt.Fprintln(&report, warning)
	}
	if !supportsKeyInfo(yk) {
		fmt.Fprintln(&report, "Firmware lacks slot metadata; keys without readable data may not be listed.")
	}
	fmt.Fprintln(&report, "Hardware private keys use none of the shared PIV data byte budget. The number of key slots is a separate limit.")
	fmt.Fprintln(&report, "Unscanned objects and card overhead are excluded; exact free space is unknown.")
	_, err = io.WriteString(out, report.String())
	return err
}
