package agent

import (
	"bytes"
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
	return runPIVStorageWithClient(nil, os.Stdout, os.Stderr, nil)
}

// runPIVStorageWithClient reports PIV storage; nil arguments use PC/SC and the terminal.
func runPIVStorageWithClient(client *piv.Client, out, errOut io.Writer, readPIN func() ([]byte, error)) error {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	// Only the real terminal path hardens process memory; injected PIN readers
	// (tests) must not deny debugger attach or alter core-dump limits.
	hardenMemory := readPIN == nil
	if hardenMemory {
		readPIN = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }
	} else {
		// Copy injected PINs so clearing ours never mutates the caller's buffer.
		injected := readPIN
		readPIN = func() ([]byte, error) {
			pin, err := injected()
			if err != nil {
				return nil, err
			}
			return bytes.Clone(pin), nil
		}
	}
	yk, err := openYKWithClient(client)
	if err != nil {
		return err
	}
	err = printPIVStorage(out, yk, func() error {
		if hardenMemory {
			protectPQMemory()
		}
		fmt.Fprint(errOut, msgPIVStoragePINPrompt)
		pin, err := readPIN()
		fmt.Fprintln(errOut)
		defer clear(pin)
		if err != nil {
			return fmt.Errorf(msgPIVStorageReadPIN, err)
		}
		return yk.VerifyPIN(string(pin))
	})
	return errors.Join(err, yk.Close())
}

// verifyPIN is a callback so PIN prompts wait for protected reads and tests can stub them.
func collectPIVStorage(yk pivStorageToken, verifyPIN func() error) (*pivStorageReport, error) {
	v := yk.Version()
	if v.Major == 0 || v.Major >= 6 {
		return nil, fmt.Errorf(msgPIVStorageFirmwareRequired, v.Major, v.Minor, v.Patch)
	}
	card, ok := yk.(pqObjectReader)
	if !ok {
		return nil, errors.New(msgPIVStorageObjectSupportRequired)
	}
	r := &pivStorageReport{version: v}
	read := func(tag uint32) ([]byte, error) {
		data, err := card.ReadObject(tag)
		if err == nil {
			return data, nil
		}
		clear(data)
		if errors.Is(err, piv.ErrNotFound) {
			return nil, nil
		}
		status, _ := apduStatus(err)
		switch status {
		case apduStatusPINRequired, apduStatusConditionsNotSatisfied, apduStatusFunctionNotSupported, apduStatusInstructionNotSupported:
			r.unreadable = append(r.unreadable, tag)
			return nil, nil
		default:
			return nil, fmt.Errorf(msgPIVStorageReadObject, tag, err)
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
				return nil, fmt.Errorf(msgPIVStorageReadSlot, slot, err)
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
		data, err := read(cardPQDataTag(byte(id)))
		if err != nil {
			return nil, err
		}
		if associated[id] {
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
	if needsSetupObjectStaging(v) {
		order, err := read(setupOrderObject)
		if err != nil {
			return nil, err
		}
		r.enrollment += len(order)
	}
	var manifest *cardManifest
	if len(root) != 0 {
		serial, err := yk.Serial()
		if err != nil {
			return nil, fmt.Errorf(msgPIVStorageReadSerial, err)
		}
		manifest, err = parseCardManifest(root, serial)
		if err != nil {
			r.warnings = append(r.warnings, msgPIVStorageUnrecognizedManifest)
		} else if manifest.pins.Pending {
			r.warnings = append(r.warnings, msgPIVStoragePendingEnrollment)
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
			r.warnings = append(r.warnings, msgPIVStorageUnattributedPublicData)
		}
	}
	// Serial() can clear PIN authorization on pre-5.3 cards.
	if verifyPIN != nil {
		if err := verifyPIN(); err != nil {
			return nil, fmt.Errorf(msgPIVStorageUnlock, err)
		}
	}
	for _, tag := range pivPINProtectedTags {
		data, err := read(tag)
		if err != nil {
			return nil, err
		}
		r.protected += len(data)
		clear(data)
	}
	return r, nil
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

// verifyPIN is a callback so PIN prompts wait for protected reads and tests can stub them.
func printPIVStorage(out io.Writer, yk pivStorageToken, verifyPIN func() error) error {
	r, err := collectPIVStorage(yk, verifyPIN)
	if err != nil {
		return err
	}
	var report strings.Builder
	v := r.version
	fmt.Fprintf(&report, msgPIVStorageHeading, v.Major, v.Minor, v.Patch)
	table := tabwriter.NewWriter(&report, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, msgPIVStorageTableHeader)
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
		if !s.key {
			label += msgPIVStorageUnverifiedKey
		}
		keys += n
		fmt.Fprintf(table, "%s\t%s\t%d\t%d\t%d\t%d\n", slot, label, s.cert, s.data, s.public, n)
	}
	for _, slot := range pivIdentitySlots() {
		label := slotName(slot)
		if slot.Key >= 0x82 && slot.Key <= 0x95 {
			label = msgPIVStorageRetiredSlot
		}
		row(slot.Key, fmt.Sprintf("%02x", slot.Key), label)
	}
	table.Flush()
	fmt.Fprintf(&report, msgPIVStorageUsageTotals, keys, r.enrollment, r.other)
	if r.protected != 0 {
		fmt.Fprintf(&report, msgPIVStorageProtectedObjects, r.protected)
	}
	fmt.Fprintf(&report, msgPIVStorageMeasured, keys+r.enrollment+r.other+r.protected)
	if v.Major == 4 || v.Major == 5 {
		fmt.Fprintf(&report, msgPIVStorageCapacity, pivStorageCapacity)
	}
	if len(r.unreadable) != 0 {
		fmt.Fprint(&report, msgPIVStorageUnreadable)
		for _, tag := range r.unreadable {
			fmt.Fprintf(&report, " %#06x", tag)
		}
		fmt.Fprintln(&report)
	}
	for _, warning := range r.warnings {
		fmt.Fprintln(&report, warning)
	}
	if !supportsKeyInfo(yk) {
		fmt.Fprintln(&report, msgPIVStorageMissingMetadata)
	}
	fmt.Fprintln(&report, msgPIVStorageSeparateKeyBudget)
	fmt.Fprintln(&report, msgPIVStorageUnknownFreeSpace)
	_, err = io.WriteString(out, report.String())
	return err
}
