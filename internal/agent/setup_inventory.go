package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/term"
)

const setupInventoryQuestion = "Due to firmware misbehavior on this version of Yubikey firmware, we're going to need to do some object shuffling before we can re-generate a key. We know about yubikey-agent generated keys. In order to do this correctly, we need to know if you've used other applications so that we can scan for them and handle them appropriately, which will take ~60 seconds. Have you used other non-yubikey agent applications with this Yubikey's PIV mode? [y/N]: "

func setupConfirm(question string) (bool, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false, errors.New("setup confirmation requires an interactive terminal")
	}
	fmt.Fprint(os.Stderr, question)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false, err
	}
	answer = strings.TrimSpace(answer)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
}

func setupInventoryScope(confirm func(string) (bool, error)) (string, error) {
	all, err := confirm(setupInventoryQuestion)
	if err != nil {
		return "", err
	}
	if all {
		return "all-piv", nil
	}
	return "agent-only", nil
}

func knownSetupTags() []uint32 {
	tags := []uint32{cardManifestObject, setupOrderObject, cardPQIrisObject,
		0x5fc102, 0x5fc103, 0x5fc106, 0x5fc107, 0x5fc108, 0x5fc109, 0x5fc10c,
		0x5fc122, 0x5fc123, 0x5fff00, 0x5fff01, 0x5fff10, 0x5fff11, 0x5fff12, 0x5fff13, 0x5fff14, 0x5fff15}
	for _, slot := range pivIdentitySlots() {
		tags = append(tags, slot.Object, cardPQDataTag(byte(slot.Key)))
	}
	for bank := byte(0); bank < 2; bank++ {
		for i := range cardManifestMaxShards {
			tags = append(tags, cardManifestShardTag(bank, i))
		}
	}
	slices.Sort(tags)
	return slices.Compact(tags)
}

// Inventory every application-writable three-byte PIV object. Unsupported and
// protected reads are errors, never absence. Yubico's commands table lists
// Discovery (7e) as fixed/PUT not allowed (18 bytes), and BITGT (7f61) as small
// biometric metadata/PUT not supported, not arbitrary movable application data:
// https://docs.yubico.com/yesdk/users-manual/application-piv/commands.html#get-data
// Those two metadata IDs were additionally read in the 65,538-read laboratory
// measurement; production inventories only the 65,536 writable 5f.... IDs.
func inventorySetupObjects(card pqObjectReader, scope string) (map[uint32]setupObjectValue, error) {
	values := make(map[uint32]setupObjectValue)
	read := func(tag uint32) error {
		v, err := readSetupObject(card, tag)
		if err != nil {
			for _, v := range values {
				clear(v.Data)
			}
			return fmt.Errorf("%s writable PIV object inventory incomplete: %w", scope, err)
		}
		values[tag] = v // Include absent objects as well as present ones.
		return nil
	}
	switch scope {
	case "all-piv":
		for tag := uint32(0x5f0000); tag <= 0x5fffff; tag++ {
			if err := read(tag); err != nil {
				return nil, err
			}
		}
	case "agent-only":
		for _, tag := range knownSetupTags() {
			if err := read(tag); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("invalid inventory scope")
	}
	return values, nil
}

func inventoryHasForeignData(values map[uint32]setupObjectValue, plan setupReconciliation) bool {
	if raw := values[setupOrderObject]; raw.Present {
		var order setupAllocationOrder
		if json.Unmarshal(raw.Data, &order) == nil && order.Format == "yubikey-agent/allocation-order/v1" {
			known := knownSetupTags()
			for _, obj := range order.Objects {
				if !slices.Contains(known, obj.Tag) {
					return true
				}
			}
		}
	}
	for _, slot := range pivIdentitySlots() {
		v := values[cardPQDataTag(byte(slot.Key))]
		if v.Present {
			obj, err := parseCardPQObject(byte(slot.Key), v.Data)
			if err != nil || obj == nil {
				return true
			}
			if obj.hybrid >= 0 && !obj.ownsHybrid() {
				return true
			}
			for i := range obj.entries {
				if i != obj.owner && i != obj.hybrid {
					return true
				}
			}
		}
		v = values[slot.Object]
		if v.Present {
			if _, selected := plan.cardSlots[slot.Key]; !selected {
				return true
			}
		}
	}
	return false
}

// Creating new objects cannot relocate existing allocations. Skip the shuffling
// question only when the known inventory and approved plan establish that no
// object needs replacement, cleanup, or staging. The recovery coordinator still
// checkpoints new seeds and publishes any new large certificates/root last.
func setupCreatesOnlyObjects(values map[uint32]setupObjectValue, s setupState, plan setupReconciliation) bool {
	if s.pins != nil || s.store != nil || len(plan.slots) == 0 || len(plan.dropPQ) != 0 || len(plan.recoverPQ) != 0 || plan.recoveringManifest || inventoryHasForeignData(values, plan) {
		return false
	}
	for _, v := range values {
		if len(v.Data) > setupLargeObject {
			return false
		}
	}
	if values[cardManifestObject].Present || values[setupOrderObject].Present {
		return false
	}
	for bank := byte(0); bank < 2; bank++ {
		for i := range cardManifestMaxShards {
			if values[cardManifestShardTag(bank, i)].Present {
				return false
			}
		}
	}
	creates := false
	for _, change := range plan.changes {
		if change.replace || change.certificate != nil || change.previous != nil || change.adopt != nil || change.staleCertificate {
			return false
		}
		if change.generate || change.newPQ {
			if values[change.slot.Slot.Object].Present || values[cardPQDataTag(byte(change.slot.Slot.Key))].Present || plan.cardSlots[change.slot.Slot.Key].occupied {
				return false
			}
			creates = true
		}
	}
	if iris := values[cardPQIrisObject]; iris.Present {
		_, _, key, err := cardPQParseIris(iris.Data)
		if err != nil || (key == nil && planNeedsNewIrisKey(plan)) {
			return false
		}
	}
	return creates
}

func prepareSetupObjects(card setupObjectCard, serial uint32, version piv.Version, s setupState, plan setupReconciliation,
	confirm func(string) (bool, error)) (*setupObjects, error) {
	if !firmwareBefore53(version) {
		return nil, errors.New("object staging is only for firmware before 5.3")
	}
	path, err := setupBackupPath(serial)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("an unresolved setup recovery file already exists; rerun -setup")
	}
	b, err := newSetupBackup(serial, version)
	if err != nil {
		return nil, err
	}
	b.Scope = "agent-only"
	values, err := inventorySetupObjects(card, b.Scope)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, v := range values {
			clear(v.Data)
		}
	}()
	if raw := values[setupOrderObject]; raw.Present {
		var order setupAllocationOrder
		if len(raw.Data) > setupLargeObject || json.Unmarshal(raw.Data, &order) != nil || !order.valid(serial) {
			return nil, errors.New("foreign allocation-order object; refusing setup before staging or key generation")
		}
	}
	if !setupCreatesOnlyObjects(values, s, plan) {
		b.Scope, err = setupInventoryScope(confirm)
		if err != nil {
			return nil, err
		}
	}
	if b.Scope == "agent-only" && inventoryHasForeignData(values, plan) {
		fmt.Fprintln(os.Stderr, "Other applications' PIV data was found in the known-object inventory. A full scan is required to preserve it.")
		b.Scope, err = setupInventoryScope(confirm)
		if err != nil {
			return nil, err
		}
		if b.Scope != "all-piv" {
			return nil, errors.New("full PIV inventory declined; card objects unchanged")
		}
	}
	if b.Scope == "all-piv" {
		for _, v := range values {
			clear(v.Data)
		}
		values, err = inventorySetupObjects(card, b.Scope)
		if err != nil {
			return nil, err
		}
	}
	// The pinned driver's WriteObject caps raw contents at 3052 bytes (the
	// same limit used by the manifest encoder). Every larger object would need
	// staging, but we could not restore it. This is an API limit, not a claim
	// that the firmware cannot contain larger objects written by other tools.
	for tag, v := range values {
		if len(v.Data) > cardManifestObjectMax {
			return nil, fmt.Errorf("object %06x has %d content bytes, exceeding the current WriteObject restoration API limit of %d; refusing staging", tag, len(v.Data), cardManifestObjectMax)
		}
	}
	if err := preflightSetupOrder(serial, values, nil, plan); err != nil {
		return nil, err
	}
	needsExistingKey := planNeedsExistingIrisKey(card, s, plan, nil)
	if v := values[cardPQIrisObject]; needsExistingKey || planNeedsNewIrisKey(plan) {
		var key []byte
		if v.Present {
			_, _, key, err = cardPQParseIris(v.Data)
			if err != nil {
				return nil, err
			}
		}
		if needsExistingKey && key == nil {
			return nil, errors.New("existing sealed entries require the original Iris key; refusing staging")
		}
		// Allow space for C1 and growth of the BER length fields. Initialization
		// must be physically verified before dependent seeds can be saved.
		if key == nil && len(v.Data)+40 > setupLargeObject {
			return nil, errors.New("Iris container is too large for safe initial sealing-key creation during staging")
		}
	}
	if v := values[cardPQIrisObject]; len(v.Data) > setupLargeObject {
		question := fmt.Sprintf("The Iris object containing the shared encryption key that protects your PQ key material is abnormally large (%d bytes; normally 36), on YubiKey %d. Setup must temporarily back up that object, including the encryption key, to %s. This exposes the sealing key on disk, where access to it can compromise your sealed PQ material. The file is restricted to your user and removed after setup succeeds. If interrupted, it persists until you rerun setup and recovery finishes. Continue with this backup? [y/N]: ", len(v.Data), serial, path)
		b.IrisExportConsent, err = confirm(question)
		if err != nil {
			return nil, err
		}
		if !b.IrisExportConsent {
			return nil, errors.New("Iris backup declined; no objects exported or staged")
		}
	}
	// Preserve hardware identities outside the requested layout as well. A
	// certificate alone cannot prove that an imported key survived a reset.
	if token, ok := card.(runtimeToken); ok {
		if plan.cardSlots == nil {
			plan.cardSlots = make(map[uint32]setupCardSlot)
		}
		for _, slot := range pivIdentitySlots() {
			if _, known := plan.cardSlots[slot.Key]; known {
				continue
			}
			state, err := inspectSetupSlot(token, serial, slot)
			if err != nil {
				return nil, err
			}
			plan.cardSlots[slot.Key] = state
		}
	}
	if len(values[0x5fff01].Data) > setupLargeObject {
		return nil, errors.New("oversized device attestation certificate cannot be staged while verifying hardware key transitions")
	}
	if err := b.savePlan(s, plan); err != nil {
		return nil, err
	}
	for slot, key := range b.Keys {
		if len(key.Old) != 0 && !key.KnownPolicy && (key.Generate || b.keyNeedsVerification(slot)) {
			return nil, fmt.Errorf("cannot independently verify existing hardware key %02x on this firmware (imported keys have no slot attestation); refusing staging", slot)
		}
	}
	changing := map[uint32]bool{cardManifestObject: true}
	for _, c := range plan.changes {
		if c.generate || c.newPQ {
			changing[c.slot.Slot.Object] = true
		}
		if c.newPQ {
			changing[cardPQDataTag(byte(c.slot.Slot.Key))] = true
		}
	}
	for slot := range plan.dropPQ {
		changing[cardPQDataTag(slot)] = true
	}
	// Record hashes of inspected controls, never their protected contents.
	for tag, v := range values {
		if v.Present || tag == cardPQIrisObject {
			b.Controls[tag] = objectDigest(v)
		}
		large := len(v.Data) > setupLargeObject
		if large || changing[tag] {
			copyValue := setupObjectValue{v.Present, slices.Clone(v.Data)}
			b.Objects[tag] = &setupSavedObject{Original: copyValue, Final: copyValue, Live: copyValue}
			if large {
				b.RemoveOrder = append(b.RemoveOrder, tag)
			}
		}
	}
	slices.Sort(b.RemoveOrder)
	if raw := values[setupOrderObject]; raw.Present {
		var saved setupAllocationOrder
		if json.Unmarshal(raw.Data, &saved) == nil && saved.valid(serial) && len(saved.Objects) == len(b.RemoveOrder) {
			var order []uint32
			for _, obj := range saved.Objects {
				v := values[obj.Tag]
				digest := sha256.Sum256(v.Data)
				if !v.Present || len(v.Data) <= setupLargeObject || !bytes.Equal(digest[:], obj.SHA256) || slices.Contains(order, obj.Tag) {
					order = nil
					break
				}
				order = append(order, obj.Tag)
			}
			if len(order) == len(b.RemoveOrder) {
				slices.Reverse(order)
				b.RemoveOrder = order
			}
		}
	}
	t := &setupObjects{card: card, path: path, b: b}
	t.resetView()
	if err := t.save(); err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr, setupRecoveryInstruction(path))
	return t, nil
}
