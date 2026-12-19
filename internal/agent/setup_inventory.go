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

func setupConfirm(question string) (bool, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false, errors.New(promptSetupConfirmTerminalError)
	}
	fmt.Fprint(os.Stderr, question)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false, err
	}
	answer = strings.TrimSpace(answer)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
}

// confirm is injected so setup inventory tests can stub terminal prompts.
func setupInventoryScope(confirm func(string) (bool, error)) (string, error) {
	all, err := confirm(promptSetupInventoryQuestion)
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

type stagingCredentialCard interface {
	pqObjectReader
	VerifyPIN(string) error
}

// PIN-protected PIV objects return 0x6982 before PIN verification even when absent.
var pivPINProtectedTags = []uint32{0x5fc103, 0x5fc108, 0x5fc109, cardPQIrisObject}

// Initializing default credentials writes protected metadata (0x5fc109) before
// staging can inventory and protect existing large objects. Run this only when
// the card still has the default management key so existing cards with custom
// management keys take their normal read-only retrieval path.
func checkStagingDefaultCredentials(card stagingCredentialCard) error {
	check := func(tag uint32) error {
		v, err := readSetupObject(card, tag)
		if err != nil {
			return err
		}
		clear(v.Data)
		if len(v.Data) > setupLargeObject || tag == 0x5fc109 && v.Present {
			return errors.New(setupMsgStagingDefaultCredentialsPopulated)
		}
		return nil
	}
	// Check public objects before spending a PIN attempt on a populated card.
	for _, tag := range knownSetupTags() {
		if slices.Contains(pivPINProtectedTags, tag) {
			continue
		}
		if err := check(tag); err != nil {
			return err
		}
	}
	if err := card.VerifyPIN(piv.DefaultPIN); err != nil {
		var authErr piv.AuthErr
		if errors.As(err, &authErr) && authErr.Retries > 0 {
			return errors.New(setupMsgStagingDefaultCredentialsPopulated)
		}
		return err
	}
	for _, tag := range pivPINProtectedTags {
		if err := check(tag); err != nil {
			return err
		}
	}
	return nil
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
			return fmt.Errorf(setupMsgInventoryIncomplete, scope, err)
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
		return nil, errors.New(setupMsgInvalidInventoryScope)
	}
	return values, nil
}

func decodeSetupOrder(values map[uint32]setupObjectValue, serial uint32) (*setupAllocationOrder, error) {
	raw := values[setupOrderObject]
	if !raw.Present {
		return nil, nil
	}
	var order setupAllocationOrder
	if len(raw.Data) > setupLargeObject || json.Unmarshal(raw.Data, &order) != nil || !order.valid(serial) {
		return nil, errors.New(setupMsgForeignAllocationOrderBeforeStage)
	}
	return &order, nil
}

func inventoryHasForeignData(values map[uint32]setupObjectValue, order *setupAllocationOrder, plan setupReconciliation) bool {
	if order != nil {
		for _, obj := range order.Objects {
			if _, known := values[obj.Tag]; !known {
				return true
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

func (order *setupAllocationOrder) matchesInventory(values map[uint32]setupObjectValue, largeCount int) bool {
	if order == nil || len(order.Objects) != largeCount {
		return false
	}
	for _, obj := range order.Objects {
		v := values[obj.Tag]
		digest := sha256.Sum256(v.Data)
		if !v.Present || len(v.Data) <= setupLargeObject || !bytes.Equal(digest[:], obj.SHA256) {
			return false
		}
	}
	return true
}

// confirm is injected so setup staging tests can stub interactive prompts.
func prepareSetupObjects(card setupObjectCard, serial uint32, version piv.Version, s setupState, plan setupReconciliation,
	confirm func(string) (bool, error)) (*setupObjects, error) {
	if !needsSetupObjectStaging(version) {
		return nil, errors.New(setupMsgStagingFirmwareOnly)
	}
	path, err := setupBackupPath(serial)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		return nil, errors.New(setupMsgUnresolvedRecoveryExists)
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
	order, err := decodeSetupOrder(values, serial)
	if err != nil {
		return nil, err
	}
	if inventoryHasForeignData(values, order, plan) {
		ok, err := confirm(promptSetupForeignInventoryQuestion)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New(setupMsgFullInventoryDeclined)
		}
		b.Scope = "all-piv"
	} else {
		b.Scope, err = setupInventoryScope(confirm)
		if err != nil {
			return nil, err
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
		order, err = decodeSetupOrder(values, serial)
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
			return nil, fmt.Errorf(setupMsgObjectExceedsWriteLimitStaging, tag, len(v.Data), cardManifestObjectMax)
		}
	}
	if err := preflightSetupOrder(serial, values, plan); err != nil {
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
			return nil, errors.New(setupMsgExistingSealedNeedsIrisKey)
		}
		// Allow space for C1 and growth of the BER length fields. Initialization
		// must be physically verified before dependent seeds can be saved.
		if key == nil && len(v.Data)+40 > setupLargeObject {
			return nil, errors.New(setupMsgIrisTooLargeForInit)
		}
	}
	if v := values[cardPQIrisObject]; len(v.Data) > setupLargeObject {
		question := fmt.Sprintf(promptSetupIrisBackupQuestion, len(v.Data), serial, path)
		b.IrisExportConsent, err = confirm(question)
		if err != nil {
			return nil, err
		}
		if !b.IrisExportConsent {
			return nil, errors.New(setupMsgIrisBackupDeclined)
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
		return nil, errors.New(setupMsgOversizedDeviceAttestation)
	}
	if err := b.savePlan(s, plan); err != nil {
		return nil, err
	}
	for slot, key := range b.Keys {
		if len(key.Old) != 0 && !key.KnownPolicy && (key.Generate || b.keyNeedsVerification(slot)) {
			return nil, fmt.Errorf(setupMsgCannotVerifyHardwareKey, slot)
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
	if order.matchesInventory(values, len(b.RemoveOrder)) {
		for i, obj := range order.Objects {
			b.RemoveOrder[len(b.RemoveOrder)-1-i] = obj.Tag
		}
	} else {
		slices.Sort(b.RemoveOrder)
	}
	t := &setupObjects{card: card, path: path, b: b}
	if err := t.save(); err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr, setupRecoveryInstruction(path))
	return t, nil
}
