package agent

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
)

const setupLargeObject = 2805
const setupOrderObject = uint32(0x5fa23d) // Outside both 50-object public banks.

type setupObjectCard interface {
	pqObjectCard
	DeleteObject([]byte, uint32) error
}

// This view exists only during setup. Ordinary encoders read originals/queued
// writes here; finish verifies the physical card, never this view.
type setupObjects struct {
	card      setupObjectCard
	path      string
	b         *setupBackup
	view      map[uint32]setupObjectValue
	reconnect func(tag uint32) error // optional; used only when drain hits a transport failure
}

func (t *setupObjects) save() error { return saveSetupBackup(t.path, t.b) }

func readSetupObject(card pqObjectReader, tag uint32) (setupObjectValue, error) {
	data, err := card.ReadObject(tag)
	if errors.Is(err, piv.ErrNotFound) {
		return setupObjectValue{}, nil
	}
	if err != nil {
		return setupObjectValue{}, fmt.Errorf(setupMsgReadObject, tag, err)
	}
	return setupObjectValue{true, data}, nil
}

func (t *setupObjects) resetView() {
	t.view = make(map[uint32]setupObjectValue, len(t.b.Objects))
	for tag, obj := range t.b.Objects {
		t.view[tag] = obj.Original
	}
}

func (t *setupObjects) ReadObject(tag uint32) ([]byte, error) {
	if v, ok := t.view[tag]; ok {
		if !v.Present {
			return nil, piv.ErrNotFound
		}
		return bytes.Clone(v.Data), nil
	}
	return t.card.ReadObject(tag)
}

func (t *setupObjects) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if _, ok := t.view[slot.Object]; !ok {
		if reader, ok := t.card.(interface {
			Certificate(piv.Slot) (*x509.Certificate, error)
		}); ok {
			return reader.Certificate(slot)
		}
	}
	data, err := t.ReadObject(slot.Object)
	if err != nil {
		return nil, err
	}
	return parseSetupCertificate(data)
}

func (t *setupObjects) queue(tag uint32, v setupObjectValue) error {
	// Match the pinned WriteObject API before saving an impossible replacement.
	if len(v.Data) > cardManifestObjectMax {
		return fmt.Errorf(setupMsgObjectReplacementExceedsWriteLimit, tag, len(v.Data), cardManifestObjectMax)
	}
	if tag < 0x5f0000 || tag > 0x5fffff {
		return errors.New(setupMsgCannotStageNonWritableObject)
	}
	if t.b.Phase != "applying" {
		return errors.New(setupMsgObjectUpdateOutsideApply)
	}
	obj := t.b.Objects[tag]
	if obj == nil {
		original, err := readSetupObject(t.card, tag)
		if err != nil {
			return err
		}
		obj = &setupSavedObject{Original: original, Live: original}
		t.b.Objects[tag] = obj
	}
	obj.Final = setupObjectValue{v.Present, bytes.Clone(v.Data)}
	if err := t.save(); err != nil {
		return err
	}
	t.view[tag] = obj.Final
	return nil
}

func (t *setupObjects) WriteObject(mgmt []byte, tag uint32, data []byte) error {
	if tag == cardPQIrisObject && t.b.Objects[tag] == nil {
		if err := t.reconcileIris(); err != nil {
			return err
		}
		if t.b.Phase != "applying" || len(data) > setupLargeObject {
			return errors.New(setupMsgIrisInitMustBeSmall)
		}
		// Initial Iris creation is verified before any seed depends on it.
		// Save only its digest: ordinary sealing-key bytes never go to disk.
		old, err := readSetupObject(t.card, tag)
		if err != nil {
			return err
		}
		defer clear(old.Data)
		if want, ok := t.b.Controls[tag]; !ok || objectDigest(old) != want {
			return errors.New(setupMsgIrisChangedBeforeInit)
		}
		if old.Present {
			_, _, key, err := cardPQParseIris(old.Data)
			if err != nil {
				return err
			}
			if key != nil {
				return errors.New(setupMsgRefuseReplaceIrisKey)
			}
		}
		digest := objectDigest(setupObjectValue{true, data})
		if t.b.IrisExpected != nil {
			if t.b.IrisRetries >= 1 {
				return errors.New(setupMsgIrisInitNoProgress)
			}
			t.b.IrisRetries++
		}
		t.b.IrisExpected = &digest
		if err := t.save(); err != nil {
			return err
		}
		if err := t.card.WriteObject(mgmt, tag, data); err != nil {
			return err
		}
		got, err := readSetupObject(t.card, tag)
		if err != nil {
			return err
		}
		defer clear(got.Data)
		if objectDigest(got) != digest {
			return errors.New(setupMsgIrisInitFailedVerification)
		}
		t.b.Controls[tag] = digest
		t.b.IrisExpected = nil
		return t.save()
	}
	return t.queue(tag, setupObjectValue{true, data})
}

func (t *setupObjects) DeleteObject(_ []byte, tag uint32) error {
	return t.queue(tag, setupObjectValue{})
}

// Validate every recorded object/control before any resumed write. An outstanding
// intent is the only permission for the physical state to differ from Live.
func (t *setupObjects) validateObjects() error {
	for tag, want := range t.b.Controls {
		if t.b.Objects[tag] != nil {
			continue
		}
		v, err := readSetupObject(t.card, tag)
		if err != nil {
			return err
		}
		got := objectDigest(v)
		clear(v.Data)
		if tag == cardPQIrisObject && t.b.IrisExpected != nil && got != *t.b.IrisExpected {
			for _, seed := range t.b.Seeds {
				if seed.Sealed {
					return errors.New(setupMsgSavedSeedsMissingIrisKey)
				}
			}
		}
		if got != want && (tag != cardPQIrisObject || t.b.IrisExpected == nil || got != *t.b.IrisExpected) {
			return fmt.Errorf(setupMsgRecoveryControlObjectChanged, tag)
		}
	}
	for tag, obj := range t.b.Objects {
		v, err := readSetupObject(t.card, tag)
		if err != nil {
			return err
		}
		allowed := v.equal(obj.Live)
		if i := t.b.Intent; i != nil && i.Tag == tag {
			allowed = allowed || v.equal(i.Value)
		}
		clear(v.Data)
		if !allowed {
			return fmt.Errorf(setupMsgUnexpectedRecoveryObjectContents, tag)
		}
	}
	return nil
}

// Another application may have used PIV between processes. Repeat the saved
// inventory scope; matching old snapshots alone cannot detect a new large object.
func (t *setupObjects) validateInventory() error {
	values, err := inventorySetupObjects(t.card, t.b.Scope)
	if err != nil {
		return err
	}
	defer func() {
		for _, v := range values {
			clear(v.Data)
		}
	}()
	for tag, v := range values {
		if !v.Present {
			continue
		}
		if _, known := t.b.Controls[tag]; !known && t.b.Objects[tag] == nil {
			return fmt.Errorf(setupMsgNewPIVObjectDuringRecovery, tag)
		}
	}
	return t.validateObjects()
}

func (t *setupObjects) reconcileIntent() error {
	i := t.b.Intent
	if i == nil {
		return nil
	}
	v, err := readSetupObject(t.card, i.Tag)
	if err != nil {
		return err
	}
	defer clear(v.Data)
	if v.equal(i.Value) {
		t.b.Objects[i.Tag].Live = i.Value
		t.b.Intent = nil
		return t.save()
	}
	if !v.equal(t.b.Objects[i.Tag].Live) {
		return errors.New(setupMsgUnexplainedPendingObject)
	}
	if i.Retries >= 1 {
		return errors.New(setupMsgPendingObjectNoProgress)
	}
	i.Retries++
	return t.save()
}

// An initial Iris PUT may have committed without returning. Once observed,
// make that exact key's digest the durable control before any seed can depend
// on it. The old absent/keyless value then ceases to be an acceptable state.
func (t *setupObjects) reconcileIris() error {
	if t.b.IrisExpected == nil {
		return nil
	}
	v, err := readSetupObject(t.card, cardPQIrisObject)
	if err != nil {
		return err
	}
	defer clear(v.Data)
	got := objectDigest(v)
	if got == *t.b.IrisExpected {
		old := t.b.Controls[cardPQIrisObject]
		expected := t.b.IrisExpected
		t.b.Controls[cardPQIrisObject] = got
		t.b.IrisExpected = nil
		if err := t.save(); err != nil {
			t.b.Controls[cardPQIrisObject], t.b.IrisExpected = old, expected
			return err
		}
		return nil
	}
	if got != t.b.Controls[cardPQIrisObject] {
		return errors.New(setupMsgUnexpectedIrisDuringInitRecovery)
	}
	for _, seed := range t.b.Seeds {
		if seed.Sealed {
			return errors.New(setupMsgIrisInitIncompleteWithSeeds)
		}
	}
	return nil // Unsent initial write, with no dependent seed; bounded retry remains possible.
}

func (t *setupObjects) mutate(mgmt []byte, tag uint32, want setupObjectValue) error {
	if tag < 0x5f0000 || tag > 0x5fffff {
		return errors.New(setupMsgCannotMutateNonWritableObject)
	}
	obj := t.b.Objects[tag]
	if obj == nil {
		return errors.New(setupMsgObjectMutationNoOriginal)
	}
	got, err := readSetupObject(t.card, tag)
	if err != nil {
		return err
	}
	defer clear(got.Data)
	if got.equal(want) {
		obj.Live = want
		return t.save()
	}
	if !got.equal(obj.Live) {
		return fmt.Errorf(setupMsgObjectChangedBeforeMutation, tag)
	}
	newIntent := false
	if t.b.Intent == nil {
		t.b.Intent = &setupObjectIntent{Tag: tag, Value: want}
		newIntent = true
	} else if t.b.Intent.Tag != tag || !t.b.Intent.Value.equal(want) {
		return errors.New(setupMsgAnotherObjectIntentOutstanding)
	}
	if err := t.save(); err != nil {
		if newIntent {
			t.b.Intent = nil
		}
		return err
	}
	if want.Present {
		err = t.card.WriteObject(mgmt, tag, want.Data)
	} else {
		err = t.card.DeleteObject(mgmt, tag)
	}
	if err != nil {
		return err
	} // No blind retry on a failed transport; drain may reconnect once to verify forward progress.
	check, err := readSetupObject(t.card, tag)
	if err != nil {
		return err
	}
	defer clear(check.Data)
	if !check.equal(want) {
		return fmt.Errorf(setupMsgPhysicalObjectReadBackFailed, tag)
	}
	obj.Live = want
	t.b.Intent = nil
	return t.save()
}

func (t *setupObjects) drainDelete(mgmt []byte, tag uint32) error {
	err := t.mutate(mgmt, tag, setupObjectValue{})
	if err == nil || t.reconnect == nil {
		return err
	}
	// On affected firmware (<5.3), deleting an earlier-allocated object while a
	// later-allocated >2805-byte neighbor exists can fail the transport even
	// though the target object was deleted. Reconnect once for this tag and
	// continue only if the card proves forward progress (target is now absent).
	if t.b.Intent == nil || t.b.Intent.Tag != tag || t.b.Intent.Value.Present {
		return err
	}
	if recErr := t.reconnect(tag); recErr != nil {
		return fmt.Errorf(setupMsgDrainReconnectFailed, err, recErr)
	}
	if valErr := t.validateObjects(); valErr != nil {
		return valErr
	}
	v, readErr := readSetupObject(t.card, tag)
	if readErr != nil {
		return fmt.Errorf(setupMsgDrainPostReconnectCheckFailed, err, readErr)
	}
	absent := !v.Present
	clear(v.Data)
	if !absent {
		// Target was not deleted; stop without consuming the manual-resume retry.
		return err
	}
	return t.reconcileIntent()
}

func (t *setupObjects) drain(mgmt []byte) error {
	if t.b.Phase != "removing" {
		return nil
	}
	for _, tag := range t.b.RemoveOrder {
		if err := t.drainDelete(mgmt, tag); err != nil {
			return err
		}
	}
	// Remove even a small canonical root before private-key replacement. It is
	// the final CREATE, so publishing cannot relocate an oversized survivor.
	if err := t.drainDelete(mgmt, cardManifestObject); err != nil {
		return err
	}
	t.b.Phase = "applying"
	return t.save()
}

type setupAllocationOrder struct {
	Format  string
	Serial  uint32
	Objects []setupOrderedObject
}

type setupOrderedObject struct {
	Tag    uint32
	SHA256 []byte // JSON base64, not a decimal array; always exactly 32 bytes.
}

func (o setupAllocationOrder) valid(serial uint32) bool {
	if o.Format != "lugh/allocation-order/v1" || o.Serial != serial {
		return false
	}
	seen := make(map[uint32]bool)
	for _, obj := range o.Objects {
		if obj.Tag < 0x5f0000 || obj.Tag > 0x5fffff || len(obj.SHA256) != sha256.Size || seen[obj.Tag] {
			return false
		}
		seen[obj.Tag] = true
	}
	return true
}

func encodeSetupOrder(order setupAllocationOrder) ([]byte, error) {
	if !order.valid(order.Serial) {
		return nil, errors.New(setupMsgInvalidAllocationOrder)
	}
	data, err := json.Marshal(order)
	if err != nil {
		return nil, err
	}
	if len(data) > setupLargeObject {
		return nil, errors.New(setupMsgAllocationOrderTooLarge)
	}
	return data, nil
}

// Bound the final order record before replacing keys. Keep every existing
// foreign/kept large object, reserve every selected split certificate and the
// root, and conservatively allow maximum-sized non-split public blobs. Old
// canonical shards are excluded because setup cleans them before restoration.
// values is the initial inventory; objects contains checkpointed originals.
// Only one is provided by each caller.
func preflightSetupOrder(serial uint32, values map[uint32]setupObjectValue, objects map[uint32]*setupSavedObject, plan setupReconciliation) error {
	large := map[uint32][]byte{cardManifestObject: nil}
	for tag, v := range values {
		if len(v.Data) > setupLargeObject {
			large[tag] = v.Data
		}
	}
	for tag, obj := range objects {
		if len(obj.Original.Data) > setupLargeObject {
			large[tag] = obj.Original.Data
		}
	}
	for bank := byte(0); bank < 2; bank++ {
		for i := range cardManifestMaxShards {
			tag := cardManifestShardTag(bank, i)
			if data, ok := large[tag]; ok {
				if _, err := parseCardManifestShard(data, serial, bank, i); err == nil {
					delete(large, tag)
				}
			}
		}
	}
	for _, change := range plan.changes {
		if change.slot.isSplit() && !change.skip {
			large[change.slot.Slot.Object] = nil
		}
	}
	publicBytes := 0
	for _, sc := range plan.slots {
		if !sc.isSplit() && !sc.componentOnly() {
			publicBytes += cardManifestPublicMax
		}
	}
	count := len(large) + (publicBytes+cardManifestShardPayload-1)/cardManifestShardPayload
	order := setupAllocationOrder{Format: "lugh/allocation-order/v1", Serial: serial}
	var digest [sha256.Size]byte
	for i := range count {
		order.Objects = append(order.Objects, setupOrderedObject{Tag: 0x5f0000 + uint32(i), SHA256: digest[:]})
	}
	_, err := encodeSetupOrder(order)
	return err
}

func (t *setupObjects) preparePublication() error {
	// Remove only parseable, serial-bound canonical shards not referenced by
	// the final root. Foreign objects in those ranges are left alone.
	m, err := readCardManifest(t, t.b.Serial, false)
	if err != nil {
		return err
	}
	for bank := byte(0); bank < 2; bank++ {
		for i := range cardManifestMaxShards {
			if bank == m.bank && i < m.shards {
				continue
			}
			tag := cardManifestShardTag(bank, i)
			v, err := readSetupObject(t, tag)
			if err != nil {
				return err
			}
			if !v.Present {
				continue
			}
			if _, err := parseCardManifestShard(v.Data, t.b.Serial, bank, i); err == nil {
				if err := t.queue(tag, setupObjectValue{}); err != nil {
					return err
				}
			}
		}
	}
	var order []uint32
	for tag, obj := range t.b.Objects {
		if tag != cardManifestObject && obj.Final.Present && len(obj.Final.Data) > setupLargeObject {
			order = append(order, tag)
		}
	}
	slices.Sort(order) // Canonical CREATE order, not inferred allocation history.
	order = append(order, cardManifestObject)
	t.b.RestoreOrder = order
	metadata := setupAllocationOrder{Format: "lugh/allocation-order/v1", Serial: t.b.Serial}
	for _, tag := range order {
		obj := t.b.Objects[tag]
		if len(obj.Final.Data) > setupLargeObject {
			digest := sha256.Sum256(obj.Final.Data)
			metadata.Objects = append(metadata.Objects, setupOrderedObject{tag, digest[:]})
		}
	}
	data, err := encodeSetupOrder(metadata)
	if err != nil {
		return err
	}
	old, err := readSetupObject(t, setupOrderObject)
	if err != nil {
		return err
	}
	if old.Present {
		var prev setupAllocationOrder
		if json.Unmarshal(old.Data, &prev) != nil || !prev.valid(metadata.Serial) {
			return errors.New(setupMsgForeignAllocationOrderOverwrite)
		}
	}
	if err := t.queue(setupOrderObject, setupObjectValue{true, data}); err != nil {
		return err
	}
	t.b.Phase = "publishing"
	return t.save()
}

func (t *setupObjects) publish(mgmt []byte) error {
	if t.b.Phase == "publishing" {
		var tags []uint32
		for tag := range t.b.Objects {
			if !slices.Contains(t.b.RestoreOrder, tag) {
				tags = append(tags, tag)
			}
		}
		slices.Sort(tags)
		for _, tag := range tags {
			if err := t.mutate(mgmt, tag, t.b.Objects[tag].Final); err != nil {
				return err
			}
		}
		// A small original may become a large final certificate or shard. It
		// was not part of the initial oversized drain, but its final write must
		// still be a CREATE. Delete these destinations now, never during restore.
		for _, tag := range t.b.RestoreOrder {
			if err := t.mutate(mgmt, tag, setupObjectValue{}); err != nil {
				return err
			}
		}
		t.b.Phase = "restoring"
		if err := t.save(); err != nil {
			return err
		}
	}
	if t.b.Phase != "restoring" && t.b.Phase != "complete" {
		return errors.New(setupMsgNoFinalObjectsToRestore)
	}
	// Require an exact restored prefix followed by absent tags, even if a
	// successful CREATE lost its response. Never overwrite an unexpected object.
	absent := false
	for _, tag := range t.b.RestoreOrder {
		v, err := readSetupObject(t.card, tag)
		if err != nil {
			return err
		}
		if !v.Present {
			absent = true
			continue
		}
		if absent || !v.equal(t.b.Objects[tag].Final) {
			return fmt.Errorf(setupMsgInvalidRestoredPrefix, tag)
		}
	}
	for _, tag := range t.b.RestoreOrder {
		if err := t.mutate(mgmt, tag, t.b.Objects[tag].Final); err != nil {
			return err
		}
	}
	return nil
}
