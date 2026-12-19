package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
)

type setupObjectFake struct {
	data      map[uint32][]byte
	writes    []uint32
	reads     []uint32
	interrupt uint32
	unsent    bool
	readError error
	before    func(uint32)
	onRead    func(uint32) error
}

func (c *setupObjectFake) ReadObject(tag uint32) ([]byte, error) {
	c.reads = append(c.reads, tag)
	if c.onRead != nil {
		if err := c.onRead(tag); err != nil {
			return nil, err
		}
	}
	if c.readError != nil && tag == 0x5fc108 {
		return nil, c.readError
	}
	if v, ok := c.data[tag]; ok {
		return bytes.Clone(v), nil
	}
	return nil, piv.ErrNotFound
}

func (c *setupObjectFake) change(tag uint32, data []byte, present bool) error {
	if c.before != nil {
		c.before(tag)
	}
	c.writes = append(c.writes, tag)
	if tag != c.interrupt || !c.unsent {
		if present {
			c.data[tag] = bytes.Clone(data)
		} else {
			delete(c.data, tag)
		}
	}
	if tag == c.interrupt {
		return errors.New("injected lost or unsent reply")
	}
	return nil
}

func (c *setupObjectFake) WriteObject(_ []byte, tag uint32, data []byte) error {
	return c.change(tag, data, true)
}

func (c *setupObjectFake) DeleteObject(_ []byte, tag uint32) error {
	return c.change(tag, nil, false)
}

var setupTestVersion = piv.Version{Major: 5, Minor: 2, Patch: 4}

func mustSetup(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func prepareObjectTest(t *testing.T, c *setupObjectFake, all bool) *setupObjects {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	tx, err := prepareSetupObjects(c, 1234, setupTestVersion, setupState{serial: 1234}, setupReconciliation{}, func(string) (bool, error) { return all, nil })
	mustSetup(t, err)
	return tx
}

func reloadObjectTest(t *testing.T, tx *setupObjects) *setupObjects {
	t.Helper()
	b, err := loadSetupBackup(tx.path, tx.b.Serial, tx.b.Firmware)
	mustSetup(t, err)
	next := &setupObjects{card: tx.card, path: tx.path, b: b}
	mustSetup(t, next.validateObjects())
	_, err = next.reconcileIntent(false)
	mustSetup(t, err)
	if b.Phase == "applying" {
		next.resetView()
	}
	return next
}

func TestSetupDrainAndSmallToLargePublicationRecovery(t *testing.T) {
	for _, target := range []uint32{piv.SlotSignature.Object, cardManifestBank0} {
		for _, failure := range []string{"lost-drain", "lost-delete", "unsent-delete", "lost-create"} {
			t.Run(fmt.Sprintf("%06x/%s", target, failure), func(t *testing.T) {
				_, pins, _ := manifestTestPins(t)
				pins.Serial = 1234
				initial := *pins
				initial.Slots = pins.Slots[:2]
				_, small, err := cardManifestEncode(&initial, 0)
				mustSetup(t, err)
				root, shards, err := cardManifestEncode(pins, 0)
				mustSetup(t, err)
				old, final := []byte("old certificate"), bytes.Repeat([]byte{3}, 2885)
				if target == cardManifestBank0 {
					old, final = small[0], shards[0]
				}
				const foreign, control = 0x5f1000, 0x5f4000
				original := bytes.Repeat([]byte{8}, 2806)
				card := &setupObjectFake{data: map[uint32][]byte{target: old, foreign: original, control: []byte("control"), cardManifestObject: []byte("old root")}}
				tx := prepareObjectTest(t, card, true)
				deletes, creates, fault, firstCreate := 0, 0, false, false
				card.before = func(tag uint32) {
					b, err := loadSetupBackup(tx.path, 1234, setupTestVersion)
					if err != nil || b.Intent == nil || b.Intent.Tag != tag || !bytes.Equal(b.Objects[foreign].Original.Data, original) {
						t.Fatalf("write preceded durable original/intent: %v", err)
					}
					present := b.Intent.Value.Present
					if present && len(b.Intent.Value.Data) > setupLargeObject && !firstCreate {
						for _, dest := range b.RestoreOrder {
							if _, occupied := card.data[dest]; occupied {
								t.Fatalf("large create with occupied destination %06x", dest)
							}
						}
						firstCreate = true
					}
					if tag == target {
						if present {
							creates++
						} else {
							deletes++
						}
					}
					if !fault && ((failure == "lost-drain" && tag == foreign && !present) ||
						(tag == target && !present && (failure == "lost-delete" || failure == "unsent-delete")) ||
						(tag == target && present && failure == "lost-create")) {
						fault, card.interrupt, card.unsent = true, tag, failure == "unsent-delete"
					}
				}
				err = tx.drain(nil)
				if failure == "lost-drain" {
					if err == nil {
						t.Fatal("lost drain reply ignored")
					}
					tx = reloadObjectTest(t, tx)
					card.interrupt = 0
					err = tx.drain(nil)
				}
				mustSetup(t, err)
				mustSetup(t, tx.queue(target, setupObjectValue{true, final}))
				for i, shard := range shards {
					mustSetup(t, tx.queue(cardManifestShardTag(0, i), setupObjectValue{true, shard}))
				}
				mustSetup(t, tx.queue(cardManifestObject, setupObjectValue{true, root}))
				mustSetup(t, tx.preparePublication())
				err = tx.publish(nil)
				if failure != "lost-drain" {
					if err == nil || !fault {
						t.Fatal("publication interruption ignored")
					}
					tx = reloadObjectTest(t, tx)
					card.interrupt, card.unsent = 0, false
					err = tx.publish(nil)
				}
				mustSetup(t, err)
				wantDeletes := 1
				if failure == "unsent-delete" {
					wantDeletes++
				}
				if deletes != wantDeletes || creates != 1 || !bytes.Equal(card.data[target], final) || !bytes.Equal(card.data[foreign], original) || string(card.data[control]) != "control" || card.writes[len(card.writes)-1] != cardManifestObject {
					t.Fatal("replayed committed write, changed originals, or root not last")
				}
				tx.b.Phase = "complete"
				mustSetup(t, tx.save())
				tx = reloadObjectTest(t, tx)
				mustSetup(t, tx.validateFinalObjects())
				delete(card.data, cardManifestObject)
				writes := len(card.writes)
				mustSetup(t, tx.publish(nil))
				if len(card.writes) != writes || tx.validateFinalObjects() == nil {
					t.Fatal("completed checkpoint repaired or accepted a missing root")
				}
			})
		}
	}
}

func TestSetupCanonicalPublicationHasBoundedLiveStorage(t *testing.T) {
	_, pins, _ := manifestTestPins(t)
	card := &setupObjectFake{data: map[uint32][]byte{}}
	t.Setenv("HOME", t.TempDir())
	initialCount := 0
	for iteration := range 5 {
		tx, err := prepareSetupObjects(card, pins.Serial, setupTestVersion, setupState{}, setupReconciliation{}, func(string) (bool, error) { return true, nil })
		mustSetup(t, err)
		mustSetup(t, tx.drain(nil))
		pins.Slots[0].Name = strings.Repeat("a", iteration+1)
		mustSetup(t, writeEnrollmentPins(tx, nil, pins, iteration != 0))
		mustSetup(t, tx.preparePublication())
		mustSetup(t, tx.publish(nil))
		mustSetup(t, verifyPublishedEnrollment(card, pins))
		if iteration == 0 {
			initialCount = len(card.data)
		}
		if len(card.data) != initialCount {
			t.Fatalf("publication history accumulated on cycle %d", iteration)
		}
		mustSetup(t, removeSetupBackup(tx.path))
	}
}

func TestSetupIntentAndRestoreGuards(t *testing.T) {
	t.Run("unsent-retry", func(t *testing.T) {
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806)}, interrupt: 0x5fc108, unsent: true}
		tx := prepareObjectTest(t, card, false)
		if tx.drain(nil) == nil {
			t.Fatal("expected unsent delete")
		}
		tx = reloadObjectTest(t, tx)
		if tx.drain(nil) == nil {
			t.Fatal("expected unsent retry")
		}
		b, err := loadSetupBackup(tx.path, 1234, setupTestVersion)
		mustSetup(t, err)
		tx.b = b
		writes := len(card.writes)
		mustSetup(t, tx.validateObjects())
		if _, err := tx.reconcileIntent(false); err == nil || len(card.writes) != writes {
			t.Fatal("unchanged-state retry was not bounded")
		}
	})
	t.Run("unexpected-and-gap", func(t *testing.T) {
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806), cardManifestObject: []byte("root")}}
		tx := prepareObjectTest(t, card, false)
		card.data[0x5fc108][0] ^= 1
		if tx.validateObjects() == nil || len(card.writes) != 0 {
			t.Fatal("unexpected contents accepted or mutated")
		}
		card.data[0x5fc108][0] ^= 1
		mustSetup(t, tx.drain(nil))
		tx.b.Phase, tx.b.RestoreOrder = "restoring", []uint32{0x5fc108, cardManifestObject}
		card.data[cardManifestObject] = []byte("root")
		writes := len(card.writes)
		if tx.publish(nil) == nil || len(card.writes) != writes {
			t.Fatal("non-prefix restoration caused writes")
		}
	})
	t.Run("checkpoint-failure", func(t *testing.T) {
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806)}}
		tx := prepareObjectTest(t, card, false)
		mustSetup(t, os.Mkdir(tx.path+".tmp", 0700))
		if tx.drain(nil) == nil || len(card.writes) != 0 {
			t.Fatal("card mutated without durable intent")
		}
	})
}

func TestSetupDrainReconnect(t *testing.T) {
	t.Run("forward-progress", func(t *testing.T) {
		const a, b, control = 0x5f1000, 0x5f2000, 0x5f4000
		card := &setupObjectFake{data: map[uint32][]byte{
			a:                  bytes.Repeat([]byte{1}, 2806),
			b:                  bytes.Repeat([]byte{2}, 2806),
			control:            []byte("control"),
			cardManifestObject: []byte("root"),
		}}
		tx := prepareObjectTest(t, card, true)
		card.before = func(tag uint32) {
			if tag == a || tag == b {
				card.interrupt = tag
			} else {
				card.interrupt = 0
			}
		}
		var reconnected []uint32
		tx.reconnect = func(tag uint32) error {
			reconnected = append(reconnected, tag)
			card.interrupt = 0
			return nil
		}
		mustSetup(t, tx.drain(nil))
		if !slices.Equal(reconnected, []uint32{a, b}) || tx.b.Phase != "applying" || tx.b.Intent != nil {
			t.Fatalf("unexpected reconnect state: tags=%x phase=%s intent=%v", reconnected, tx.b.Phase, tx.b.Intent)
		}
		if _, ok := card.data[a]; ok {
			t.Fatal("object a not drained")
		}
		if _, ok := card.data[b]; ok {
			t.Fatal("object b not drained")
		}
		if _, ok := card.data[cardManifestObject]; ok {
			t.Fatal("manifest root not drained")
		}
	})
	t.Run("no-progress-preserves-manual-retry", func(t *testing.T) {
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806)}, interrupt: 0x5fc108, unsent: true}
		tx := prepareObjectTest(t, card, false)
		reconnected := 0
		tx.reconnect = func(uint32) error { reconnected++; return nil }
		if tx.drain(nil) == nil {
			t.Fatal("unsent delete succeeded")
		}
		if reconnected != 1 {
			t.Fatalf("unexpected reconnect count: %d", reconnected)
		}
		// Manual resume must still get its single retry without hitting no-progress.
		tx = reloadObjectTest(t, tx)
		card.interrupt, card.unsent = 0, false
		mustSetup(t, tx.drain(nil))
	})
	t.Run("reconnect-error-stops", func(t *testing.T) {
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806)}, interrupt: 0x5fc108}
		tx := prepareObjectTest(t, card, false)
		tx.reconnect = func(uint32) error { return errors.New("reader wedged") }
		if err := tx.drain(nil); err == nil || !strings.Contains(err.Error(), "reader wedged") {
			t.Fatalf("expected reconnect error, got %v", err)
		}
		// Manual resume still recovers the deleted object.
		tx = reloadObjectTest(t, tx)
		card.interrupt = 0
		mustSetup(t, tx.drain(nil))
	})
	t.Run("tampered-control-halts", func(t *testing.T) {
		const control = 0x5fc106
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806), control: []byte("ok")}, interrupt: 0x5fc108}
		tx := prepareObjectTest(t, card, false)
		tx.reconnect = func(uint32) error {
			card.data[control] = []byte("tampered")
			return nil
		}
		if tx.drain(nil) == nil || tx.b.Phase != "removing" || tx.b.Intent == nil {
			t.Fatal("tampered control during reconnect was not rejected")
		}
	})
	t.Run("checkpoint-save-error-skips-reconnect", func(t *testing.T) {
		card := &setupObjectFake{data: map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806)}}
		tx := prepareObjectTest(t, card, false)
		tx.reconnect = func(uint32) error { t.Fatal("reconnected after local checkpoint save error"); return nil }
		mustSetup(t, os.Mkdir(tx.path+".tmp", 0700))
		if tx.drain(nil) == nil || len(card.writes) != 0 {
			t.Fatal("checkpoint save failure did not stop before card mutation")
		}
	})
}

func TestSetupRestorationAPILimit(t *testing.T) {
	for _, tag := range []uint32{0x5fc108, 0x5f1234} {
		for _, size := range []int{3052, 3053} {
			t.Run(fmt.Sprintf("%06x/%d", tag, size), func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				original := bytes.Repeat([]byte{7}, size)
				card := &setupObjectFake{data: map[uint32][]byte{tag: original}}
				if size > 3052 {
					card.data[cardPQIrisObject] = bytes.Repeat([]byte{9}, 2885)
				}
				prompts := 0
				tx, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{}, setupReconciliation{}, func(string) (bool, error) { prompts++; return true, nil })
				if size == 3052 {
					if err != nil || !bytes.Equal(tx.b.Objects[tag].Original.Data, original) {
						t.Fatalf("valid boundary rejected or truncated: %v", err)
					}
				} else {
					path, _ := setupBackupPath(1234)
					if err == nil || !strings.Contains(err.Error(), "restoration API limit") || tx != nil || prompts != 1 {
						t.Fatalf("unrestorable object did not fail before export consent: %v", err)
					}
					for _, file := range []string{path, path + ".tmp"} {
						if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
							t.Fatal("unrestorable object was exported")
						}
					}
				}
				if len(card.writes) != 0 || !bytes.Equal(card.data[tag], original) {
					t.Fatal("preflight changed the object")
				}
			})
		}
	}
	t.Run("queued-and-saved", func(t *testing.T) {
		const tag = uint32(0x5fc108)
		card := &setupObjectFake{data: map[uint32][]byte{tag: []byte("original")}}
		tx := prepareObjectTest(t, card, false)
		mustSetup(t, tx.drain(nil))
		before, err := os.ReadFile(tx.path)
		mustSetup(t, err)
		if tx.WriteObject(nil, tag, bytes.Repeat([]byte{1}, 3053)) == nil {
			t.Fatal("queued an unrestorable replacement")
		}
		after, err := os.ReadFile(tx.path)
		mustSetup(t, err)
		if !bytes.Equal(before, after) || tx.b.Objects[tag] != nil || len(card.writes) != 0 {
			t.Fatal("rejected replacement changed checkpoint or card")
		}
		mustSetup(t, tx.WriteObject(nil, tag, bytes.Repeat([]byte{1}, 3052)))
		if len(tx.b.Objects[tag].Final.Data) != 3052 || len(card.writes) != 0 {
			t.Fatal("boundary replacement truncated or physically written")
		}
		tx.b.Objects[tag].Final.Data = bytes.Repeat([]byte{1}, 3053)
		mustSetup(t, tx.save())
		if _, err := loadSetupBackup(tx.path, 1234, setupTestVersion); err == nil {
			t.Fatal("accepted an unrestorable saved replacement")
		}
	})
}

func TestSetupBackupValidationAndCleanup(t *testing.T) {
	card := &setupObjectFake{data: map[uint32][]byte{}}
	tx := prepareObjectTest(t, card, false)
	if st, err := os.Stat(tx.path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("unsafe backup mode: %v", err)
	}
	mustSetup(t, os.Chmod(tx.path, 0644))
	if _, err := loadSetupBackup(tx.path, 1234, setupTestVersion); err == nil {
		t.Fatal("accepted a world-readable checkpoint")
	}
	mustSetup(t, os.Chmod(tx.path, 0600))
	if _, err := loadSetupBackup(tx.path, 9999, setupTestVersion); err == nil {
		t.Fatal("wrong card accepted")
	}
	if _, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{}, setupReconciliation{}, nil); err == nil {
		t.Fatal("unresolved backup overwritten")
	}
	mustSetup(t, os.WriteFile(tx.path+".tmp", []byte("interrupted"), 0600))
	mustSetup(t, tx.save())
	if _, err := os.Stat(tx.path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary backup accumulated")
	}
	data, err := os.ReadFile(tx.path)
	mustSetup(t, err)
	mustSetup(t, os.WriteFile(tx.path, bytes.Replace(data, []byte("agent-only"), []byte("all-piv"), 1), 0600))
	if _, err := loadSetupBackup(tx.path, 1234, setupTestVersion); err == nil {
		t.Fatal("corrupt checkpoint accepted")
	}
	mustSetup(t, os.Remove(tx.path))
	mustSetup(t, os.Symlink(filepath.Join(t.TempDir(), "target"), tx.path))
	if tx.save() == nil {
		t.Fatal("followed recovery symlink")
	}
	t.Run("cleanup-failure", func(t *testing.T) {
		tx := prepareObjectTest(t, &setupObjectFake{data: map[uint32][]byte{}}, false)
		tx.b.Phase = "complete"
		mustSetup(t, tx.save())
		mustSetup(t, os.Mkdir(tx.path+".tmp", 0700))
		if removeSetupBackup(tx.path) == nil {
			t.Fatal("expected cleanup failure")
		}
		b, err := loadSetupBackup(tx.path, 1234, setupTestVersion)
		if err != nil || b.Phase != "complete" {
			t.Fatalf("lost completed checkpoint: %v", err)
		}
	})
}

func TestSpecialIDsCannotEnterRecoveryStaging(t *testing.T) {
	for _, tag := range []uint32{0x7e, 0x7f61} {
		for _, field := range []string{"objects", "controls", "remove-order", "restore-order", "on-card-order"} {
			t.Run(fmt.Sprintf("%x/%s", tag, field), func(t *testing.T) {
				card := &setupObjectFake{data: map[uint32][]byte{}}
				if field == "on-card-order" {
					t.Setenv("HOME", t.TempDir())
					raw, err := json.Marshal(setupAllocationOrder{Format: "lugh/allocation-order/v1", Serial: 1234, Objects: []setupOrderedObject{{Tag: tag, SHA256: make([]byte, 32)}}})
					mustSetup(t, err)
					card.data[setupOrderObject] = raw
					if _, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{}, setupReconciliation{}, func(string) (bool, error) { return true, nil }); err == nil || len(card.writes) != 0 || slices.Contains(card.reads, tag) {
						t.Fatal("accepted or accessed special metadata")
					}
					return
				}
				tx := prepareObjectTest(t, card, false)
				switch field {
				case "objects":
					tx.b.Objects[tag] = &setupSavedObject{}
				case "controls":
					tx.b.Controls[tag] = objectDigest(setupObjectValue{})
				case "remove-order":
					tx.b.RemoveOrder = []uint32{tag}
				case "restore-order":
					tx.b.RestoreOrder = []uint32{tag}
				}
				mustSetup(t, tx.save())
				if _, err := loadSetupBackup(tx.path, 1234, setupTestVersion); err == nil {
					t.Fatal("accepted special ID in checkpoint")
				}
			})
		}
	}
}

func TestSetupOrderCapacityRefusedBeforeWrite(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	card := &setupObjectFake{data: map[uint32][]byte{}}
	for i := range 18 {
		card.data[0x5f1000+uint32(i)] = bytes.Repeat([]byte{byte(i)}, 2806)
	}
	plan := setupReconciliation{}
	for _, slot := range pivIdentitySlots() {
		plan.changes = append(plan.changes, setupChange{slot: setupSlot{slotConfig: slotConfig{Slot: slot, Provider: "split"}}, generate: true, newPQ: true})
	}
	if _, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{}, plan, func(string) (bool, error) { return true, nil }); err == nil {
		t.Fatal("oversized order passed preflight")
	}
	path, _ := setupBackupPath(1234)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || len(card.writes) != 0 {
		t.Fatal("capacity refusal followed checkpoint or card mutation")
	}
}

func freshObjectSetupPlan() setupReconciliation {
	sc := setupSlot{
		slotConfig: slotConfig{Slot: piv.SlotAuthentication, Name: "main", Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384},
		Key:        piv.Key{Algorithm: piv.AlgorithmEC384, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever},
	}
	return setupReconciliation{slots: []slotConfig{sc.slotConfig}, changes: []setupChange{{slot: sc, generate: true, newPQ: true}}, cardSlots: map[uint32]setupCardSlot{sc.Slot.Key: {unverifiedEmpty: true}}}
}

func TestFreshSetupDecliningFullInventoryKeepsRecovery(t *testing.T) {
	for _, existingIris := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing-Iris=%t", existingIris), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			plan := freshObjectSetupPlan()
			card := &setupObjectFake{data: map[uint32][]byte{0x5fc109: []byte("protected metadata")}}
			if existingIris {
				card.data[cardPQIrisObject] = append([]byte{0xe1, 0x22, 0xc1, 0x20}, bytes.Repeat([]byte{4}, 32)...)
			}
			var prompts []string
			tx, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{serial: 1234}, plan, func(q string) (bool, error) {
				prompts = append(prompts, q)
				return false, nil
			})
			mustSetup(t, err)
			if !slices.Equal(prompts, []string{promptSetupInventoryQuestion}) || tx.b.Scope != "agent-only" {
				t.Fatalf("unexpected inventory prompts or scope: %q, %s", prompts, tx.b.Scope)
			}
			if len(tx.b.RemoveOrder) != 0 || len(card.reads) != len(knownSetupTags()) || tx.b.Objects[cardPQIrisObject] != nil || tx.b.Objects[0x5fc109] != nil {
				t.Fatal("fresh setup scanned, staged, or exported shared secrets")
			}
			_, err = loadSetupBackup(tx.path, 1234, setupTestVersion)
			mustSetup(t, err)
			mustSetup(t, tx.drain(nil))
			if len(card.writes) != 0 {
				t.Fatal("fresh drain mutated card")
			}
			pending := &enrollmentPins{Version: 1, Serial: 1234, Pending: true}
			mustSetup(t, writeEnrollmentPins(tx, nil, pending, false))
			key, err := ensureCardPQKey(tx, nil)
			mustSetup(t, err)
			defer clear(key)
			inputs, err := tx.seeds(plan.slots, plan, key)
			mustSetup(t, err)
			defer clearSetupPQInputs(inputs)
			b, err := loadSetupBackup(tx.path, 1234, setupTestVersion)
			if err != nil || len(b.Seeds[byte(plan.slots[0].Slot.Key)].Data) == 0 {
				t.Fatalf("new seed was not checkpointed: %v", err)
			}
			_, pins, _ := manifestTestPins(t)
			pins.Serial = 1234
			mustSetup(t, tx.WriteObject(nil, piv.SlotSignature.Object, bytes.Repeat([]byte{3}, 2885)))
			mustSetup(t, writeEnrollmentPins(tx, nil, pins, true))
			if _, ok := card.data[piv.SlotSignature.Object]; ok {
				t.Fatal("large certificate escaped the setup view")
			}
			mustSetup(t, tx.preparePublication())
			mustSetup(t, tx.publish(nil))
			if len(card.writes) == 0 || slices.Index(card.writes, cardManifestObject) != len(card.writes)-1 {
				t.Fatal("the only physical root write must be the final create")
			}
			if len(card.data[piv.SlotSignature.Object]) != 2885 || string(card.data[0x5fc109]) != "protected metadata" {
				t.Fatal("fresh publication lost the certificate or changed protected metadata")
			}
		})
	}
}

func TestSetupInventoryQuestionAndForeignEscalation(t *testing.T) {
	_, cert := legacyAttestationFixture(t)
	foreign := bytes.Repeat([]byte{7}, 2885)
	digest := sha256.Sum256(foreign)
	order, err := json.Marshal(setupAllocationOrder{Format: "lugh/allocation-order/v1", Serial: 1234, Objects: []setupOrderedObject{{Tag: 0x5f4567, SHA256: digest[:]}}})
	mustSetup(t, err)
	cases := []struct {
		name                 string
		data                 map[uint32][]byte
		foreign, replacement bool
	}{
		{"root", map[uint32][]byte{cardManifestObject: []byte("root")}, false, false},
		{"order", map[uint32][]byte{setupOrderObject: []byte(`{"format":"lugh/allocation-order/v1","serial":1234}`)}, false, false},
		{"shard", map[uint32][]byte{cardManifestBank1: []byte("shard")}, false, false},
		{"certificate", map[uint32][]byte{piv.SlotAuthentication.Object: []byte("certificate")}, false, false},
		{"seed", map[uint32][]byte{cardPQDataTag(0x9a): diagnosticHybridObject(t, cert.PublicKey, true)}, false, false},
		{"large", map[uint32][]byte{0x5fc108: bytes.Repeat([]byte{1}, 2806)}, false, false},
		{"keyless-Iris", map[uint32][]byte{cardPQIrisObject: {0xe1, 0}}, false, false},
		{"replacement", nil, false, true},
		{"foreign-order", map[uint32][]byte{setupOrderObject: order, 0x5f4567: foreign}, true, false},
		{"foreign-hybrid", map[uint32][]byte{cardPQDataTag(0x9c): diagnosticHybridObject(t, cert.PublicKey, false)}, true, false},
		{"foreign-cert", map[uint32][]byte{0x5fc10d: []byte("foreign certificate")}, true, false},
		{"owned-hybrid", map[uint32][]byte{cardPQDataTag(0x9c): diagnosticHybridObject(t, cert.PublicKey, true)}, false, false},
	}
	for _, tc := range cases {
		for _, approve := range []bool{false, true} {
			if approve && !tc.foreign {
				continue
			}
			t.Run(fmt.Sprintf("%s/approve=%t", tc.name, approve), func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				plan := freshObjectSetupPlan()
				plan.changes[0].replace = tc.replacement
				card := &setupObjectFake{data: tc.data}
				calls := 0
				var prompt string
				tx, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{serial: 1234}, plan, func(q string) (bool, error) {
					calls++
					prompt = q
					return approve, nil
				})
				if tc.foreign && !approve {
					path, _ := setupBackupPath(1234)
					if err == nil || tx != nil || calls != 1 || prompt != promptSetupForeignInventoryQuestion {
						t.Fatal("foreign evidence did not prompt once for required full scan")
					}
					if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("declined escalation saved a checkpoint")
					}
				} else {
					mustSetup(t, err)
					wantScope, wantPrompt := "agent-only", promptSetupInventoryQuestion
					if tc.foreign {
						wantScope, wantPrompt = "all-piv", promptSetupForeignInventoryQuestion
					}
					if calls != 1 || tx.b.Scope != wantScope || prompt != wantPrompt {
						t.Fatalf("wrong inventory scope, prompt count, or prompt: %d, %s, %q", calls, tx.b.Scope, prompt)
					}
					if tc.name == "foreign-order" && !bytes.Equal(tx.b.Objects[0x5f4567].Original.Data, foreign) {
						t.Fatal("foreign object omitted from full backup")
					}
				}
				if len(card.writes) != 0 {
					t.Fatal("inventory mutated card")
				}
			})
		}
	}
}

func TestSetupInventoryAndIrisConsent(t *testing.T) {
	card := &setupObjectFake{data: map[uint32][]byte{0x5f0000: []byte("first"), 0x5fffff: []byte("last"), 0x5f1234: bytes.Repeat([]byte{3}, 2885), 0x5fc108: bytes.Repeat([]byte{4}, 3052)}}
	values, err := inventorySetupObjects(card, "all-piv")
	mustSetup(t, err)
	if len(card.reads) != 65536 || len(values) != 65536 || slices.Contains(card.reads, uint32(0x7e)) || slices.Contains(card.reads, uint32(0x7f61)) {
		t.Fatal("full scan did not cover exactly the writable namespace")
	}
	for tag, data := range card.data {
		if !values[tag].Present || !bytes.Equal(values[tag].Data, data) {
			t.Fatalf("lost writable object %06x", tag)
		}
	}
	card.readError = errors.New("protected object requires PIN")
	if _, err := inventorySetupObjects(card, "all-piv"); !errors.Is(err, card.readError) {
		t.Fatal("unreadable object treated as absent")
	}
	card.readError = nil
	tx := prepareObjectTest(t, card, true)
	card.data[0x5f1235] = bytes.Repeat([]byte{1}, 2885)
	if tx.validateInventory() == nil || len(card.writes) != 0 {
		t.Fatal("new object accepted during full-scope recovery")
	}
	for _, approve := range []bool{false, true} {
		t.Run(fmt.Sprintf("export=%t", approve), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			raw := bytes.Repeat([]byte{9}, 2885)
			card := &setupObjectFake{data: map[uint32][]byte{cardPQIrisObject: raw}}
			calls := 0
			tx, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{}, setupReconciliation{}, func(string) (bool, error) { calls++; return calls == 1 || approve, nil })
			if calls != 2 || len(card.writes) != 0 {
				t.Fatal("Iris export did not require separate consent")
			}
			if approve {
				if err != nil || !tx.b.IrisExportConsent || !bytes.Equal(tx.b.Objects[cardPQIrisObject].Original.Data, raw) {
					t.Fatalf("consented Iris not preserved: %v", err)
				}
			} else {
				path, _ := setupBackupPath(1234)
				if err == nil {
					t.Fatal("declined Iris export accepted")
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("declined Iris was exported")
				}
			}
		})
	}
}
