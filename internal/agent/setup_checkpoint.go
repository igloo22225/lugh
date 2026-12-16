package agent

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
)

// Persist the approved plan, rather than running the planner against changed
// keys or a subsequently edited YAML file. Public keys use ordinary SPKI DER.
type setupSavedChange struct {
	Config                                  slotConfig
	Key                                     piv.Key
	Public                                  []byte
	Certificate                             []byte
	Adopt, Previous                         *pqRecord
	Generate, NewPQ, Replace, Skip          bool
	StaleCertificate, ReplaceExternalHybrid bool
}

type setupSavedPlan struct {
	Pins                               *enrollmentPins
	Store                              *pqIndex
	Slots                              []slotConfig
	Changes                            []setupSavedChange
	DropPQ                             map[byte]bool
	RecoverPQ                          map[byte]int
	RecoveringManifest, PendingChecked bool
}

type setupSavedKey struct {
	Old, New                     []byte
	OldPolicy                    piv.Key
	Target                       piv.Key
	Generate                     bool
	Started                      bool
	Retried                      bool
	KnownPolicy, UnverifiedEmpty bool
}

func publicDER(pub crypto.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, nil
	}
	return x509.MarshalPKIXPublicKey(pub)
}

func parseSavedPublic(der []byte) (crypto.PublicKey, error) {
	if len(der) == 0 {
		return nil, nil
	}
	return x509.ParsePKIXPublicKey(der)
}

func (b *setupBackup) savePlan(s setupState, p setupReconciliation) error {
	b.Plan = setupSavedPlan{Pins: s.pins, Store: s.store, Slots: p.slots, DropPQ: p.dropPQ,
		RecoverPQ: p.recoverPQ, RecoveringManifest: p.recoveringManifest, PendingChecked: p.pendingChecked}
	for id, state := range p.cardSlots {
		pub, err := publicDER(state.info.PublicKey)
		if err != nil {
			return err
		}
		if existing := b.Keys[id]; existing != nil {
			if !bytes.Equal(existing.Old, pub) {
				return errors.New(setupMsgApprovedKeyChanged)
			}
			continue
		}
		b.Keys[id] = &setupSavedKey{Old: pub, OldPolicy: piv.Key{Algorithm: state.info.Algorithm,
			PINPolicy: state.info.PINPolicy, TouchPolicy: state.info.TouchPolicy},
			KnownPolicy: state.knownPolicy, UnverifiedEmpty: state.unverifiedEmpty}
	}
	for _, c := range p.changes {
		pub, err := publicDER(c.public)
		if err != nil {
			return err
		}
		x := setupSavedChange{Config: c.slot.slotConfig, Key: c.slot.Key, Public: pub, Adopt: c.adopt, Previous: c.previous,
			Generate: c.generate, NewPQ: c.newPQ, Replace: c.replace, Skip: c.skip,
			StaleCertificate: c.staleCertificate, ReplaceExternalHybrid: c.replaceExternalHybrid}
		if c.certificate != nil {
			x.Certificate = bytes.Clone(c.certificate.Raw)
		}
		b.Plan.Changes = append(b.Plan.Changes, x)
		k := b.Keys[c.slot.Slot.Key]
		if k == nil {
			k = &setupSavedKey{}
			b.Keys[c.slot.Slot.Key] = k
		}
		if k.Started && (!c.generate || k.Target != c.slot.Key) {
			return errors.New(setupMsgCannotChangePendingKeygen)
		}
		k.Generate, k.Target = c.generate, c.slot.Key
	}
	return nil
}

func (t *setupObjects) checkpointPlan(s setupState, p setupReconciliation) error {
	if err := preflightSetupOrder(t.b.Serial, nil, t.b.Objects, p); err != nil {
		return err
	}
	if err := t.b.savePlan(s, p); err != nil {
		return err
	}
	return t.save()
}

func (b *setupBackup) plan() (setupState, setupReconciliation, error) {
	s := setupState{serial: b.Serial, pins: b.Plan.Pins, store: b.Plan.Store}
	p := setupReconciliation{slots: b.Plan.Slots, dropPQ: b.Plan.DropPQ, recoverPQ: b.Plan.RecoverPQ,
		cardSlots: make(map[uint32]setupCardSlot), recoveringManifest: b.Plan.RecoveringManifest, pendingChecked: b.Plan.PendingChecked}
	if err := checkSetupLayout(p.slots); err != nil {
		return s, p, err
	}
	for id, k := range b.Keys {
		if _, ok := lookupSlotID(id); !ok || k == nil {
			return s, p, errors.New(setupMsgInvalidSavedKeySlot)
		}
		pub, err := parseSavedPublic(k.Old)
		if err != nil {
			return s, p, err
		}
		p.cardSlots[id] = setupCardSlot{occupied: pub != nil, knownPolicy: k.KnownPolicy, unverifiedEmpty: k.UnverifiedEmpty,
			info: piv.KeyInfo{PublicKey: pub, Algorithm: k.OldPolicy.Algorithm, PINPolicy: k.OldPolicy.PINPolicy, TouchPolicy: k.OldPolicy.TouchPolicy}}
	}
	for _, x := range b.Plan.Changes {
		pub, err := parseSavedPublic(x.Public)
		if err != nil {
			return s, p, err
		}
		c := setupChange{slot: setupSlot{slotConfig: x.Config, Key: x.Key}, public: pub, adopt: x.Adopt, previous: x.Previous,
			generate: x.Generate, newPQ: x.NewPQ, replace: x.Replace, skip: x.Skip,
			staleCertificate: x.StaleCertificate, replaceExternalHybrid: x.ReplaceExternalHybrid}
		if len(x.Certificate) != 0 {
			c.certificate, err = x509.ParseCertificate(x.Certificate)
			if err != nil {
				return s, p, err
			}
		}
		p.changes = append(p.changes, c)
	}
	return s, p, nil
}

type setupSavedSeed struct {
	Suite  string
	Sealed bool
	Data   []byte // nonce || AES-GCM ciphertext; plaintext only for PIN-never
}

func (t *setupObjects) seedAAD(slot byte, suite string) []byte {
	return []byte(fmt.Sprintf("lugh/setup-recovery/v1/%s/%d/%02x/%s", t.b.Operation, t.b.Serial, slot, suite))
}

func (t *setupObjects) seeds(slots []slotConfig, plan setupReconciliation, key []byte) ([]pqInput, error) {
	if err := t.reconcileIris(); err != nil {
		return nil, err
	}
	var inputs []pqInput
	for _, sc := range slots {
		slot := byte(sc.Slot.Key)
		sealed := true
		for _, c := range plan.changes {
			if c.slot.Slot == sc.Slot {
				sealed = c.slot.PINPolicy != piv.PINPolicyNever
			}
		}
		saved, ok := t.b.Seeds[slot]
		if !ok {
			fresh, err := makeSetupPQSeeds([]slotConfig{sc})
			if err != nil {
				clearSetupPQInputs(inputs)
				return nil, err
			}
			saved = setupSavedSeed{Suite: sc.pqSuite(), Sealed: sealed, Data: bytes.Clone(fresh[0].Seed)}
			clearSetupPQInputs(fresh)
			if sealed {
				aead, err := pqGCM(key)
				if err != nil {
					clear(saved.Data)
					clearSetupPQInputs(inputs)
					return nil, err
				}
				nonce := make([]byte, aead.NonceSize())
				if _, err := rand.Read(nonce); err != nil {
					clear(saved.Data)
					clearSetupPQInputs(inputs)
					return nil, err
				}
				plain := saved.Data
				saved.Data = aead.Seal(nonce, nonce, plain, t.seedAAD(slot, saved.Suite))
				clear(plain)
			}
			t.b.Seeds[slot] = saved
			if err := t.save(); err != nil {
				clearSetupPQInputs(inputs)
				return nil, err
			}
		}
		if saved.Suite != sc.pqSuite() || saved.Sealed != sealed {
			clearSetupPQInputs(inputs)
			return nil, errors.New(setupMsgSavedSeedPolicyMismatch)
		}
		var seed []byte
		if sealed {
			aead, err := pqGCM(key)
			if err != nil {
				clearSetupPQInputs(inputs)
				return nil, err
			}
			if len(saved.Data) < aead.NonceSize()+aead.Overhead() {
				clearSetupPQInputs(inputs)
				return nil, errors.New(setupMsgTruncatedRecoverySeed)
			}
			seed, err = aead.Open(nil, saved.Data[:aead.NonceSize()], saved.Data[aead.NonceSize():], t.seedAAD(slot, saved.Suite))
			if err != nil {
				clearSetupPQInputs(inputs)
				return nil, fmt.Errorf(setupMsgOpenRecoverySeed, err)
			}
		} else {
			seed = bytes.Clone(saved.Data)
		}
		inputs = append(inputs, pqInput{Slot: slot, Seed: seed})
	}
	return inputs, nil
}

// Unrelated imported keys cannot be attested on old firmware. Their objects
// are preserved exactly, but a certificate is not proof of their private key.
// Every enrolled identity and every selected destructive operation still needs
// independent hardware verification.
func (b *setupBackup) keyNeedsVerification(id uint32) bool {
	for _, sc := range b.Plan.Slots {
		if sc.Slot.Key == id || sc.PairedSlot.Key == id {
			return true
		}
	}
	for _, c := range b.Plan.Changes {
		if c.Config.Slot.Key == id && (c.Generate || c.NewPQ || c.Adopt != nil || c.Previous != nil) {
			return true
		}
	}
	return b.Plan.DropPQ[byte(id)]
}

var errAmbiguousSetupKey = errors.New(setupMsgAmbiguousSetupKey)

// Attestation proves device/slot/public key, not which operation generated it.
// A saved intent plus matching policies cannot attribute an unrecorded key.
func (t *setupObjects) validateKeys(card runtimeToken) error {
	ambiguous, err := t.checkKeys(card)
	if err != nil {
		return err
	}
	for id := range ambiguous {
		return ambiguousSetupKey(id)
	}
	return nil
}

func ambiguousSetupKey(id uint32) error {
	return fmt.Errorf(setupMsgAmbiguousSetupKeyDetail, errAmbiguousSetupKey, id)
}

// Collect candidates without adopting any. An unrelated mismatch must be found
// before we ask about even one ambiguous generation result.
func (t *setupObjects) checkKeys(card runtimeToken) (map[uint32][]byte, error) {
	ambiguous := make(map[uint32][]byte)
	for id, k := range t.b.Keys {
		if !k.KnownPolicy && !k.Generate && !k.Started && len(k.New) == 0 && !t.b.keyNeedsVerification(id) {
			continue // Object preservation only, never an identity assertion.
		}
		slot, _ := lookupSlotID(id)
		info, err := splitKeyInfo(card, t.b.Serial)(slot)
		if errors.Is(err, piv.ErrNotFound) && len(k.Old) == 0 && len(k.New) == 0 {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf(setupMsgVerifyRecoveryKey, id, err)
		}
		pub, err := publicDER(info.PublicKey)
		if err != nil {
			return nil, err
		}
		if len(k.New) != 0 {
			if !bytes.Equal(pub, k.New) || info.PINPolicy != k.Target.PINPolicy || info.TouchPolicy != k.Target.TouchPolicy {
				return nil, fmt.Errorf(setupMsgRecordedReplacementKeyChanged, id)
			}
			continue
		}
		if bytes.Equal(pub, k.Old) {
			if k.KnownPolicy && (info.PINPolicy != k.OldPolicy.PINPolicy || info.TouchPolicy != k.OldPolicy.TouchPolicy) {
				return nil, fmt.Errorf(setupMsgRecoveryKeyPoliciesChanged, id)
			}
			continue
		}
		if k.Generate && k.Started {
			if setupPublicAlgorithm(info.PublicKey) != k.Target.Algorithm || info.PINPolicy != k.Target.PINPolicy || info.TouchPolicy != k.Target.TouchPolicy {
				return nil, fmt.Errorf(setupMsgUncheckpointedKeyMismatch, id)
			}
			ambiguous[id] = pub
			continue
		}
		return nil, fmt.Errorf(setupMsgUnexplainedKeyChange, id)
	}
	return ambiguous, nil
}

func setupPublicFingerprint(der []byte) string {
	if len(der) == 0 {
		return setupMsgNoPreviousPublicKey
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Called only by affected -setup resume. Approval is operator attribution, not
// cryptographic proof of which process generated the key. Nothing is persisted
// until all controls, all other keys, and all confirmations have passed.
// verifyPIN restores PIN verification after pre-5.3 attestation calls;
// confirm is injected so recovery tests can stub interactive approval prompts.
func (t *setupObjects) approveAmbiguousKeys(card runtimeToken, verifyPIN func() error, confirm func(string) (bool, error)) error {
	if !needsSetupObjectStaging(card.Version()) || card.Version() != t.b.Firmware {
		return errors.New(setupMsgGenerationGapFirmwareRequired)
	}
	ambiguous, err := t.checkKeys(card)
	if err != nil {
		return err
	}
	if verifyPIN != nil {
		if err := verifyPIN(); err != nil {
			return err
		}
	}
	if err := t.validateInventory(); err != nil {
		return err
	}
	if len(ambiguous) == 0 {
		return nil
	}
	if t.b.Phase != "applying" || t.b.Intent != nil {
		return errors.New(setupMsgUncheckpointedKeyOutsidePhase)
	}
	var ids []uint32
	for id := range ambiguous {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if confirm == nil {
			return ambiguousSetupKey(id)
		}
		question := fmt.Sprintf(promptSetupAmbiguousKeyQuestion, t.b.Serial, id, setupPublicFingerprint(t.b.Keys[id].Old), setupPublicFingerprint(ambiguous[id]))
		approved, err := confirm(question)
		if err != nil {
			return fmt.Errorf(setupMsgAmbiguousKeyApprovalUnavailable, ambiguousSetupKey(id), err)
		}
		if !approved {
			return fmt.Errorf(setupMsgAmbiguousKeyNotApproved, ambiguousSetupKey(id))
		}
	}
	// The exclusive card session remains held across the prompt. Still check
	// the exact approved public bytes and controls again before checkpointing.
	current, err := t.checkKeys(card)
	if err != nil {
		return err
	}
	if len(current) != len(ambiguous) {
		return errors.New(setupMsgHardwareKeysChangedDuringConfirm)
	}
	for id, pub := range ambiguous {
		if !bytes.Equal(current[id], pub) {
			return fmt.Errorf(setupMsgKeyChangedDuringConfirm, id)
		}
	}
	if verifyPIN != nil {
		if err := verifyPIN(); err != nil {
			return err
		}
	}
	if err := t.validateObjects(); err != nil {
		return err
	}
	for id, pub := range ambiguous {
		t.b.Keys[id].New = bytes.Clone(pub)
	}
	if err := t.save(); err != nil {
		for id := range ambiguous {
			t.b.Keys[id].New = nil
		}
		return err
	}
	return nil
}

type setupKeyGenerator interface {
	runtimeToken
	GenerateKey([]byte, piv.Slot, piv.Key) (crypto.PublicKey, error)
}

func (t *setupObjects) generate(card setupKeyGenerator, sc setupSlot, mgmt []byte) (crypto.PublicKey, error) {
	k := t.b.Keys[sc.Slot.Key]
	if k == nil || !k.Generate || k.Target != sc.Key {
		return nil, errors.New(setupMsgKeyGenerationDiffersApproval)
	}
	if sc.isSplit() {
		if _, ok := t.b.Seeds[byte(sc.Slot.Key)]; !ok {
			return nil, errors.New(setupMsgSeedMustBeDurable)
		}
	}
	if len(k.New) != 0 {
		return parseSavedPublic(k.New)
	}
	if k.Started {
		if err := t.validateKeys(card); err != nil {
			return nil, err
		}
		if k.Retried {
			return nil, errors.New(setupMsgKeyGenerationNoProgress)
		}
		k.Retried = true
	}
	k.Started = true
	if err := t.save(); err != nil {
		return nil, err
	}
	pub, err := card.GenerateKey(mgmt, sc.Slot, sc.Key)
	if err != nil {
		return nil, err
	} // Stop; only a new setup may reconcile a lost reply.
	k.New, err = publicDER(pub)
	if err != nil {
		return nil, err
	}
	if err := t.save(); err != nil {
		return nil, err
	}
	return pub, nil
}
