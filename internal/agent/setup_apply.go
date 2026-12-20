package agent

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

type setupState struct {
	serial uint32
	pins   *enrollmentPins
	store  *pqIndex
}

func loadSetupState(yk runtimeToken) (setupState, error) {
	serial, err := yk.Serial()
	if err != nil {
		return setupState{}, fmt.Errorf(setupMsgReadSerial, err)
	}
	if serial == 0 {
		return setupState{}, errors.New(msgNoUsableSerial)
	}
	s := setupState{serial: serial}
	s.pins, err = readEnrollmentPinsForSetup(yk, serial, true)
	if err != nil && !errors.Is(err, piv.ErrNotFound) {
		return setupState{}, err
	}
	if s.pins != nil && len(s.pins.Records) != 0 {
		s.store, err = cardPQLayout(s.pins)
		if err != nil {
			return setupState{}, err
		}
	}
	return s, nil
}

func runSetupReconciliation(yk *setupDevice, slots []setupSlot, cfg parsedConfig, hasConfigFile bool) error {
	s, err := loadSetupState(yk)
	if err != nil {
		return err
	}
	plan, err := planSetupReconciliation(yk, s.serial, slots, s.pins, s.store)
	if err != nil {
		return err
	}
	if err := preparePendingSetupRecovery(yk, s, &plan); err != nil {
		return err
	}
	out := yk.out()
	printSetupSkipped(out, plan.changes)
	mutates := len(plan.dropPQ) != 0
	var replacements bool
	var hardwarePQ bool
	var newNonPQ []slotConfig
	for _, change := range plan.changes {
		mutates = mutates || change.generate || change.newPQ || change.adopt != nil
		replacements = replacements || change.replace
		sc := change.slot
		if change.generate && sc.isClassicalP384() {
			newNonPQ = append(newNonPQ, sc.slotConfig)
		}
		hardwarePQ = hardwarePQ || sc.isPaired()
		migratingSplit := s.pins != nil && sc.isPaired() && slices.ContainsFunc(s.pins.Slots, func(old enrollmentSlot) bool {
			return old.Provider == "split" && (old.Slot == sc.Slot.Key || old.Slot == sc.PairedSlot.Key)
		})
		resumingNative := s.pins != nil && sc.isPaired() && slices.ContainsFunc(s.pins.NativeReplacements, func(pair nativeReplacement) bool {
			return uint32(pair.PQ) == sc.Slot.Key || uint32(pair.Classical) == sc.Slot.Key
		})
		if !cfg.ExplicitSlots && !migratingSplit && !resumingNative && (change.generate || change.newPQ) && sc.Purpose == PurposeEncryption &&
			(sc.isSplit() || sc.isPaired()) {
			return fmt.Errorf(setupMsgKEMConfigurationRequired, slotDisplayName(sc.slotConfig))
		}
	}
	if len(plan.omittedClassicalP384) == 0 && setupOnlySkipped(plan, s.pins, mutates) {
		return nil
	}
	storeChange := len(plan.dropPQ) != 0 || slices.ContainsFunc(plan.changes, func(change setupChange) bool { return change.newPQ })
	if err := preflightSetupPQRecords(yk, s.store, plan, storeChange); err != nil {
		if replacements {
			printSetupChanges(out, plan.changes, s.pins, hasConfigFile)
		}
		return err
	}
	version := yk.Version()
	printSetupProviderWarnings(out, version, plan.slots, hardwarePQ ||
		slices.ContainsFunc(plan.slots, func(sc slotConfig) bool { return sc.isPaired() || sc.Provider == "hardware" }))
	if !mutates && s.pins != nil && !s.pins.Pending {
		if old, err := s.pins.configs(); err == nil && samePinnedLayout(old, plan.slots) {
			fmt.Fprintln(out, setupMsgAlreadyComplete)
			return printSetupIdentities(out, yk, s.store, plan.changes, cfg.Attestation)
		}
	}
	if _, _, err := preflightApplySetup(yk, s, plan); err != nil {
		return err
	}
	printSetupChanges(out, plan.changes, s.pins, hasConfigFile)
	if len(plan.omittedClassicalP384) != 0 {
		names := make([]string, 0, len(plan.omittedClassicalP384))
		for _, slot := range plan.omittedClassicalP384 {
			names = append(names, slot.String())
		}
		confirmed, err := yk.confirm(fmt.Sprintf(setupMsgOmittedClassicalP384Prompt, strings.Join(names, ", ")))
		if err != nil {
			return err
		}
		if !confirmed {
			return errors.New(setupMsgOmittedClassicalP384Declined)
		}
		if setupOnlySkipped(plan, s.pins, mutates) {
			return nil
		}
	}
	if plan.recoveringManifest {
		fmt.Fprintln(out, setupMsgRecoveringManifest)
	} else if !cfg.ExplicitSlots && s.pins == nil && len(slots) > 1 && slots[0].slotConfig == upstreamLegacySlot {
		if err := yk.confirmUpstreamUpgrade(); err != nil {
			return err
		}
	}
	if replacements {
		if err := yk.confirmReplacement(); err != nil {
			return err
		}
	}
	if len(newNonPQ) > 0 {
		if err := yk.confirmNonPQ(newNonPQ); err != nil {
			return err
		}
	}
	isDefaultMgmtKey := sync.OnceValue(func() bool {
		// Resuming publication must reuse the current credentials without a write probe.
		return !plan.recoveringManifest && (s.pins == nil || !s.pins.Pending) && hasDefaultManagementKey(yk.YubiKey)
	})
	if unverified := unverifiedPre53Slots(plan); len(unverified) > 0 && s.pins == nil && !isDefaultMgmtKey() {
		if err := yk.confirmUnverifiedPre53(unverified, hasConfigFile); err != nil {
			return err
		}
	}
	stageObjects := needsSetupObjectStaging(version) && !plan.recoveringManifest
	if stageObjects && isDefaultMgmtKey() {
		if err := checkStagingDefaultCredentials(yk.YubiKey); err != nil {
			return err
		}
	}
	var managementKey []byte
	defer func() { clear(managementKey) }()
	authorize := func() ([]byte, error) {
		if managementKey != nil {
			return managementKey, nil
		}
		var err error
		if isDefaultMgmtKey() {
			managementKey, err = yk.setupPINAndManagementKey(stageObjects)
		} else {
			fmt.Fprintln(out, setupMsgExistingDevice)
			managementKey, err = yk.retrieveManagementKey()
		}
		return managementKey, err
	}
	plan.confirmPendingRekey = pendingRekeyConfirmation(out, yk.confirmReplacement)
	var index *pqIndex
	if stageObjects {
		// Pre-5.3 Serial and attestation calls would clear PIN authorization before inventory.
		mgmt, err := authorize()
		if err != nil {
			return err
		}
		yk.objects, err = prepareSetupObjects(yk.YubiKey, s.serial, version, s, plan, yk.confirm)
		if err != nil {
			return err
		}
		index, err = applyRecoverableSetup(yk, s, plan, mgmt)
		if err != nil {
			return err
		}
	} else {
		index, err = applySetupReconciliation(yk, s, plan, authorize, func(sc setupSlot) (crypto.PublicKey, error) {
			mgmt, err := authorize()
			if err != nil {
				return nil, err
			}
			return generateAndStoreKey(yk.YubiKey, mgmt, sc)
		})
		if err != nil {
			return err
		}
	}
	err = printSetupIdentities(out, yk, index, plan.changes, cfg.Attestation)
	if err != nil {
		return err
	}
	// The hints also cover identities this run kept unchanged.
	done := make([]setupSlot, 0, len(plan.changes))
	for _, change := range plan.changes {
		if change.skip {
			continue
		}
		done = append(done, change.slot)
	}
	for _, sc := range plan.slots {
		if slices.ContainsFunc(done, func(s setupSlot) bool { return s.Slot.Key == sc.Slot.Key }) {
			continue
		}
		kept := setupSlot{slotConfig: sc}
		if state, ok := plan.cardSlots[sc.Slot.Key]; ok && state.knownPolicy {
			kept.TouchPolicy = state.info.TouchPolicy
		} else if !ok && supportsKeyInfo(yk) {
			if info, err := yk.KeyInfo(sc.Slot); err == nil {
				kept.TouchPolicy = info.TouchPolicy
			}
		}
		done = append(done, kept)
	}
	printSetupComplete(out, done)
	return nil
}

// The callback itself is not serialized. Fresh setup and saved-plan recovery
// install the same approval behavior without replanning from current YAML.
// confirm is injected so recovery tests can drive approval without stdin.
func pendingRekeyConfirmation(out io.Writer, confirm func() error) func(slotConfig, string) error {
	return func(slot slotConfig, oldSuite string) error {
		if _, err := fmt.Fprintf(out, setupMsgPendingRekeyWarning, slot.Slot.Key, oldSuite, slot.pqSuite()); err != nil {
			return err
		}
		return confirm()
	}
}

func unverifiedPre53Slots(plan setupReconciliation) []slotConfig {
	var slots []slotConfig
	for _, change := range plan.changes {
		if change.generate && !change.replace && plan.cardSlots[change.slot.Slot.Key].unverifiedEmpty {
			slots = append(slots, change.slot.slotConfig)
		}
	}
	return slots
}

func hasDefaultManagementKey(yk *piv.YubiKey) bool {
	return yk.SetManagementKey(piv.DefaultManagementKey, piv.DefaultManagementKey) == nil
}

func printSetupSkipped(out io.Writer, changes []setupChange) {
	for _, change := range changes {
		if change.skip {
			fmt.Fprintf(out, setupMsgSkippedClassical, slotDisplayName(change.slot.slotConfig))
		}
	}
}

func setupOnlySkipped(plan setupReconciliation, pins *enrollmentPins, mutates bool) bool {
	if mutates || len(plan.changes) == 0 || slices.ContainsFunc(plan.changes, func(change setupChange) bool { return !change.skip }) {
		return false
	}
	if pins == nil {
		return true
	}
	if pins.Pending {
		return false
	}
	old, err := pins.configs()
	return err == nil && samePinnedLayout(old, plan.slots)
}

func samePinnedLayout(a, b []slotConfig) bool {
	return slices.EqualFunc(a, b, func(a, b slotConfig) bool {
		a.Emoji, b.Emoji = "", ""
		return a == b
	})
}

func printSetupIdentities(out io.Writer, yk attestationToken, index *pqIndex, changes []setupChange, attestation bool) error {
	var configured []slotConfig
	for _, change := range changes {
		if change.skip {
			continue
		}
		sc := change.slot
		switch {
		case sc.isSplit():
			configured = append(configured, sc.slotConfig)
		case sc.isPaired():
			if !sc.componentOnly() {
				if err := printConfiguredPublicKey(out, yk, sc.slotConfig, attestation); err != nil {
					return err
				}
			}
		case sc.isClassicalP384():
			if change.generate {
				if err := printConfiguredPublicKey(out, yk, sc.slotConfig, attestation); err != nil {
					return err
				}
			}
		}
	}
	if len(configured) != 0 {
		if err := printSetupPQKeys(out, yk, index, configured, attestation); err != nil {
			return err
		}
	}
	return printKeptSSHKeys(out, yk, changes, attestation)
}

func printSetupChanges(out io.Writer, changes []setupChange, pins *enrollmentPins, hasConfigFile bool) {
	if pins != nil && len(pins.Slots) != 0 {
		fmt.Fprintln(out, setupMsgExistingEnrollment)
	}
	for i := range changes {
		change := &changes[i]
		if change.skip {
			continue
		}
		sc := change.slot.slotConfig
		if sc.isPaired() {
			peer := -1
			for j := range changes {
				if changes[j].slot.Slot == sc.PairedSlot && changes[j].slot.PairedSlot == sc.Slot {
					peer = j
					break
				}
			}
			if peer >= 0 {
				if peer > i {
					classical, pq := change, &changes[peer]
					if !sc.componentOnly() {
						classical, pq = pq, classical
					}
					suite := pq.slot.pqSuite()
					if pq.slot.Name == "" {
						fmt.Fprintf(out, setupMsgPairedBaseIdentity, suite)
					} else {
						fmt.Fprintf(out, setupMsgPairedNamedIdentity, pq.slot.Name, suite)
					}
					printSetupChange(out, classical, hasConfigFile)
					printSetupChange(out, pq, hasConfigFile)
				}
				continue
			}
		}
		printSetupChange(out, change, hasConfigFile)
	}
}

func printSetupChange(out io.Writer, change *setupChange, hasConfigFile bool) {
	sc := change.slot.slotConfig
	var indent, name, detail string
	if sc.isPaired() {
		indent, name = "    ", sc.Slot.String()
		switch change.slot.Algorithm {
		case piv.AlgorithmEd25519:
			detail = setupMsgPairEd25519Detail
		case piv.AlgorithmX25519:
			detail = setupMsgPairX25519Detail
		case piv.AlgorithmEC256:
			detail = setupMsgPairP256Detail
		case piv.AlgorithmEC384:
			detail = setupMsgPairP384Detail
		case algorithmMLDSA44:
			detail = setupMsgPairMLDSA44Detail
		case algorithmMLDSA87:
			detail = setupMsgPairMLDSA87Detail
		case algorithmMLKEM768:
			detail = setupMsgPairMLKEM768Detail
		}
	} else {
		name = slotDisplayName(sc)
		if sc.isClassicalP384() {
			detail = setupMsgClassicalP384Detail
		}
	}
	switch {
	case change.replace:
		fmt.Fprintf(out, setupMsgReplaceIdentity, indent, name, detail, change.reason)
	case change.generate || change.newPQ:
		if hasConfigFile || sc.isPaired() || sc.Slot != piv.SlotAuthentication {
			fmt.Fprintf(out, setupMsgAddIdentity, indent, name, detail)
		}
	default:
		fmt.Fprintf(out, setupMsgKeepIdentity, indent, name, detail)
	}
}

func printKeptSSHKeys(out io.Writer, yk attestationSource, changes []setupChange, attestation bool) error {
	for _, change := range changes {
		sc := change.slot.slotConfig
		if change.public == nil || sc.isSplit() || sc.isPaired() {
			continue
		}
		if sc.Purpose != PurposeSignature && (!attestation || yk == nil) {
			continue
		}
		key, err := unpairedPublicKey(sc, change.public)
		if err != nil {
			return fmt.Errorf(setupMsgEncodeRetainedKey, slotDisplayName(sc), err)
		}
		keyMsg := setupMsgSSHPublicKey
		if sc.Purpose == PurposeEncryption {
			keyMsg = setupMsgEncryptionPublicKey
		}
		if _, err := fmt.Fprintf(out, setupMsgKeptPublicKey, slotDisplayName(sc), keyMsg, ssh.MarshalAuthorizedKey(key)); err != nil {
			return err
		}
		if attestation && yk != nil {
			if err := printIdentityAttestation(out, yk, sc); err != nil {
				return err
			}
		}
	}
	return nil
}
