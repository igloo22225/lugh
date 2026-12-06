package agent

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"filippo.io/yubikey-agent/internal/pqwire"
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
		return setupState{}, fmt.Errorf("reading YubiKey serial: %w", err)
	}
	if serial == 0 {
		return setupState{}, errors.New("YubiKey has no usable serial")
	}
	s := setupState{serial: serial}
	s.pins, err = readEnrollmentPinsForSetup(yk, serial, true)
	if err != nil && !errors.Is(err, piv.ErrNotFound) {
		return setupState{}, err
	}
	if s.pins == nil {
		untracked, err := hasUntrackedCardPQSeed(yk)
		if err != nil {
			return setupState{}, err
		}
		if untracked {
			return setupState{}, errors.New("the YubiKey has sealed PQ seeds without enrollment metadata; refusing to replace its keys")
		}
	}
	if s.pins != nil && len(s.pins.Records) != 0 {
		s.store, err = cardPQLayout(s.pins)
		if err != nil {
			return setupState{}, err
		}
	}
	return s, nil
}

func runSetupReconciliation(yk *piv.YubiKey, slots []setupSlot, cfg parsedConfig, hasConfigFile bool) error {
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
	printSetupSkipped(os.Stdout, plan.changes)
	mutates := len(plan.dropPQ) != 0
	var replacements bool
	var hardwarePQ bool
	for _, change := range plan.changes {
		mutates = mutates || change.generate || change.newPQ || change.adopt != nil
		replacements = replacements || change.replace
		sc := change.slot
		hardwarePQ = hardwarePQ || sc.isPaired()
		migratingSplit := s.pins != nil && sc.isPaired() && slices.ContainsFunc(s.pins.Slots, func(old enrollmentSlot) bool {
			return old.Provider == "split" && (old.Slot == sc.Slot.Key || old.Slot == sc.PairedSlot.Key)
		})
		resumingNative := s.pins != nil && sc.isPaired() && slices.ContainsFunc(s.pins.NativeReplacements, func(pair nativeReplacement) bool {
			return uint32(pair.PQ) == sc.Slot.Key || uint32(pair.Classical) == sc.Slot.Key
		})
		if !cfg.ExplicitSlots && !migratingSplit && !resumingNative && (change.generate || change.newPQ) && sc.Purpose == PurposeEncryption &&
			(sc.isSplit() || sc.isPaired()) {
			return fmt.Errorf("generating KEM for %s requires the original or an explicit YAML configuration", slotDisplayName(sc.slotConfig))
		}
	}
	if setupOnlySkipped(plan, s.pins, mutates) {
		return nil
	}
	storeChange := len(plan.dropPQ) != 0 || slices.ContainsFunc(plan.changes, func(change setupChange) bool { return change.newPQ })
	if err := preflightSetupPQRecords(yk, s.store, plan, storeChange); err != nil {
		return err
	}
	version := yk.Version()
	printSetupProviderWarnings(os.Stdout, version, plan.slots, hardwarePQ ||
		slices.ContainsFunc(plan.slots, func(sc slotConfig) bool { return sc.isPaired() || sc.Provider == "hardware" }))
	if !mutates && s.pins != nil && !s.pins.Pending {
		if old, err := s.pins.configs(); err == nil && samePinnedLayout(old, plan.slots) {
			fmt.Println("✅ Setup is already complete; no keys or enrollment metadata changed.")
			return printSetupIdentities(os.Stdout, yk, s.store, plan.changes, cfg.Attestation)
		}
	}
	printSetupChanges(os.Stdout, plan.changes, s.pins, hasConfigFile)
	if !cfg.ExplicitSlots && s.pins == nil && len(slots) > 1 && slots[0].slotConfig == upstreamLegacySlot {
		if err := confirmUpstreamUpgrade(); err != nil {
			return err
		}
	}
	if replacements {
		if err := confirmSetupReplacement(); err != nil {
			return err
		}
	}
	var defaultMgmtKeyChecked, defaultMgmtKey bool
	isDefaultMgmtKey := func() bool {
		if !defaultMgmtKeyChecked {
			defaultMgmtKeyChecked = true
			defaultMgmtKey = hasDefaultManagementKey(yk)
		}
		return defaultMgmtKey
	}
	if unverified := unverifiedPre53Slots(plan); len(unverified) > 0 && s.pins == nil && !isDefaultMgmtKey() {
		if err := confirmUnverifiedPre53Slots(unverified, hasConfigFile); err != nil {
			return err
		}
	}
	var managementKey []byte
	defer func() { clear(managementKey) }()
	authorize := func() []byte {
		if managementKey != nil {
			return managementKey
		}
		// Pending publication must reuse the current credentials, never try
		// the factory management key or change the PIN on retry.
		if (s.pins == nil || !s.pins.Pending) && isDefaultMgmtKey() {
			managementKey = setupPINAndManagementKey(yk, planNeedsIrisKey(yk, s, plan))
		} else {
			fmt.Println("Existing device configuration detected.")
			managementKey = retrieveManagementKey(yk)
		}
		return managementKey
	}
	index, err := applySetupReconciliation(yk, s, plan, authorize, func(sc setupSlot) crypto.PublicKey {
		return generateAndStoreKey(yk, authorize(), sc)
	})
	if err != nil {
		return err
	}
	err = printSetupIdentities(os.Stdout, yk, index, plan.changes, cfg.Attestation)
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
		if slices.ContainsFunc(done, func(s setupSlot) bool { return setupIdentityOf(s.slotConfig) == setupIdentityOf(sc) }) {
			continue
		}
		kept := setupSlot{slotConfig: sc}
		if info, err := yk.KeyInfo(sc.Slot); err == nil {
			kept.TouchPolicy = info.TouchPolicy
		}
		done = append(done, kept)
	}
	printSetupComplete(os.Stdout, done)
	return nil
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
	if checker, ok := any(yk).(interface{ HasDefaultManagementKey() bool }); ok {
		return checker.HasDefaultManagementKey()
	}
	return yk.SetManagementKey(piv.DefaultManagementKey, piv.DefaultManagementKey) == nil
}

func printSetupSkipped(out io.Writer, changes []setupChange) {
	for _, change := range changes {
		if change.skip {
			fmt.Fprintf(out, "⚠️  %s: Non-PQ safe key generation is no longer supported.\n", slotDisplayName(change.slot.slotConfig))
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
		fmt.Fprintln(out, "Existing enrollment found; keeping matching identities.")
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
					suite := pq.slot.signatureSuite()
					if pq.slot.Purpose == PurposeEncryption {
						suite = pqwire.KeyAlgoMLKEM768X25519
						if pq.slot.KEMCurve == "p384" {
							suite = pqwire.KeyAlgoMLKEM768P384
						}
					}
					if pq.slot.Name == "" {
						fmt.Fprintf(out, "🔗 %s (paired identity on the base socket)\n", suite)
					} else {
						fmt.Fprintf(out, "🔗 %s (paired %s identity)\n", pq.slot.Name, suite)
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
			detail = " (Ed25519, classical)"
		case piv.AlgorithmX25519:
			detail = " (X25519, classical)"
		case piv.AlgorithmEC384:
			detail = " (P-384, classical)"
		case algorithmMLDSA44:
			detail = " (ML-DSA-44, post-quantum)"
		case algorithmMLDSA87:
			detail = " (ML-DSA-87, post-quantum)"
		case algorithmMLKEM768:
			detail = " (ML-KEM-768, post-quantum)"
		}
	} else {
		name = slotDisplayName(sc)
	}
	switch {
	case change.replace:
		fmt.Fprintf(out, "%s⚠️  Replace %s%s: %s\n", indent, name, detail, change.reason)
	case change.generate || change.newPQ:
		if hasConfigFile || sc.isPaired() || sc.Slot != piv.SlotAuthentication {
			fmt.Fprintf(out, "%s➕ Add %s%s\n", indent, name, detail)
		}
	default:
		fmt.Fprintf(out, "%s🔑 Keep %s%s\n", indent, name, detail)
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
			return fmt.Errorf("encoding retained public key for %s: %w", slotDisplayName(sc), err)
		}
		keyMsg := "SSH public key"
		if sc.Purpose == PurposeEncryption {
			keyMsg = "encryption public key [not usable for SSH login]"
		}
		if _, err := fmt.Fprintf(out, "\n🔑 Slot %s %s (kept):\n%s", slotDisplayName(sc), keyMsg, ssh.MarshalAuthorizedKey(key)); err != nil {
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
