package main

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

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
	mutates := len(plan.dropPQ) != 0
	var replacements bool
	var hardwarePQ bool
	for _, change := range plan.changes {
		mutates = mutates || change.generate || change.newPQ || change.adopt != nil
		replacements = replacements || change.replace
		sc := change.slot
		if change.generate {
			if err := validateClassicalSigningGeneration(yk.Version(), cfg, sc); err != nil {
				return err
			}
		}
		hardwarePQ = hardwarePQ || sc.isPaired() || isMLDSAAlgorithm(sc.Algorithm) || sc.Algorithm == algorithmMLKEM768
		if !cfg.ExplicitSlots && (change.generate || change.newPQ) && sc.Purpose == PurposeEncryption &&
			(sc.isSplit() || sc.isPaired() || sc.Algorithm == algorithmMLKEM768) {
			return fmt.Errorf("generating KEM for %s requires the original or an explicit YAML configuration", slotDisplayName(sc.slotConfig))
		}
	}
	storeChange := len(plan.dropPQ) != 0 || slices.ContainsFunc(plan.changes, func(change setupChange) bool { return change.newPQ })
	if err := preflightSetupPQRecords(yk, s.store, plan, storeChange); err != nil {
		return err
	}
	version := yk.Version()
	printSetupProviderWarnings(os.Stdout, version, plan.slots, hardwarePQ ||
		slices.ContainsFunc(plan.slots, func(sc slotConfig) bool { return sc.isPaired() || sc.Provider == "hardware" }))
	printSetupSSHCompatibilityWarning(os.Stdout, version, plan)
	printReconciledClassicalWarnings(os.Stdout, plan)
	if !mutates && s.pins != nil && !s.pins.Pending {
		if old, err := s.pins.configs(); err == nil && slices.Equal(old, plan.slots) {
			fmt.Println("✅ Setup is already complete; no keys or enrollment metadata changed.")
			return printKeptSSHKeys(os.Stdout, plan.changes)
		}
	}
	printSetupChanges(os.Stdout, plan.changes, s.pins, hasConfigFile)
	if replacements {
		if err := confirmSetupReplacement(); err != nil {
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
		if (s.pins == nil || !s.pins.Pending) && yk.SetManagementKey(piv.DefaultManagementKey, piv.DefaultManagementKey) == nil {
			managementKey = setupPINAndManagementKey(yk, storeChange)
		} else {
			fmt.Println("Existing device configuration detected.")
			managementKey = retrieveManagementKey(yk)
		}
		return managementKey
	}
	f, err := applySetupReconciliation(yk, s, plan, authorize, func(sc setupSlot) crypto.PublicKey {
		return generateAndStoreKey(yk, authorize(), sc, cfg.Attestation)
	})
	if err != nil {
		return err
	}
	var configured []slotConfig
	var pq bool
	for _, change := range plan.changes {
		sc := change.slot
		switch {
		case sc.isSplit():
			pq = true
			configured = append(configured, sc.slotConfig)
		case sc.isPaired() || sc.Algorithm == algorithmMLKEM768:
			pq = true
			// A new standalone ML-KEM key was already printed during generation.
			if !sc.componentOnly() && (sc.isPaired() || !change.generate) {
				if err := printConfiguredPublicKey(os.Stdout, yk, sc.slotConfig, cfg.Attestation); err != nil {
					return err
				}
			}
		case isMLDSAAlgorithm(sc.Algorithm):
			pq = true
		}
	}
	if len(configured) != 0 {
		if err := printSetupPQKeys(os.Stdout, yk, f, configured, cfg.Attestation); err != nil {
			return err
		}
	}
	if err := printKeptSSHKeys(os.Stdout, plan.changes); err != nil {
		return err
	}
	// The hints also cover identities this run kept unchanged.
	done := slices.Clone(slots)
	for _, sc := range plan.slots {
		if slices.ContainsFunc(slots, func(s setupSlot) bool { return s.slotConfig == sc }) {
			continue
		}
		pq = pq || sc.isSplit() || sc.isPaired() || sc.PostQuantum == PostQuantumPQ
		kept := setupSlot{slotConfig: sc}
		switch {
		case sc.isPureSoftwareKEM():
		case sc.isSplit():
			kept.TouchPolicy = piv.TouchPolicyAlways // fixed for split identities
		default:
			if info, err := yk.KeyInfo(sc.Slot); err == nil {
				kept.TouchPolicy = info.TouchPolicy
			}
		}
		done = append(done, kept)
	}
	printSetupComplete(os.Stdout, done, pq)
	return nil
}

func printSetupChanges(out io.Writer, changes []setupChange, pins *enrollmentPins, hasConfigFile bool) {
	if pins != nil && len(pins.Slots) != 0 {
		fmt.Fprintln(out, "Existing enrollment found; keeping compatible keys.")
	}
	for i := range changes {
		change := &changes[i]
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
						suite = KeyAlgoMLKEM768X25519
						if pq.slot.KEMCurve == "p384" {
							suite = KeyAlgoMLKEM768P384
						}
					}
					if pq.slot.Name == "" {
						fmt.Fprintf(out, "🔗 %s (paired identity on the base socket)\n", suite)
					} else {
						fmt.Fprintf(out, "🔗 %s (paired %s identity)\n", pq.slot.Name, suite)
					}
					printSetupChange(out, classical, pins, hasConfigFile)
					printSetupChange(out, pq, pins, hasConfigFile)
				}
				continue
			}
		}
		printSetupChange(out, change, pins, hasConfigFile)
	}
}

func printSetupChange(out io.Writer, change *setupChange, pins *enrollmentPins, hasConfigFile bool) {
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
	if pins != nil && !change.replace && !sc.isSplit() && slices.ContainsFunc(pins.Slots, func(old enrollmentSlot) bool {
		return old.Slot == sc.Slot.Key && old.Provider == "split"
	}) {
		fmt.Fprintf(out, "%sℹ️  %s will use the configured non-split identity; its prior encrypted PQ record is preserved.\n", indent, name)
	}
}

func printKeptSSHKeys(out io.Writer, changes []setupChange) error {
	for _, change := range changes {
		sc := change.slot.slotConfig
		if change.public == nil || sc.Purpose != PurposeSignature || sc.isSplit() || sc.isPaired() ||
			sc.PostQuantum == PostQuantumPQ || isMLDSAAlgorithm(setupPublicAlgorithm(change.public)) {
			continue
		}
		key, err := unpairedPublicKey(sc, change.public)
		if err != nil {
			return fmt.Errorf("encoding retained SSH key for %s: %w", slotDisplayName(sc), err)
		}
		if _, err := fmt.Fprintf(out, "\n🔑 Slot %s SSH public key (kept):\n%s", slotDisplayName(sc), ssh.MarshalAuthorizedKey(key)); err != nil {
			return err
		}
	}
	return nil
}

func printReconciledClassicalWarnings(out io.Writer, plan setupReconciliation) {
	for _, sc := range plan.slots {
		var algorithm piv.Algorithm
		if i := slices.IndexFunc(plan.changes, func(change setupChange) bool { return change.slot.slotConfig == sc }); i >= 0 {
			change := plan.changes[i]
			algorithm = change.slot.Algorithm
			if change.public != nil {
				algorithm = setupPublicAlgorithm(change.public)
			}
		} else {
			algorithm = setupPublicAlgorithm(plan.cardSlots[sc.Slot.Key].info.PublicKey)
		}
		printClassicalSetupWarning(out, sc, algorithm)
	}
}
