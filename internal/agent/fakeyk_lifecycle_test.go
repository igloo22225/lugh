package agent

// End-to-end lifecycle, multi-identity routing, attestation, and storage tests
// over the fakeyk harness. The fakeTest* functions are shared with the
// hardware tests, so they only assume a factory-default card in e.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"golang.org/x/crypto/ssh"
)

const lcConfigHeader = "attestation: false\nidentities:\n"

// lcRole is one identity: its socket name, its -dump display name, and the
// SSH key type it must have.
type lcRole struct {
	name, label, alg string
}

// lcTouch is the YAML touch policy: physical test keys run unattended.
func lcTouch(e *fakeEnv) string {
	if e.hardware {
		return "never"
	}
	return "always"
}

func lcTouchPolicy(e *fakeEnv) piv.TouchPolicy {
	if e.hardware {
		return piv.TouchPolicyNever
	}
	return piv.TouchPolicyAlways
}

// lcIdentity renders one identity like the release harness's identity().
func lcIdentity(name, alg, slot, pinPolicy, touch string) string {
	s := fmt.Sprintf("  - name: %s\n    algorithm: %s\n    piv-slot: %q\n    pin-policy: %s\n    touch-policy: %s\n",
		name, alg, slot, pinPolicy, touch)
	if alg == ssh.KeyAlgoECDSA384 {
		s += "    allow-non-pq: true\n"
	}
	return s
}

// lcSkipNative skips on native-PQ firmware (6+ or unresolved 0.0.1), which
// uses paired PQ slots and has no -storage report.
func lcSkipNative(t *testing.T, e *fakeEnv) {
	t.Helper()
	if e.version.Major >= 6 || e.version == (piv.Version{Patch: 1}) {
		t.Skipf("firmware %d.%d.%d uses native PQ slots", e.version.Major, e.version.Minor, e.version.Patch)
	}
}

func lcPIN(e *fakeEnv) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pin
}

// lcSetup runs setup with yaml (on a factory-default card when fresh) and,
// like the release harness, requires that no recovery state remains.
func lcSetup(t *testing.T, e *fakeEnv, yaml string, fresh bool) {
	t.Helper()
	var stdout, stderr string
	var err error
	if fresh {
		stdout, stderr, err = e.setupFreshYAML(yaml, fakeDefaultPIN)
	} else {
		stdout, stderr, err = e.runSetupYAML(yaml)
	}
	if err != nil {
		t.Fatalf("setup: %v\nconfig:\n%s\nstdout:\n%s\nstderr:\n%s", err, yaml, stdout, stderr)
	}
	stagingAssertNoBackup(t, e)
}

// lcDump runs a configless -dump, which reads the layout saved on the card,
// and requires exactly want SSH identities.
func lcDump(t *testing.T, e *fakeEnv, want int) map[string]ssh.PublicKey {
	t.Helper()
	dump, err := e.runDumpConfigless(false)
	if err != nil {
		t.Fatalf("-dump: %v\n%s", err, dump)
	}
	keys, _, err := parseDumpOutput(dump)
	if err != nil {
		t.Fatalf("parsing -dump: %v\n%s", err, dump)
	}
	if len(keys) != want {
		t.Fatalf("-dump lists %d identities, want %d:\n%s", len(keys), want, dump)
	}
	return keys
}

func lcKey(t *testing.T, keys map[string]ssh.PublicKey, label, alg string) ssh.PublicKey {
	t.Helper()
	key, ok := keys[label]
	if !ok {
		t.Fatalf("-dump has no identity %q (have %v)", label, slices.Sorted(maps.Keys(keys)))
	}
	if key.Type() != alg {
		t.Fatalf("identity %q is %s, want %s", label, key.Type(), alg)
	}
	return key
}

// lcSnapshot maps each role's socket name to its public key in a configless
// dump that lists exactly roles.
func lcSnapshot(t *testing.T, e *fakeEnv, roles []lcRole) map[string]ssh.PublicKey {
	t.Helper()
	keys := lcDump(t, e, len(roles))
	snap := make(map[string]ssh.PublicKey, len(roles))
	for _, r := range roles {
		snap[r.name] = lcKey(t, keys, r.label, r.alg)
	}
	return snap
}

func lcSameKeys(t *testing.T, step string, before, after map[string]ssh.PublicKey, names ...string) {
	t.Helper()
	for _, name := range names {
		if !bytes.Equal(before[name].Marshal(), after[name].Marshal()) {
			t.Errorf("%s: identity %q changed unexpectedly", step, name)
		}
	}
}

func lcSockets(t *testing.T, e *fakeEnv) []string {
	t.Helper()
	entries, err := os.ReadDir(e.sockDir)
	if err != nil {
		t.Fatalf("reading socket directory: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.Type()&os.ModeSocket != 0 {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names
}

// lcCheckDaemon requires that d listens on exactly one socket per identity
// in keys and that each socket serves its key cryptographically.
func lcCheckDaemon(t *testing.T, e *fakeEnv, d *fakeDaemon, keys map[string]ssh.PublicKey) {
	t.Helper()
	var want []string
	for name := range keys {
		if name == "" {
			want = append(want, "lugh")
		} else {
			want = append(want, "lugh-"+name)
		}
	}
	slices.Sort(want)
	if got := lcSockets(t, e); !slices.Equal(got, want) {
		t.Errorf("daemon sockets %v, want %v", got, want)
	}
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		verifySocketIdentity(t, d.socketPath(name), keys[name])
	}
}

// lcVerifySockets runs the configless daemon (lugh -l with no config, as the
// release harness does) and checks every identity socket.
func lcVerifySockets(t *testing.T, e *fakeEnv, keys map[string]ssh.PublicKey) {
	t.Helper()
	d, err := e.startDaemonConfigless()
	if err != nil {
		t.Fatalf("starting daemon: %v", err)
	}
	defer d.close()
	lcCheckDaemon(t, e, d, keys)
}

// lcStorage runs -storage with the current PIN and checks the report header.
func lcStorage(t *testing.T, e *fakeEnv) string {
	t.Helper()
	stdout, stderr, err := e.runStorage(lcPIN(e))
	if err != nil {
		t.Fatalf("-storage: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	heading := fmt.Sprintf(msgPIVStorageHeading, e.version.Major, e.version.Minor, e.version.Patch)
	if !strings.HasPrefix(stdout, heading) {
		t.Fatalf("-storage report does not start with %q:\n%s", heading, stdout)
	}
	return stdout
}

// lcRetries reads the PIN retry counter. It first warm-resets the card: on
// 5.x the PIN verified by an earlier -storage run survives LeaveCard
// reconnects, and piv-go's Retries fails while the PIN is verified.
func lcRetries(t *testing.T, e *fakeEnv) int {
	t.Helper()
	rtClearCardSession(t, e)
	yk := e.mustOpenYK()
	defer yk.Close()
	n, err := yk.Retries()
	if err != nil {
		t.Fatalf("reading PIN retries: %v", err)
	}
	return n
}

// lcVerifyAttestation checks a slot certificate against its device
// certificate with the harness's attestation roots.
func lcVerifyAttestation(t *testing.T, e *fakeEnv, device, leaf []byte) *piv.Attestation {
	t.Helper()
	dev, err := decodeAttestationCertificate(string(device))
	if err != nil {
		t.Fatalf("parsing device certificate: %v", err)
	}
	slot, err := decodeAttestationCertificate(string(leaf))
	if err != nil {
		t.Fatalf("parsing slot certificate: %v", err)
	}
	att, err := attestationVerifier.Verify(dev, slot)
	if err != nil {
		t.Fatalf("verifying slot attestation: %v", err)
	}
	return att
}

// lcSlotPolicy reads a slot's key policies from metadata or, before 5.3,
// from its verified attestation. The card connection is exclusive.
func lcSlotPolicy(t *testing.T, e *fakeEnv, slot piv.Slot) (piv.PINPolicy, piv.TouchPolicy) {
	t.Helper()
	yk := e.mustOpenYK()
	defer yk.Close()
	if e.supportsMetadata() {
		info, err := yk.KeyInfo(slot)
		if err != nil {
			t.Fatalf("reading slot %s metadata: %v", slot, err)
		}
		return info.PINPolicy, info.TouchPolicy
	}
	leaf, err := yk.Attest(slot)
	if err != nil {
		t.Fatalf("attesting slot %s: %v", slot, err)
	}
	device, err := yk.AttestationCertificate()
	if err != nil {
		t.Fatalf("reading device certificate: %v", err)
	}
	att, err := attestationVerifier.Verify(device, leaf)
	if err != nil {
		t.Fatalf("verifying slot %s attestation: %v", slot, err)
	}
	return att.PINPolicy, att.TouchPolicy
}

func TestFakeFiveStageLifecycle(t *testing.T) {
	parallelIfSafe(t)
	eachECDHFirmware(t, fakeTestFiveStageLifecycle)
}

// fakeTestFiveStageLifecycle mirrors debug_and_test_yubikey_functionality.sh:
// five setup stages, each followed by a configless public snapshot and
// cryptographic checks of every identity socket (21 in total).
func fakeTestFiveStageLifecycle(t *testing.T, e *fakeEnv) {
	lcSkipNative(t, e)
	if !e.supportsECDH() {
		t.Skip("key agreement is not modeled for this firmware")
	}
	if e.isFragile() {
		e.shortDrainReconnect()
	}
	sign, kem, touch := e.defaultSignAlg(), e.defaultKEMAlg(), lcTouch(e)
	siblingsYAML := lcIdentity("control", sign, "9c", "once", touch) +
		lcIdentity("kem", kem, "9d", "once", touch) +
		lcIdentity("p384", ssh.KeyAlgoECDSA384, "82", "once", touch) +
		lcIdentity("kemp256", pqwire.KeyAlgoMLKEM768P256, "83", "once", touch)
	fresh := lcConfigHeader + lcIdentity("main", sign, "9a", "once", touch)
	expanded := fresh + siblingsYAML
	replaced := lcConfigHeader + lcIdentity("main", kem, "9a", "once", touch) + siblingsYAML

	siblings := []lcRole{
		{"control", "Signature / control", sign},
		{"kem", "KeyManagement / kem", kem},
		{"p384", "Retired(82) / p384", ssh.KeyAlgoECDSA384},
		{"kemp256", "Retired(83) / kemp256", pqwire.KeyAlgoMLKEM768P256},
	}
	siblingNames := []string{"control", "kem", "p384", "kemp256"}
	mainSign := lcRole{"main", "Authentication / main", sign}
	mainKEM := lcRole{"main", "Authentication / main", kem}
	expandedRoles := append([]lcRole{mainSign}, siblings...)
	replacedRoles := append([]lcRole{mainKEM}, siblings...)

	t.Log("stage 1: fresh setup")
	e.resetApprovals()
	lcSetup(t, e, fresh, true)
	freshKeys := lcSnapshot(t, e, []lcRole{mainSign})
	lcVerifySockets(t, e, freshKeys)

	t.Log("stage 2: expand signing + KEM + classical P-384 + P-256 KEM")
	e.approveNonPQ()
	lcSetup(t, e, expanded, false)
	e.resetApprovals()
	expandedKeys := lcSnapshot(t, e, expandedRoles)
	lcSameKeys(t, "fresh -> expanded", freshKeys, expandedKeys, "main")
	expandedStorage := lcStorage(t, e)
	lcVerifySockets(t, e, expandedKeys)

	t.Log("stage 3: identical setup / idempotence")
	// No approvals: an identical run must not ask for any destructive change.
	lcSetup(t, e, expanded, false)
	repeatedKeys := lcSnapshot(t, e, expandedRoles)
	lcSameKeys(t, "expanded -> repeated", expandedKeys, repeatedKeys, append([]string{"main"}, siblingNames...)...)
	if repeatedStorage := lcStorage(t, e); repeatedStorage != expandedStorage {
		t.Errorf("storage report changed on identical setup:\nexpanded:\n%s\nrepeated:\n%s", expandedStorage, repeatedStorage)
	}
	lcVerifySockets(t, e, repeatedKeys)

	t.Log("stage 4: replace 9a signing with KEM")
	e.approveReplacement()
	lcSetup(t, e, replaced, false)
	e.resetApprovals()
	replacedKeys := lcSnapshot(t, e, replacedRoles)
	if _, ok := replacedKeys["main"].(*pqwire.KEMPublicKey); !ok {
		t.Fatalf("9a is %T after replacement, want a KEM identity", replacedKeys["main"])
	}
	lcSameKeys(t, "repeated -> replaced", repeatedKeys, replacedKeys, siblingNames...)
	lcVerifySockets(t, e, replacedKeys)

	t.Log("stage 5: replace 9a KEM with signing")
	e.approveReplacement()
	lcSetup(t, e, expanded, false)
	e.resetApprovals()
	restoredKeys := lcSnapshot(t, e, expandedRoles)
	if bytes.Equal(restoredKeys["main"].Marshal(), freshKeys["main"].Marshal()) {
		t.Error("9a signing identity was not regenerated after the KEM replacement")
	}
	lcSameKeys(t, "replaced -> restored", replacedKeys, restoredKeys, siblingNames...)
	lcVerifySockets(t, e, restoredKeys)
}

// TestFakeSigningOnlyLifecycle covers the profiles without modeled key
// agreement with signing identities only.
func TestFakeSigningOnlyLifecycle(t *testing.T) {
	parallelIfSafe(t)
	fws := []*fakeyk.Firmware{fakeyk.Firmware437, fakeyk.Firmware437NotSupported, fakeyk.Firmware571}
	eachFirmware(t, fws, func(t *testing.T, e *fakeEnv) {
		if e.isFragile() {
			e.shortDrainReconnect()
		}
		sign, touch := e.defaultSignAlg(), lcTouch(e)
		siblingsYAML := lcIdentity("control", sign, "9c", "once", touch) +
			lcIdentity("p384", ssh.KeyAlgoECDSA384, "82", "once", touch)
		fresh := lcConfigHeader + lcIdentity("main", sign, "9a", "once", touch)
		expanded := fresh + siblingsYAML
		// The PIN policy is immutable on the card, so a new one needs a new key.
		replaced := lcConfigHeader + lcIdentity("main", sign, "9a", "always", touch) + siblingsYAML
		mainRole := lcRole{"main", "Authentication / main", sign}
		roles := []lcRole{mainRole, {"control", "Signature / control", sign}, {"p384", "Retired(82) / p384", ssh.KeyAlgoECDSA384}}
		siblingNames := []string{"control", "p384"}

		t.Log("stage 1: fresh signing")
		lcSetup(t, e, fresh, true)
		freshKeys := lcSnapshot(t, e, []lcRole{mainRole})
		lcVerifySockets(t, e, freshKeys)

		t.Log("stage 2: expand with second signing and classical P-384")
		e.approveNonPQ()
		lcSetup(t, e, expanded, false)
		e.resetApprovals()
		expandedKeys := lcSnapshot(t, e, roles)
		lcSameKeys(t, "fresh -> expanded", freshKeys, expandedKeys, "main")
		expandedStorage := lcStorage(t, e)
		lcVerifySockets(t, e, expandedKeys)

		t.Log("stage 3: identical setup / idempotence")
		lcSetup(t, e, expanded, false)
		repeatedKeys := lcSnapshot(t, e, roles)
		lcSameKeys(t, "expanded -> repeated", expandedKeys, repeatedKeys, "main", "control", "p384")
		if repeatedStorage := lcStorage(t, e); repeatedStorage != expandedStorage {
			t.Errorf("storage report changed on identical setup:\nexpanded:\n%s\nrepeated:\n%s", expandedStorage, repeatedStorage)
		}
		lcVerifySockets(t, e, repeatedKeys)

		t.Log("stage 4: replace 9a signing with fresh signing")
		if pin, _ := lcSlotPolicy(t, e, piv.SlotAuthentication); pin != piv.PINPolicyOnce {
			t.Fatalf("9a PIN policy %v before replacement, want once", pin)
		}
		e.approveReplacement()
		lcSetup(t, e, replaced, false)
		e.resetApprovals()
		replacedKeys := lcSnapshot(t, e, roles)
		if bytes.Equal(replacedKeys["main"].Marshal(), repeatedKeys["main"].Marshal()) {
			t.Error("9a signing identity was not regenerated")
		}
		lcSameKeys(t, "repeated -> replaced", repeatedKeys, replacedKeys, siblingNames...)
		pin, touchPolicy := lcSlotPolicy(t, e, piv.SlotAuthentication)
		if pin != piv.PINPolicyAlways || touchPolicy != lcTouchPolicy(e) {
			t.Errorf("replaced 9a policies %v/%v, want always/%v", pin, touchPolicy, lcTouchPolicy(e))
		}
		lcVerifySockets(t, e, replacedKeys)
	})
}

// TestFakeConfigRequiresAndRouting enrolls one conditional multi-profile
// config on every profile and checks which identities exist, their sockets,
// and how skip-touch and emoji reach the touch notification.
func TestFakeConfigRequiresAndRouting(t *testing.T) {
	parallelIfSafe(t)
	// Expected identities per profile, independent of lugh's capability
	// checks: pre57 before 5.7, ed25519 from 5.7, x25519 (ops) on non-FIPS
	// 5.7+, and fips on FIPS 5.7+ only.
	p384, ed25519 := pqwire.KeyAlgoMLDSA87P384, pqwire.KeyAlgoMLDSA44ED25519
	baseP384 := lcRole{"", "Authentication", p384}
	baseEd25519 := lcRole{"", "Authentication", ed25519}
	sigRole := lcRole{"Signature", "Signature", p384}
	opsRole := lcRole{"ops", "Retired(82) / ops", ed25519}
	fipsRole := lcRole{"fips", "Retired(83) / fips", p384}
	wantRoles := map[*fakeyk.Firmware][]lcRole{
		fakeyk.Firmware437:             {baseP384, sigRole},
		fakeyk.Firmware437NotSupported: {baseP384, sigRole},
		fakeyk.Firmware524:             {baseP384, sigRole},
		fakeyk.Firmware542FIPS:         {baseP384, sigRole},
		fakeyk.Firmware543FIPS:         {baseP384, sigRole},
		fakeyk.Firmware571:             {baseEd25519, sigRole, opsRole},
		fakeyk.Firmware574:             {baseEd25519, sigRole, opsRole},
		fakeyk.Firmware574FIPS:         {baseEd25519, sigRole, fipsRole},
	}
	eachSoftwareFirmware(t, func(t *testing.T, e *fakeEnv) {
		if e.isFragile() {
			e.shortDrainReconnect()
		}
		touch := lcTouch(e)
		yaml := "identities:\n" +
			fmt.Sprintf("  - name: \"\"\n    requires: pre57\n    emoji: \"🔑\"\n    algorithm: %s\n    piv-slot: \"9a\"\n    touch-policy: %s\n", pqwire.KeyAlgoMLDSA87P384, touch) +
			fmt.Sprintf("  - name: \"\"\n    requires: ed25519\n    emoji: \"🔑\"\n    algorithm: %s\n    piv-slot: \"9a\"\n    touch-policy: %s\n", pqwire.KeyAlgoMLDSA44ED25519, touch) +
			fmt.Sprintf("  - algorithm: %s\n    piv-slot: \"9c\"\n    skip-touch: true\n", pqwire.KeyAlgoMLDSA87P384) +
			fmt.Sprintf("  - name: ops\n    requires: x25519\n    algorithm: %s\n    piv-slot: \"82\"\n    touch-policy: %s\n", pqwire.KeyAlgoMLDSA44ED25519, touch) +
			fmt.Sprintf("  - name: fips\n    requires: fips\n    algorithm: %s\n    piv-slot: \"83\"\n    touch-policy: %s\n", pqwire.KeyAlgoMLDSA87P384, touch)

		roles, ok := wantRoles[e.fw]
		if !ok {
			t.Fatalf("no expected identities for firmware %s", e.fw)
		}
		hasOps := slices.Contains(roles, opsRole)

		lcSetup(t, e, yaml, true)
		keys := lcSnapshot(t, e, roles)

		d, err := e.startDaemonYAML(yaml)
		if err != nil {
			t.Fatalf("starting daemon: %v", err)
		}
		lcCheckDaemon(t, e, d, keys)

		signVia := func(name string) (touches int, notes []slotConfig) {
			t.Helper()
			e.resetNotified()
			before := e.card.Touches()
			c, done := d.dial(name)
			defer done()
			verifySignOp(t, c, keys[name], []byte("lugh routing "+name))
			return e.card.Touches() - before, e.notified()
		}
		touches, notes := signVia("")
		if touches == 0 || len(notes) == 0 {
			t.Errorf("base identity: %d touches, %d notifications; want a touch and its notification", touches, len(notes))
		}
		for _, sc := range notes {
			if sc.Name != "" || sc.Emoji != "🔑" {
				t.Errorf("base identity notification for %q with emoji %q, want \"\" with 🔑", sc.Name, sc.Emoji)
			}
		}
		if touches, notes := signVia("Signature"); touches != 0 || len(notes) != 0 {
			t.Errorf("skip-touch identity: %d touches, notifications %+v; want none", touches, notes)
		}
		if hasOps {
			touches, notes := signVia("ops")
			if touches == 0 || len(notes) == 0 {
				t.Errorf("ops identity: %d touches, %d notifications; want a touch and its notification", touches, len(notes))
			}
			for _, sc := range notes {
				if sc.Name != "ops" || sc.Emoji != "" {
					t.Errorf("ops notification for %q with emoji %q, want ops without emoji", sc.Name, sc.Emoji)
				}
			}
		}
		d.close()

		if _, tp := lcSlotPolicy(t, e, piv.SlotSignature); tp != piv.TouchPolicyNever {
			t.Errorf("skip-touch identity has touch policy %v, want never", tp)
		}
		if _, tp := lcSlotPolicy(t, e, piv.SlotAuthentication); tp != lcTouchPolicy(e) {
			t.Errorf("base identity has touch policy %v, want %v", tp, lcTouchPolicy(e))
		}
		// The saved layout alone (no config) serves the same named sockets.
		lcVerifySockets(t, e, keys)
	})
}

func TestFakeDumpAttestationVerify(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, fakeTestDumpAttestationVerify)
}

// fakeTestDumpAttestationVerify checks -dump attestation bundles and their
// offline -verify-attestation round trip.
func fakeTestDumpAttestationVerify(t *testing.T, e *fakeEnv) {
	lcSkipNative(t, e)
	if e.isFragile() {
		e.shortDrainReconnect()
	}
	sign, touch := e.defaultSignAlg(), lcTouch(e)
	yaml := lcConfigHeader + lcIdentity("sign", sign, "9a", "once", touch) +
		lcIdentity("p384", ssh.KeyAlgoECDSA384, "82", "once", touch)
	e.approveNonPQ()
	lcSetup(t, e, yaml, true)
	e.resetApprovals()

	dump, err := e.runDumpConfigless(true)
	if err != nil {
		t.Fatalf("-dump with attestation: %v\n%s", err, dump)
	}
	keys, atts, err := parseDumpOutput(dump)
	if err != nil {
		t.Fatalf("parsing -dump: %v\n%s", err, dump)
	}
	const signLabel, p384Label = "Authentication / sign", "Retired(82) / p384"
	if len(keys) != 2 || len(atts) != 2 {
		t.Fatalf("-dump lists %d keys and %d attestations, want 2 each:\n%s", len(keys), len(atts), dump)
	}
	signKey := lcKey(t, keys, signLabel, sign)
	p384Key := lcKey(t, keys, p384Label, ssh.KeyAlgoECDSA384)
	if !strings.Contains(dump, "\nAttestation ("+signLabel+msgAttestClassicalComponentOnly+"): ") {
		t.Errorf("hybrid attestation is not labeled as classical component only:\n%s", dump)
	}
	if !strings.Contains(dump, "\nAttestation ("+p384Label+"): ") {
		t.Errorf("standalone P-384 attestation missing or qualified:\n%s", dump)
	}

	composite, ok := signKey.(*pqwire.CompositePublicKey)
	if !ok {
		t.Fatalf("hybrid identity is %T", signKey)
	}
	signClassical, err := ssh.NewPublicKey(composite.Classical())
	if err != nil {
		t.Fatalf("converting hybrid classical component: %v", err)
	}
	p384Slot, _ := piv.RetiredKeyManagementSlot(0x82)
	for _, tc := range []struct {
		label string
		slot  piv.Slot
		want  ssh.PublicKey // the key the slot certificate must certify
	}{
		{signLabel, piv.SlotAuthentication, signClassical},
		{p384Label, p384Slot, p384Key},
	} {
		parts := strings.Split(atts[tc.label], "|")
		if len(parts) != 2 {
			t.Errorf("%s attestation has %d parts, want leaf|device", tc.label, len(parts))
			continue
		}
		leaf, err := verifyAttestationPair(atts[tc.label])
		if err != nil {
			t.Errorf("%s attestation pair: %v", tc.label, err)
			continue
		}
		leafKey, err := ssh.NewPublicKey(leaf.PublicKey)
		if err != nil || !bytes.Equal(leafKey.Marshal(), tc.want.Marshal()) {
			t.Errorf("%s attestation certifies a different key (%v)", tc.label, err)
		}
		att := lcVerifyAttestation(t, e, []byte(parts[1]), []byte(parts[0]))
		if att.Slot != tc.slot || att.PINPolicy != piv.PINPolicyOnce || att.TouchPolicy != lcTouchPolicy(e) {
			t.Errorf("%s attestation: slot %v, policies %v/%v; want %v, once/%v",
				tc.label, att.Slot, att.PINPolicy, att.TouchPolicy, tc.slot, lcTouchPolicy(e))
		}
		if e.version.Major >= 5 && att.Serial != e.serial {
			t.Errorf("%s attestation serial %d, want %d", tc.label, att.Serial, e.serial)
		}
	}

	dir := t.TempDir()
	write := func(name string, lines ...string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
		return path
	}
	keyLine := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

	pairs := write("p384.att", atts[p384Label])
	var out bytes.Buffer
	if err := verifyAttestations(pairs, write("p384.pub", keyLine(p384Key)), &out); err != nil {
		t.Fatalf("verifying standalone P-384 attestation: %v", err)
	}
	p384Leaf, err := verifyAttestationPair(atts[p384Label])
	if err != nil {
		t.Fatalf("P-384 attestation pair: %v", err)
	}
	wantMatch := fmt.Sprintf(msgAttestVerifyMatch, 1, 1, describeAttestationLeaf(p384Leaf))
	if !strings.Contains(out.String(), wantMatch) || !strings.Contains(out.String(), msgAttestVerifyConsistency) ||
		!strings.Contains(wantMatch, "slot 82") {
		t.Errorf("verification output %q, want %q and the consistency notice", out.String(), wantMatch)
	}

	// Both attestations against keys in another order, with comments.
	out.Reset()
	if err := verifyAttestations(write("all.att", "# lugh -dump", atts[signLabel], atts[p384Label]),
		write("all.pub", keyLine(p384Key)+" p384", keyLine(signClassical)+" sign"), &out); err != nil {
		t.Errorf("verifying both attestations: %v", err)
	}

	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ssh.NewPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	badKeys := write("other.pub", keyLine(otherKey))
	out.Reset()
	err = verifyAttestations(pairs, badKeys, &out)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf(msgAttestVerifyNoUnmatchedKey, badKeys)) {
		t.Errorf("mismatched public key: err = %v, want %q", err, fmt.Sprintf(msgAttestVerifyNoUnmatchedKey, badKeys))
	}
	if strings.Contains(out.String(), msgAttestVerifyConsistency) {
		t.Errorf("mismatched public key reported consistency: %q", out.String())
	}

	// A slot certificate is not an issuer: the P-384 leaf does not verify
	// against the hybrid's leaf.
	signLeafB64, _, _ := strings.Cut(atts[signLabel], "|")
	p384LeafB64, _, _ := strings.Cut(atts[p384Label], "|")
	err = verifyAttestations(write("forged.att", p384LeafB64+"|"+signLeafB64), write("forged.pub", keyLine(p384Key)), &out)
	if wantErr := strings.TrimSuffix(msgAttestVerifyLeafVerification, ": %w"); err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Errorf("forged issuer: err = %v, want %q", err, wantErr)
	}
}

// lcAPDURecorder records every command APDU sent through a wrapped backend.
type lcAPDURecorder struct {
	mu   sync.Mutex
	cmds [][]byte
}

func (r *lcAPDURecorder) add(cmd []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, bytes.Clone(cmd))
}

func (r *lcAPDURecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.cmds)
}

func (r *lcAPDURecorder) commands() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.cmds)
}

type lcRecordingBackend struct {
	smartcard.Backend
	rec *lcAPDURecorder
}

func (b lcRecordingBackend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return lcRecordingConn{Conn: c, rec: b.rec}, nil
}

type lcRecordingConn struct {
	smartcard.Conn
	rec *lcAPDURecorder
}

func (c lcRecordingConn) Transmit(cmd []byte) ([]byte, error) {
	c.rec.add(cmd)
	return c.Conn.Transmit(cmd)
}

// lcIsPINVerify reports a VERIFY of the PIV PIN with a PIN (not the empty
// retry-counter query).
func lcIsPINVerify(cmd []byte) bool {
	return len(cmd) > 5 && cmd[1] == 0x20 && cmd[3] == 0x80
}

// lcReadsObject reports a GET DATA for the three-byte object tag.
func lcReadsObject(cmd []byte, tag uint32) bool {
	return len(cmd) > 5 && cmd[1] == 0xcb &&
		bytes.Contains(cmd[5:], []byte{0x5c, 0x03, byte(tag >> 16), byte(tag >> 8), byte(tag)})
}

type lcStorageRow struct {
	label                     string
	cert, data, public, total int
}

// lcStorageRows parses the -storage table, keyed by slot.
func lcStorageRows(t *testing.T, report string) map[string]lcStorageRow {
	t.Helper()
	rows := make(map[string]lcStorageRow)
	inTable := false
	for line := range strings.Lines(report) {
		line = strings.TrimSuffix(line, "\n")
		if !inTable {
			inTable = strings.HasPrefix(line, "SLOT ")
			continue
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			t.Fatalf("malformed storage row %q", line)
		}
		var n [4]int
		for i, s := range f[len(f)-4:] {
			v, err := strconv.Atoi(s)
			if err != nil {
				t.Fatalf("malformed storage row %q: %v", line, err)
			}
			n[i] = v
		}
		rows[f[0]] = lcStorageRow{label: strings.Join(f[1:len(f)-4], " "), cert: n[0], data: n[1], public: n[2], total: n[3]}
	}
	if !inTable {
		t.Fatalf("storage report has no table:\n%s", report)
	}
	return rows
}

// lcStorageVersionToken is a card reporting only a version.
type lcStorageVersionToken struct{ v piv.Version }

func (s lcStorageVersionToken) Version() piv.Version { return s.v }

func (lcStorageVersionToken) Serial() (uint32, error) {
	return 0, errors.New("unexpected serial read")
}

func (lcStorageVersionToken) KeyInfo(piv.Slot) (piv.KeyInfo, error) {
	return piv.KeyInfo{}, errors.New("unexpected metadata read")
}

func TestFakeStorageReport(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, fakeTestStorageReport)

	t.Run("unsupported firmware", func(t *testing.T) {
		parallelIfSafe(t)
		for _, v := range []piv.Version{{Patch: 1}, {Major: 6}, {Major: 7, Minor: 1}} {
			var out bytes.Buffer
			err := printPIVStorage(&out, lcStorageVersionToken{v}, func() error {
				t.Errorf("firmware %v: PIN requested", v)
				return nil
			})
			want := fmt.Sprintf(msgPIVStorageFirmwareRequired, v.Major, v.Minor, v.Patch)
			if err == nil || err.Error() != want || out.Len() != 0 {
				t.Errorf("firmware %v: err = %v, output %q; want %q and no report", v, err, out.String(), want)
			}
		}
	})

	t.Run(fakeyk.Firmware600Beta.String(), func(t *testing.T) {
		parallelIfSafe(t)
		if hardwarePQEnabled {
			t.Skip("software build only: hardware builds resolve native firmware")
		}
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		yk := e.mustOpenYK()
		version := yk.Version()
		retries, err := yk.Retries()
		yk.Close()
		if err != nil {
			t.Fatalf("reading PIN retries: %v", err)
		}
		if version != (piv.Version{Patch: 1}) {
			t.Fatalf("beta firmware reports %v, want 0.0.1", version)
		}
		if _, err := preflightSetup(version, defaultSplitSigningSlots()); err == nil || err.Error() != setupMsgUnresolvedFirmware {
			t.Errorf("preflightSetup: err = %v, want %q", err, setupMsgUnresolvedFirmware)
		}
		if stdout, _, err := e.runSetupConfigless(); err == nil || !strings.Contains(err.Error(), msgConfigDevelopmentFirmwareBuild) {
			t.Errorf("configless setup: err = %v, want %q\n%s", err, msgConfigDevelopmentFirmwareBuild, stdout)
		}
		explicit := lcConfigHeader + lcIdentity("main", pqwire.KeyAlgoMLDSA44ED25519, "9a", "once", "always")
		if stdout, _, err := e.runSetupYAML(explicit); err == nil || !strings.Contains(err.Error(), msgConfigDevelopmentFirmwareBuild) {
			t.Errorf("explicit setup: err = %v, want %q\n%s", err, msgConfigDevelopmentFirmwareBuild, stdout)
		}
		stdout, stderr, err := e.runStorage(lcPIN(e))
		if want := fmt.Sprintf(msgPIVStorageFirmwareRequired, 0, 0, 1); err == nil || err.Error() != want {
			t.Errorf("-storage: err = %v, want %q", err, want)
		}
		if stdout != "" || strings.Contains(stderr, msgPIVStoragePINPrompt) {
			t.Errorf("-storage on 0.0.1 printed %q and prompted %q", stdout, stderr)
		}
		if q := e.confirmQuestions(); len(q) != 0 {
			t.Errorf("rejected setup asked %q", q)
		}

		// The card is untouched: factory PIN and retries, no layout, no keys.
		yk = e.mustOpenYK()
		defer yk.Close()
		if n, err := yk.Retries(); err != nil || n != retries {
			t.Errorf("PIN retries %d (%v), want %d", n, err, retries)
		}
		if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
			t.Errorf("factory PIN no longer verifies: %v", err)
		}
		if _, err := yk.ReadObject(cardManifestObject); !errors.Is(err, piv.ErrNotFound) {
			t.Errorf("enrollment manifest after rejected setup: %v", err)
		}
		if _, err := yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
			t.Errorf("9a certificate after rejected setup: %v", err)
		}
	})
}

// fakeTestStorageReport checks the -storage report after setup: per-slot
// sizes, PIN handling, and repeatability.
func fakeTestStorageReport(t *testing.T, e *fakeEnv) {
	lcSkipNative(t, e)
	if e.isFragile() {
		e.shortDrainReconnect()
	}
	sign, touch := e.defaultSignAlg(), lcTouch(e)
	yaml := lcConfigHeader + lcIdentity("main", sign, "9a", "once", touch) +
		lcIdentity("p384", ssh.KeyAlgoECDSA384, "82", "once", touch)
	e.approveNonPQ()
	lcSetup(t, e, yaml, true)
	e.resetApprovals()
	keysBefore := lcDump(t, e, 2)
	pin := lcPIN(e)

	// Record the APDUs around the single PIN prompt.
	rec := new(lcAPDURecorder)
	e.mu.Lock()
	prev := e.backend
	e.mu.Unlock()
	e.wrapBackend(func(b smartcard.Backend) smartcard.Backend { return lcRecordingBackend{Backend: b, rec: rec} })
	var promptAt []int
	var stdout, stderr bytes.Buffer
	err := runPIVStorageWithClient(e.pivClient(), &stdout, &stderr, func() ([]byte, error) {
		promptAt = append(promptAt, rec.count())
		return []byte(pin), nil
	})
	e.setBackend(prev)
	if err != nil {
		t.Fatalf("-storage: %v\n%s", err, stderr.String())
	}
	report := stdout.String()
	if len(promptAt) != 1 || strings.Count(stderr.String(), msgPIVStoragePINPrompt) != 1 {
		t.Fatalf("-storage prompted %d times (stderr %q), want once", len(promptAt), stderr.String())
	}
	cmds := rec.commands()
	before, after := cmds[:promptAt[0]], cmds[promptAt[0]:]
	if !slices.ContainsFunc(before, func(c []byte) bool { return lcReadsObject(c, piv.SlotAuthentication.Object) }) ||
		!slices.ContainsFunc(before, func(c []byte) bool { return lcReadsObject(c, cardManifestObject) }) {
		t.Error("public slot and manifest objects were not read before the PIN prompt")
	}
	if slices.ContainsFunc(before, lcIsPINVerify) {
		t.Error("PIN verified before the prompt")
	}
	verifyAt := slices.IndexFunc(after, lcIsPINVerify)
	if verifyAt < 0 {
		t.Fatal("prompted PIN was never verified")
	}
	for _, tag := range pivPINProtectedTags {
		reads := func(c []byte) bool { return lcReadsObject(c, tag) }
		if slices.ContainsFunc(before, reads) || slices.ContainsFunc(after[:verifyAt], reads) {
			t.Errorf("protected object %#06x read before PIN verification", tag)
		}
		if !slices.ContainsFunc(after[verifyAt:], reads) {
			t.Errorf("protected object %#06x not read after PIN verification", tag)
		}
	}

	rows := lcStorageRows(t, report)
	if got := slices.Sorted(maps.Keys(rows)); !slices.Equal(got, []string{"82", "9a"}) {
		t.Errorf("storage rows %v, want 82 and 9a:\n%s", got, report)
	}
	// Before 5.3 there is no slot metadata, so key presence is unverified.
	mainLabel, p384Label := `Authentication / "main"`, `Retired / "p384"`
	if !e.supportsMetadata() {
		mainLabel += " (key not verified)"
		p384Label += " (key not verified)"
	}
	if r := rows["9a"]; r.label != mainLabel || r.cert == 0 || r.data == 0 || r.total != r.cert+r.data+r.public {
		t.Errorf("9a storage row %+v: want label %q with certificate and slot data", r, mainLabel)
	}
	if r := rows["82"]; r.label != p384Label || r.cert == 0 || r.total != r.cert+r.data+r.public {
		t.Errorf("82 storage row %+v: want label %q with a certificate", r, p384Label)
	}
	if !strings.Contains(report, strings.TrimSuffix(msgPIVStorageProtectedObjects, "%d bytes\n")) {
		t.Errorf("report lacks protected object bytes:\n%s", report)
	}

	if again := lcStorage(t, e); again != report {
		t.Errorf("repeated -storage differs:\nfirst:\n%s\nsecond:\n%s", report, again)
	}

	retries := lcRetries(t, e)
	wrong := "11223344"
	if wrong == pin {
		wrong = "44332211"
	}
	out, errOut, err := e.runStorage(wrong)
	if err == nil || !strings.Contains(err.Error(), strings.TrimSuffix(msgPIVStorageUnlock, ": %w")) {
		t.Errorf("wrong PIN: err = %v, want an unlock failure", err)
	}
	if out != "" || strings.Count(errOut, msgPIVStoragePINPrompt) != 1 {
		t.Errorf("wrong PIN printed %q, prompted %q", out, errOut)
	}
	if n := lcRetries(t, e); n != retries-1 {
		t.Errorf("PIN retries %d after one wrong PIN, want %d", n, retries-1)
	}
	out, _, err = e.runStorage(fakePINCancel)
	if err == nil || !strings.Contains(err.Error(), strings.TrimSuffix(msgPIVStorageReadPIN, ": %w")) || out != "" {
		t.Errorf("cancelled PIN: err = %v, output %q", err, out)
	}
	if n := lcRetries(t, e); n != retries-1 {
		t.Errorf("PIN retries %d after a cancelled PIN, want %d", n, retries-1)
	}
	if again := lcStorage(t, e); again != report {
		t.Errorf("-storage after a wrong PIN differs:\nfirst:\n%s\nafter:\n%s", report, again)
	}
	if n := lcRetries(t, e); n != retries {
		t.Errorf("PIN retries %d after the correct PIN, want %d", n, retries)
	}
	keysAfter := lcDump(t, e, 2)
	for label, key := range keysBefore {
		if after, ok := keysAfter[label]; !ok || !bytes.Equal(after.Marshal(), key.Marshal()) {
			t.Errorf("identity %q changed after -storage runs", label)
		}
	}
}
