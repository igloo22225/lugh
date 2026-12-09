package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/go-piv/piv-go/v2/piv"
)

// There is one current checkpoint, not a log. Originals are never updated.
// Present distinguishes a missing object from a present zero-length object.
type setupObjectValue struct {
	Present bool
	Data    []byte
}

func (v setupObjectValue) equal(w setupObjectValue) bool {
	return v.Present == w.Present && bytes.Equal(v.Data, w.Data)
}

type setupSavedObject struct {
	Original setupObjectValue
	Final    setupObjectValue
	Live     setupObjectValue
}

type setupObjectIntent struct {
	Tag     uint32
	Value   setupObjectValue
	Retries int
}

type setupObjectDigest struct {
	Present bool
	SHA256  [32]byte
}

func objectDigest(v setupObjectValue) setupObjectDigest {
	return setupObjectDigest{v.Present, sha256.Sum256(v.Data)}
}

type setupBackup struct {
	Digest            [32]byte // Accidental-corruption check, not authentication against the file owner.
	Version           int
	Serial            uint32
	Firmware          piv.Version
	Operation         string
	Scope             string
	Phase             string // removing, applying, publishing, restoring, complete
	Plan              setupSavedPlan
	Objects           map[uint32]*setupSavedObject
	Controls          map[uint32]setupObjectDigest
	Keys              map[uint32]*setupSavedKey
	Seeds             map[byte]setupSavedSeed
	RemoveOrder       []uint32
	RestoreOrder      []uint32
	Intent            *setupObjectIntent
	IrisExportConsent bool
	IrisExpected      *setupObjectDigest
	IrisRetries       int
}

func firmwareBefore53(v piv.Version) bool {
	return v.Major != 0 && (v.Major < 5 || v.Major == 5 && v.Minor < 3)
}

func setupBackupPath(serial uint32) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", fmt.Sprintf("yubikey-piv-objects-%d", serial)), nil
}

func findSetupBackup(card runtimeToken) (string, *setupBackup, error) {
	version := card.Version()
	if !firmwareBefore53(version) {
		return "", nil, nil
	}
	serial, err := card.Serial()
	if err != nil {
		return "", nil, err
	}
	path, err := setupBackupPath(serial)
	if err != nil {
		return "", nil, err
	}
	b, err := loadSetupBackup(path, serial, version)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil, nil
	}
	return path, b, err
}

func regularPrivateFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return fmt.Errorf("recovery file %s must be a regular file with mode 0600", path)
	}
	return nil
}

func loadSetupBackup(path string, serial uint32, version piv.Version) (*setupBackup, error) {
	if err := regularPrivateFile(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var b setupBackup
	d := json.NewDecoder(io.LimitReader(f, 4<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return nil, fmt.Errorf("invalid setup recovery file: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing recovery file data")
	}
	want := b.Digest
	b.Digest = [32]byte{}
	canonical, err := json.Marshal(&b)
	b.Digest = want
	if err != nil || sha256.Sum256(canonical) != want {
		return nil, errors.New("recovery file checksum mismatch")
	}
	if b.Version != 1 || serial == 0 || b.Serial != serial || b.Firmware != version || !firmwareBefore53(version) ||
		len(b.Operation) != 32 || (b.Scope != "agent-only" && b.Scope != "all-piv") ||
		b.Objects == nil || b.Controls == nil || b.Keys == nil || b.Seeds == nil {
		return nil, errors.New("recovery file does not describe this card or a supported operation")
	}
	if _, err := hex.DecodeString(b.Operation); err != nil {
		return nil, err
	}
	if b.IrisRetries < 0 || b.IrisRetries > 1 {
		return nil, errors.New("invalid Iris initialization retry count")
	}
	switch b.Phase {
	case "removing", "applying", "publishing", "restoring", "complete":
	default:
		return nil, errors.New("invalid recovery phase")
	}
	for tag, obj := range b.Objects {
		if tag < 0x5f0000 || tag > 0x5fffff || obj == nil {
			return nil, errors.New("invalid saved object")
		}
		if tag == cardPQIrisObject && !b.IrisExportConsent {
			return nil, errors.New("unauthorized Iris export in recovery file")
		}
		for _, v := range []setupObjectValue{obj.Original, obj.Final, obj.Live} {
			if len(v.Data) > cardManifestObjectMax {
				return nil, fmt.Errorf("saved object %06x exceeds the current WriteObject restoration API limit of %d content bytes", tag, cardManifestObjectMax)
			}
			if !v.Present && len(v.Data) != 0 {
				return nil, errors.New("absent saved object has data")
			}
		}
	}
	for tag := range b.Controls {
		if tag < 0x5f0000 || tag > 0x5fffff {
			return nil, errors.New("invalid saved control object ID")
		}
	}
	if b.Intent != nil && (b.Objects[b.Intent.Tag] == nil || b.Intent.Retries < 0 || b.Intent.Retries > 1) {
		return nil, errors.New("invalid outstanding object intent")
	}
	for _, order := range [][]uint32{b.RemoveOrder, b.RestoreOrder} {
		seen := make(map[uint32]bool)
		for _, tag := range order {
			if tag < 0x5f0000 || tag > 0x5fffff || seen[tag] || b.Objects[tag] == nil {
				return nil, errors.New("invalid recovery object order")
			}
			seen[tag] = true
		}
	}
	return &b, nil
}

func newSetupBackup(serial uint32, version piv.Version) (*setupBackup, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &setupBackup{Version: 1, Serial: serial, Firmware: version, Operation: hex.EncodeToString(id),
		Phase: "removing", Objects: make(map[uint32]*setupSavedObject), Controls: make(map[uint32]setupObjectDigest),
		Keys: make(map[uint32]*setupSavedKey), Seeds: make(map[byte]setupSavedSeed)}, nil
}

func syncSetupDirectory(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// The fixed temporary name bounds leftovers across crashes. Never follow one.
// The caller holds the exclusive PIV session throughout all saves and writes.
func saveSetupBackup(path string, b *setupBackup) error {
	b.Digest = [32]byte{}
	canonical, err := json.Marshal(b)
	if err != nil {
		return err
	}
	b.Digest = sha256.Sum256(canonical)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := regularPrivateFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := path + ".tmp"
	if err := regularPrivateFile(tmp); err == nil {
		if err := os.Remove(tmp); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(b)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncSetupDirectory(path)
}

func removeSetupBackup(path string) error {
	if err := regularPrivateFile(path); err != nil {
		return err
	}
	if err := regularPrivateFile(path + ".tmp"); err == nil {
		if err := os.Remove(path + ".tmp"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncSetupDirectory(path)
}

func setupRecoveryInstruction(path string) string {
	return fmt.Sprintf("If setup is interrupted, run `yubikey-agent -setup` again with this same YubiKey on this computer to restore saved objects and finish setup. Do not reset PIV or delete the recovery file: %s.", path)
}

// Only concrete enrollment inconsistencies call this helper. Healthy runtime
// and all firmware >=5.3 have no local recovery-file dependency.
func setupRecoveryHint(card runtimeToken, cause error) error {
	if !firmwareBefore53(card.Version()) {
		return cause
	}
	serial, err := card.Serial()
	if err != nil {
		return cause
	}
	path, err := setupBackupPath(serial)
	if err != nil {
		return cause
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return cause
	}
	return fmt.Errorf("%w\n%s", cause, setupRecoveryInstruction(path))
}
