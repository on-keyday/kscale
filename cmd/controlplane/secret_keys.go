package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/cpbackup"
	"github.com/on-keyday/kscale/desiredstate"
)

const (
	caSecretEnv      = "KSCALE_CA_SECRET"
	desiredSecretEnv = "KSCALE_DESIRED_SECRET"

	desiredKeyFile    = "desired_secret.key"
	desiredOldKeyFile = "desired_secret.key.old"
)

// loadOrCreateCASecret resolves the 32-byte secret that encrypts the CA storage +
// ca_state.dat. Priority:
//  1. $KSCALE_CA_SECRET (64 hex chars) — production: injected from a vault/credential,
//     so the secret is never co-located with the encrypted data on disk.
//  2. <dir>/ca_secret.key — a persisted per-deployment secret.
//  3. otherwise generate one and persist it (0600).
//
// This replaces a hardcoded demo key (byte(i+1)) that anyone with the source could
// derive; option 3 alone already removes that, and option 1 keeps the secret off the
// data disk entirely. (Changing the secret can't decrypt a CA created under a
// different one — start fresh or migrate.)
func loadOrCreateCASecret(dir string) ([]byte, error) {
	if b, err := loadCASecret(dir); b != nil || err != nil {
		return b, err
	}
	return createSecretFile(filepath.Join(dir, cpbackup.SecretPath))
}

// loadCASecret is loadOrCreateCASecret without option 3: nil when there is no secret.
func loadCASecret(dir string) ([]byte, error) {
	if b, err := secretFromEnv(caSecretEnv); b != nil || err != nil {
		return b, err
	}
	return secretFromFile(filepath.Join(dir, cpbackup.SecretPath))
}

// loadDesiredKeys resolves the keys of desired.dat; docs/desired-state-key.md is the
// operator's view. The current one is $KSCALE_DESIRED_SECRET (64 hex chars), or else
// desired_secret.key, which is created when nothing says that there was one:
//
//   - not when desired.dat names a key that is not here. A new key would not open the
//     file, and would hide that the right one is missing;
//   - not when desired.dat is there and none of the keys here opens it. What it holds is
//     already lost; a key made for it would be the key of a state this control plane cannot
//     read, and the start would fail at that read anyway;
//   - not when the CA secret comes from the environment. That is done to keep it off the
//     data disk, and the desired state was under it: a key written beside desired.dat
//     would undo that without a word.
//
// The files are read also when the environment has the key, to open what they encrypted.
func loadDesiredKeys(dir string, caSecret []byte) (desiredstate.Keys, error) {
	keys := desiredstate.Keys{CASecret: caSecret}
	fromEnv, err := secretFromEnv(desiredSecretEnv)
	if err != nil {
		return keys, err
	}
	if fromEnv != nil {
		keys.Current = desiredstate.Key{Secret: fromEnv, Source: "$" + desiredSecretEnv}
	}
	for _, name := range []string{desiredKeyFile, desiredOldKeyFile} {
		b, err := secretFromFile(filepath.Join(dir, name))
		if err != nil {
			return keys, err
		}
		k := desiredstate.Key{Secret: b, Source: name}
		switch {
		case b == nil:
		case name == desiredKeyFile && keys.Current.Secret == nil:
			keys.Current = k
		default:
			keys.Old = append(keys.Old, k)
		}
	}
	if keys.Current.Secret != nil {
		if bytes.Equal(keys.Current.Secret, caSecret) {
			return keys, fmt.Errorf("the key of the desired state (%s) is the CA secret: give it a key of its own", keys.Current.Source)
		}
		return keys, nil
	}
	path := filepath.Join(dir, cpbackup.DesiredPath)
	if err := keys.Check(path); err != nil {
		return keys, fmt.Errorf("no key to encrypt the desired state with ($%s, or %s in the data directory), and none was made: %w", desiredSecretEnv, desiredKeyFile, err)
	}
	if strings.TrimSpace(os.Getenv(caSecretEnv)) != "" {
		return keys, fmt.Errorf("$%s is set but $%s is not: the desired state has a key of its own now, and it is not written to the data directory when the CA secret is kept out of it. "+
			"Set $%s to another 64 hex characters (openssl rand -hex 32), or put 32 random bytes in %s yourself", caSecretEnv, desiredSecretEnv, desiredSecretEnv, desiredKeyFile)
	}
	// Before a key is made: the file Check is silent about has no header, so it is either
	// what a control plane from before this key wrote, which the CA secret or an old key
	// opens, or it is damaged. Only the first is a file a new key is wanted for; making one
	// for the other leaves a key that opens nothing, and the read that follows still fails.
	if _, _, err := desiredstate.ReadFile(path, keys); err != nil {
		if err = castorage.NotThere(path, err); err != nil {
			return keys, fmt.Errorf("no key was made: %s does not open with the CA secret or the keys here: %w", path, err)
		}
	}
	b, err := createSecretFile(filepath.Join(dir, desiredKeyFile))
	if err != nil {
		return keys, err
	}
	keys.Current = desiredstate.Key{Secret: b, Source: desiredKeyFile}
	return keys, nil
}

// secretFromEnv returns nil when the variable is unset or empty.
func secretFromEnv(name string) ([]byte, error) {
	hexs := strings.TrimSpace(os.Getenv(name))
	if hexs == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(hexs)
	if errors.Is(err, hex.ErrLength) {
		return nil, fmt.Errorf("%s must be 32 bytes (64 hex chars), got %d chars", name, len(hexs))
	}
	if err != nil {
		// Not err itself, which quotes a character of the secret.
		return nil, fmt.Errorf("%s is not hexadecimal", name)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes (64 hex chars), got %d", name, len(b))
	}
	return b, nil
}

// secretFromFile returns nil when there is no file. Any other failure to read it is an
// error: a secret made in its place would lose what it encrypts.
func secretFromFile(path string) ([]byte, error) {
	b, err := castorage.ReadFile(path)
	if err != nil {
		return nil, castorage.NotThere(path, err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%s: expected 32 bytes, got %d", path, len(b))
	}
	return b, nil
}

// createSecretFile returns only once the secret is on disk: what it encrypts must not
// outlive it in a power loss.
func createSecretFile(path string) ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := castorage.SaveFile(path, b); err != nil {
		return nil, err
	}
	return b, nil
}
