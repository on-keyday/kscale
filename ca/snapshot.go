package ca

import (
	"fmt"
	"math/big"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

// Snapshot is the CA's persistent state at one point in time, in the form it has on
// disk: encrypted with the CA secret, which is not part of it. The storage holds the
// records of the bootstrap tokens (their hashes, not the tokens); a restore revokes the
// ones that were still usable (RevokeBootstrapTokensAfterRestore).
type Snapshot struct {
	At      time.Time
	State   []byte            // the CA state file
	Storage map[string][]byte // the storage directory, by file name
	Records int               // storage.CountRecordsValidAt(At)
}

// Snapshot takes the CA's state and storage under the CA's lock, so that the two fit
// together (see checkRecordCounter), and calls during, when not nil, before releasing
// it: what during reads belongs to the same point in time. No certificate is issued,
// renewed, revoked or checked meanwhile, so during must be short and must not call the
// CA.
func (ca *CA) Snapshot(during func() error) (*Snapshot, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	s := &Snapshot{At: time.Now()}
	// Dumped, not read from the state file: a state save that failed leaves that file
	// behind the storage.
	state, err := ca.dumpCAState()
	if err != nil {
		return nil, fmt.Errorf("failed to dump CA state: %w", err)
	}
	if s.State, err = storage.EncryptAESGCM(state, ca.caStateSecret); err != nil {
		return nil, fmt.Errorf("failed to encrypt CA state: %w", err)
	}
	if s.Storage, err = storage.SnapshotDir(ca.storage); err != nil {
		return nil, fmt.Errorf("failed to read CA storage: %w", err)
	}
	if s.Records, err = storage.CountRecordsValidAt(ca.storage, s.At); err != nil {
		return nil, err
	}
	if during != nil {
		if err := during(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// SkipSerialsAfterRestore moves the next serial past every serial the CA can have issued
// after the backup it was restored from, and saves the state. The storage of the backup
// does not know those serials, and would issue them again. That would not admit a
// certificate that held one before (checkCertificate compares the certificate, not only
// its serial), but a serial is meant to name one certificate (RFC 5280, 4.1.2.2), in the
// logs and in the certificate list too.
//
// The next serial becomes at least now in µs since 1970 (the same choice as
// desiredstate.NextRevision): a CA issues far fewer than one certificate per µs, so this
// is past what was issued from the backup on, also when that backup, or an earlier one
// of the same CA, was restored before, unless the clock was set back in between.
func (ca *CA) SkipSerialsAfterRestore(now time.Time) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	if floor := big.NewInt(now.UnixMicro()); floor.Cmp(ca.serialNum) > 0 {
		ca.serialNum = floor
	}
	return ca.saveCAState()
}
