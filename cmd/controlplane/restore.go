package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"

	"github.com/on-keyday/kscale/ca"
	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/cpbackup"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/service/cplanefile"
)

// readBackupRecipients reads an age recipients file.
func readBackupRecipients(path string) ([]age.Recipient, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := age.ParseRecipients(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// runRestore is `controlplane restore`: it unpacks a backup and opens it with the code
// the control plane starts with, either in a temporary directory that is removed again
// (--check) or in a new data directory (--data). What the control plane would start with
// all the same, such as a damaged record of one node, fails --check but not --data: after
// the loss of a host, most of the state is better than none.
func runRestore(logger *slog.Logger, args []string, stdin io.Reader, stdout io.Writer) error {
	fl := flag.NewFlagSet("controlplane restore", flag.ContinueOnError)
	archive := fl.String("archive", "", "the backup file (`cli --backup`)")
	identity := fl.String("identity", "", "file of the age identities (private keys) to decrypt it with; - reads them from stdin")
	check := fl.Bool("check", false, "restore into a temporary directory (under $TMPDIR), report, and remove it")
	dataDir := fl.String("data", "", "restore into this directory, which must be empty or not exist: the --data of the control plane to start from it. $KSCALE_CA_SECRET must be set if that control plane will run with it.")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *archive == "" || *identity == "" || *check == (*dataDir != "") {
		return errors.New("give --archive, --identity, and either --check or --data")
	}
	if *identity != "-" {
		f, err := os.Open(*identity)
		if err != nil {
			return err
		}
		defer f.Close()
		stdin = f
	}
	identities, err := age.ParseIdentities(stdin)
	if err != nil {
		return fmt.Errorf("--identity: %w", err)
	}
	in, err := os.Open(*archive)
	if err != nil {
		return err
	}
	defer in.Close()

	// Only from here on: before, a signal just ends the process, also while it waits for
	// stdin. Now it must first remove the unpacked files.
	ctx, stop := signal.NotifyContext(context.Background(), cleanupSignals()...)
	defer stop()
	archiveIn := interruptible(ctx, in)

	if *check {
		return checkBackup(ctx, logger, archiveIn, identities, stdout)
	}
	return restoreTo(ctx, logger, archiveIn, identities, *dataDir, stdout)
}

// cleanupSignals are the signals that end a restore after it has removed what it unpacked,
// cplane files in the clear among it. SIGHUP comes when the terminal or the ssh session
// goes away, SIGPIPE when the output is piped to a command that has ended (`| head`). A
// SIGHUP (nohup) or SIGINT that was ignored at the start stays ignored; Go does not honor
// that for the others.
func cleanupSignals() []os.Signal {
	var out []os.Signal
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGPIPE} {
		if !signal.Ignored(s) {
			out = append(out, s)
		}
	}
	return out
}

func checkBackup(ctx context.Context, logger *slog.Logger, in io.Reader, identities []age.Identity, stdout io.Writer) (err error) {
	dir, err := os.MkdirTemp("", "kscale-restore-check-")
	if err != nil {
		return err
	}
	defer func() {
		if rerr := os.RemoveAll(dir); rerr != nil {
			err = errors.Join(err, fmt.Errorf("unpacked files are left in %s, remove them: %w", dir, rerr))
		}
	}()
	m, secret, err := cpbackup.Extract(in, identities, dir)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		return err
	}
	problems, err := openRestored(logger, dir, secret, m, stdout)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("the backup is not complete (--data restores the rest): %w", errors.Join(problems...))
	}
	fmt.Fprintln(stdout, "OK: the backup restores")
	return nil
}

// interruptible returns a reader of r whose Read fails once ctx is done, also while r
// itself is stuck: the archive may be a pipe whose other end has stalled.
func interruptible(ctx context.Context, r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	context.AfterFunc(ctx, func() { pw.CloseWithError(context.Cause(ctx)) })
	go func() {
		_, err := io.Copy(pw, r)
		pw.CloseWithError(err)
	}()
	return pr
}

// restoreTo restores into dataDir. It works in a directory beside it and renames that at
// the end, so dataDir never holds part of a backup a control plane could start from. An
// empty dataDir is replaced: its owner and mode are not kept. Until then, and when the
// restore fails, it stays as it was.
func restoreTo(ctx context.Context, logger *slog.Logger, in io.Reader, identities []age.Identity, dataDir string, stdout io.Writer) (err error) {
	dataDir, err = filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(dataDir); err == nil {
		dataDir = real
		if entries, err := os.ReadDir(dataDir); err != nil {
			return err
		} else if len(entries) > 0 {
			return fmt.Errorf("%s is not empty: move what is in it away first", dataDir)
		}
		// Before the work is done. A bind mount of the same file system is only found by
		// the rename.
		if other, err := otherFileSystem(dataDir, filepath.Dir(dataDir)); err != nil {
			return err
		} else if other {
			return mountPointError(dataDir)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir, err := os.MkdirTemp(filepath.Dir(dataDir), "."+filepath.Base(dataDir)+".restore-")
	if err != nil {
		return err
	}
	unpacked := true // and to be removed
	defer func() {
		if !unpacked {
			return
		}
		if rerr := os.RemoveAll(dir); rerr != nil {
			err = errors.Join(err, fmt.Errorf("unpacked files are left in %s, remove them: %w", dir, rerr))
		}
	}()
	m, secret, err := cpbackup.Extract(in, identities, dir)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		return err
	}
	// The control plane takes the environment's secret over the file's.
	fromEnv := strings.TrimSpace(os.Getenv("KSCALE_CA_SECRET")) != ""
	if fromEnv {
		env, err := loadOrCreateCASecret(dir)
		if err == nil && !slices.Equal(env, secret) {
			err = errors.New("KSCALE_CA_SECRET is not the secret of the backup: a control plane run with it could not read the restored files. Unset it here and for the control plane to use the backup's, which is then written to " + cpbackup.SecretPath)
		}
		if err != nil {
			return err
		}
	}
	problems, err := openRestored(logger, dir, secret, m, stdout)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		unpacked = false
		return fmt.Errorf("the backup was unpacked but does not open; it is left in %s, without the CA secret (%s in the archive): %w", dir, cpbackup.SecretPath, err)
	}
	if !fromEnv {
		if err := writeSynced(filepath.Join(dir, cpbackup.SecretPath), secret); err != nil {
			return err
		}
	}
	// The files are synced; the directories that name them are not all.
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return syncDir(p)
	})
	if err == nil {
		// Not os.Rename, which refuses any existing directory. rename(2) replaces an empty
		// one in one step, and fails when something was put into it meanwhile.
		if err = syscall.Rename(dir, dataDir); errors.Is(err, syscall.EBUSY) {
			err = mountPointError(dataDir)
		} else if err != nil {
			err = &os.LinkError{Op: "rename", Old: dir, New: dataDir, Err: err}
		}
	}
	if err != nil {
		return err
	}
	unpacked = false
	if err := syncDir(filepath.Dir(dataDir)); err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Fprintf(stdout, "WARNING: not restored whole: %v\n", p)
	}
	fmt.Fprintf(stdout, "restored to %s\n", dataDir)
	fmt.Fprintf(stdout, "before starting a control plane on it: the one the backup is from must not run any more.\n"+
		"after: a certificate revoked since %s is valid again until it expires (revoke it again); a node that enrolled or renewed since then may have to enroll again.\n", m.CreatedAt.Format(time.RFC3339))
	return nil
}

func mountPointError(dir string) error {
	return fmt.Errorf("%s is a mount point and cannot be replaced: restore to a directory inside it, and use that one", dir)
}

func otherFileSystem(a, b string) (bool, error) {
	var sa, sb syscall.Stat_t
	if err := syscall.Stat(a, &sa); err != nil {
		return false, &os.PathError{Op: "stat", Path: a, Err: err}
	}
	if err := syscall.Stat(b, &sb); err != nil {
		return false, &os.PathError{Op: "stat", Path: b, Err: err}
	}
	return sa.Dev != sb.Dev, nil
}

// openRestored opens the unpacked backup in dir the way the control plane does at its
// start, compares it with the manifest, moves the CA's serials on
// (ca.SkipSerialsAfterRestore), revokes the bootstrap tokens that were still usable, and prints what it found. The error is something a control
// plane would not start with; the problems are parts that are damaged or missing.
func openRestored(logger *slog.Logger, dir string, secret []byte, m *cpbackup.Manifest, stdout io.Writer) (problems []error, _ error) {
	// The storage's clock is set to the backup's time: records that have expired since
	// are still loaded and compared. The CA below is opened at the real time, so a root
	// that has expired since is an error. Close wipes the key it is given, hence the clone.
	st, err := castorage.NewDirStorage(filepath.Join(dir, cpbackup.StorageDir), func() time.Time { return m.CreatedAt }, slices.Clone(secret))
	if err != nil {
		return nil, fmt.Errorf("CA storage: %w", err)
	}
	defer st.Close()
	statePath := filepath.Join(dir, cpbackup.StatePath)
	state, err := castorage.LoadAESEncryptedDataFromFile(statePath, secret)
	if err != nil {
		return nil, fmt.Errorf("CA state: %w", err)
	}
	caObj, err := ca.NewFromCAState(state, st, statePath, secret)
	if err != nil {
		return nil, fmt.Errorf("CA: %w", err)
	}
	info := caObj.CAInfo()
	if info.PublicKeyPin != m.CAPin {
		return nil, fmt.Errorf("CA: its key has pin %s, the backup was taken with %s", info.PublicKeyPin, m.CAPin)
	}
	records, err := castorage.VerifyRecordsValidAt(st, m.CreatedAt)
	if err != nil {
		problems = append(problems, err)
	}
	if records != m.CARecords {
		problems = append(problems, fmt.Errorf("CA storage: %d records, the control plane had %d", records, m.CARecords))
	}
	if err := caObj.SkipSerialsAfterRestore(time.Now()); err != nil {
		return nil, err
	}
	if err := caObj.RevokeBootstrapTokensAfterRestore(); err != nil {
		return nil, err
	}

	// In an archive the desired state is under the CA secret, whatever key the control
	// plane had for it (package cpbackup). The one that starts from dir gives it its own.
	desired := desiredstate.NewManager(filepath.Join(dir, cpbackup.DesiredPath), desiredstate.Keys{CASecret: secret}, logger)
	newDesiredStores().register(desired)
	if err := desired.Load(); err != nil {
		return nil, err
	}
	snap, err := desired.Snapshot()
	if err != nil {
		return nil, err
	}
	got, err := desiredstate.ResourceDigests(snap)
	if err != nil {
		return nil, err
	}
	var differ []string
	for _, name := range slices.Sorted(maps.Keys(m.Desired)) {
		if got[name] != m.Desired[name] {
			differ = append(differ, name)
		}
	}

	files, err := cplanefile.NewStore(filepath.Join(dir, cpbackup.StoreDir), cplanefile.Options{
		FlatDir: filepath.Join(dir, "cplane_files"), Logger: logger,
	})
	if err != nil {
		return nil, err
	}
	names := files.Names()
	if len(names) != m.CplaneFiles {
		problems = append(problems, fmt.Errorf("cplane files: %d, the control plane had %d", len(names), m.CplaneFiles))
	}
	if len(m.DamagedBlobs) > 0 {
		problems = append(problems, fmt.Errorf("cplane file versions the control plane could not read: %s", strings.Join(m.DamagedBlobs, ", ")))
	}
	for _, n := range names {
		if _, err := files.Read(n); err != nil {
			problems = append(problems, fmt.Errorf("cplane file %q (upload it again): %w", n, err))
		}
	}

	fmt.Fprintf(stdout, "backup of %s, control plane build %s\n", m.CreatedAt.Format(time.RFC3339), orUnknown(m.Build.Revision))
	fmt.Fprintf(stdout, "ca_pin %s (compare it with the pin you know: anyone who has the recipient can make a backup file)\n", info.PublicKeyPin)
	fmt.Fprintf(stdout, "ca records %d, desired state resources %d, cplane files %d\n", records, len(m.Desired), len(names))
	if len(differ) > 0 {
		// The same build writes back exactly what it read. Another one may convert an
		// older form, or add a field.
		if b := cpbackup.CurrentBuild(); b.Revision != "" && b == m.Build && !b.Modified {
			return append(problems, fmt.Errorf("desired state: %s read back differently", strings.Join(differ, ", "))), nil
		}
		fmt.Fprintf(stdout, "NOTE: this build writes the desired state of %s differently than the one that made the backup; check it with the same build to rule out a loss\n", strings.Join(differ, ", "))
	}
	return problems, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
