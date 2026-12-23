// Package cpbackup writes the control plane's persistent state into one encrypted archive
// and unpacks such an archive into a directory. docs/cp-backup.md is the operator's view.
//
// The archive is an age file (https://age-encryption.org/v1) holding a tar. The age and tar
// tools read it without this package. The first tar entry is manifest.json (Manifest); the
// others are the files of a control plane's data directory, in the manifest's order and at
// their paths there:
//
//	ca_secret.key                    the CA secret in use, from the file or from the environment
//	ca_state.dat, storage/*          the CA, encrypted with the CA secret
//	desired.dat                      the desired state, encrypted with the CA secret (below)
//	cplane_store/index.json, blobs/  the cplane files, previous versions included
//
// In the data directory desired.dat has a key of its own (desiredstate.Keys). Here it is in
// the form it had before that, without a header and under the CA secret, which every
// control plane reads and the next one replaces at its first save. So the archive needs no
// other key than ca_secret.key, its format is unchanged, and a control plane from before
// that key can be started from a new backup.
//
// Bootstrap tokens are left out, because no token survives a restart of the control plane.
// So is cplane_files/, which the store builds from cplane_store.
//
// age authenticates the content against damage, but not its writer: whoever knows the
// recipient can write an archive for it. Manifest.CAPin is there to compare with the pin
// known for the control plane.
package cpbackup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/on-keyday/kscale/ca"
	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/internal/buildinfo"
	"github.com/on-keyday/kscale/service/cplanefile"
)

// FormatVersion is the archive format this binary writes, and the only one it reads.
const FormatVersion = 1

// Paths in the data directory, and in the archive.
const (
	SecretPath  = "ca_secret.key"
	StatePath   = "ca_state.dat"
	StorageDir  = "storage"
	DesiredPath = "desired.dat"
	StoreDir    = "cplane_store"

	manifestPath = "manifest.json"
	maxManifest  = 64 << 20
)

var (
	// ErrWrongKey: none of the identities given can decrypt the archive.
	ErrWrongKey = errors.New("none of the given keys decrypts the backup (or the part of its header that names the recipients is damaged)")
	// ErrCorrupt: the archive was changed or cut off, or is not a backup.
	ErrCorrupt = errors.New("the backup is damaged, cut off, or not a control plane backup")
	// ErrUnknownFormat: the archive is intact, but in a format this binary does not read.
	ErrUnknownFormat = errors.New("unknown backup format")
)

// Manifest describes an archive. It is encrypted with the rest.
type Manifest struct {
	Format    int       `json:"format"`
	CreatedAt time.Time `json:"created_at"`
	Build     Build     `json:"build"` // of the control plane that wrote it
	CAPin     string    `json:"ca_pin"`
	// CARecords counts the CA storage's records that were valid at CreatedAt.
	CARecords int `json:"ca_records"`
	// Desired is the sha256 of each resource's desired state (desiredstate.ResourceDigests).
	Desired map[string]string `json:"desired"`
	// CplaneFiles counts the names in the cplane file store.
	CplaneFiles int `json:"cplane_files"`
	// DamagedBlobs are the digests of cplane file versions that are not in the archive,
	// because they are lost on the control plane's disk (cplanefile.ErrBlobLost). They do
	// not keep the rest, the CA key above all, from being backed up.
	DamagedBlobs []string `json:"damaged_blobs,omitempty"`
	Files        []File   `json:"files"`
}

// Build is a buildinfo.Info. An empty Revision is an unknown build.
type Build struct {
	Revision  string `json:"revision"`
	Time      string `json:"time"`
	Modified  bool   `json:"modified"`
	GoVersion string `json:"go_version"`
}

// CurrentBuild returns the running binary's build.
func CurrentBuild() Build { return Build(buildinfo.Read()) }

// File is one archived file of the data directory.
type File struct {
	Path   string `json:"path"` // slash-separated
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"` // hex
}

// Source is a running control plane's state.
type Source struct {
	CA       *ca.CA
	CASecret []byte
	Desired  *desiredstate.Manager
	Files    *cplanefile.Store
}

type content struct {
	File
	open func() io.Reader
}

// Write takes the state at one point in time and writes the archive to w, encrypted to
// recipients. The locks of the cplane file store and of the CA are held together while the
// cplane files are opened, the CA's files are read into memory and the desired state is
// serialized, and are released before the cplane files are read and anything is written to
// w: neither a slow w nor large cplane files hold up the control plane. On an error, what
// was written is not a backup.
func Write(w io.Writer, src Source, recipients []age.Recipient) (*Manifest, error) {
	if len(recipients) == 0 {
		return nil, errors.New("no backup recipient")
	}
	var (
		caSnap  *ca.Snapshot
		desired []byte
	)
	// The file store first: an upload holds its lock while it syncs to disk, and every
	// handshake would wait for that upload if the CA's lock were held meanwhile. The desired
	// state last: a delete of a cplane file reads it with the file store locked.
	files, err := src.Files.Snapshot(func() (err error) {
		caSnap, err = src.CA.Snapshot(func() (err error) {
			desired, err = src.Desired.Snapshot()
			return err
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	defer files.Close()

	m := &Manifest{
		Format:      FormatVersion,
		CreatedAt:   caSnap.At.UTC(),
		Build:       CurrentBuild(),
		CAPin:       src.CA.CAInfo().PublicKeyPin,
		CARecords:   caSnap.Records,
		CplaneFiles: files.Files,

		DamagedBlobs: files.Missing,
	}
	if m.Desired, err = desiredstate.ResourceDigests(desired); err != nil {
		return nil, fmt.Errorf("desired state: %w", err)
	}
	desiredFile, err := castorage.EncryptAESGCM(desired, src.CASecret)
	if err != nil {
		return nil, fmt.Errorf("desired state: %w", err)
	}
	var parts []content
	add := func(name string, b []byte) {
		sum := sha256.Sum256(b)
		parts = append(parts, content{
			File{Path: name, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])},
			func() io.Reader { return bytes.NewReader(b) },
		})
	}
	add(SecretPath, src.CASecret)
	add(StatePath, caSnap.State)
	for name, b := range caSnap.Storage {
		add(path.Join(StorageDir, name), b)
	}
	add(DesiredPath, desiredFile)
	add(path.Join(StoreDir, cplanefile.SnapshotIndexPath), files.Index)
	for _, b := range files.Blobs {
		if err := b.Verify(); errors.Is(err, cplanefile.ErrBlobLost) {
			m.DamagedBlobs = append(m.DamagedBlobs, b.Digest)
			continue
		} else if err != nil {
			return nil, fmt.Errorf("cplane file version %s: %w", b.Digest, err)
		}
		parts = append(parts, content{
			File{Path: path.Join(StoreDir, cplanefile.SnapshotBlobPath(b.Digest)), Size: b.Size, SHA256: b.Digest[len(cplanefile.DigestPrefix):]},
			b.Reader,
		})
	}
	slices.Sort(m.DamagedBlobs)
	for _, p := range parts {
		if !archivePath(p.Path) {
			return nil, fmt.Errorf("%q cannot be in a backup", p.Path)
		}
	}
	return m, writeArchive(w, m, parts, recipients)
}

// writeArchive writes parts, sorted by path, and records them in m.
func writeArchive(w io.Writer, m *Manifest, parts []content, recipients []age.Recipient) error {
	slices.SortFunc(parts, func(a, b content) int {
		if a.Path < b.Path {
			return -1
		}
		return 1
	})
	m.Files = nil
	for _, p := range parts {
		m.Files = append(m.Files, p.File)
	}
	enc, err := age.Encrypt(w, recipients...)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	tw := tar.NewWriter(enc)
	put := func(name string, size int64, r io.Reader) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o600, ModTime: m.CreatedAt.Truncate(time.Second)}); err != nil {
			return err
		}
		n, err := io.Copy(tw, r)
		if err == nil && n != size {
			err = fmt.Errorf("%d bytes, want %d", n, size)
		}
		return err
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := put(manifestPath, int64(len(mb)), bytes.NewReader(mb)); err != nil {
		return err
	}
	for _, p := range parts {
		h := sha256.New()
		if err := put(p.Path, p.Size, io.TeeReader(p.open(), h)); err != nil {
			return fmt.Errorf("%s: %w", p.Path, err)
		}
		// Damaged since it was verified: fail now, not at the restore.
		if hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
			return fmt.Errorf("%s: the stored content does not match its digest", p.Path)
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return enc.Close()
}

var fixedPath = regexp.MustCompile(`^(ca_secret\.key|ca_state\.dat|desired\.dat|cplane_store/(index\.json|blobs/sha256/[0-9a-f]{64}))$`)

// archivePath reports whether an archive may hold p. Extract writes nothing else, whoever
// made the archive, and Write refuses to make an archive Extract would refuse.
func archivePath(p string) bool {
	if name, ok := strings.CutPrefix(p, StorageDir+"/"); ok {
		return castorage.IsStorageFile(name)
	}
	return fixedPath.MatchString(p)
}

// Extract unpacks the archive r into dir, an existing empty directory, and checks every
// file against the manifest. The CA secret is returned and not written to dir. The error
// matches ErrWrongKey, ErrCorrupt or ErrUnknownFormat when the archive is the cause; what
// is in dir is then incomplete.
func Extract(r io.Reader, identities []age.Identity, dir string) (*Manifest, []byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	dec, err := age.Decrypt(r, identities...)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, nil, ErrWrongKey
		}
		return nil, nil, corrupt(err)
	}
	tr := tar.NewReader(dec)
	h, err := tr.Next()
	if err != nil {
		return nil, nil, corrupt(err)
	}
	if h.Name != manifestPath || h.Size > maxManifest {
		return nil, nil, corrupt(fmt.Errorf("it does not start with %s", manifestPath))
	}
	mb, err := io.ReadAll(tr)
	if err != nil {
		return nil, nil, corrupt(err)
	}
	// The format first: the rest of another format's manifest may not parse.
	var v struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(mb, &v); err != nil {
		return nil, nil, corrupt(err)
	}
	if v.Format != FormatVersion {
		return nil, nil, fmt.Errorf("%w %d: this binary reads format %d", ErrUnknownFormat, v.Format, FormatVersion)
	}
	m := &Manifest{}
	if err := json.Unmarshal(mb, m); err != nil {
		return nil, nil, corrupt(err)
	}
	var secret []byte
	for _, f := range m.Files {
		h, err := tr.Next()
		if err != nil {
			return nil, nil, corrupt(fmt.Errorf("%s: %w", f.Path, err))
		}
		if h.Name != f.Path || h.Size != f.Size || h.Typeflag != tar.TypeReg || !archivePath(f.Path) {
			return nil, nil, corrupt(fmt.Errorf("unexpected entry %q", h.Name))
		}
		sum := sha256.New()
		body := io.TeeReader(tr, sum)
		if f.Path == SecretPath {
			if f.Size != 32 {
				return nil, nil, corrupt(fmt.Errorf("%s is %d bytes, want 32", f.Path, f.Size))
			}
			if secret, err = io.ReadAll(body); err != nil {
				return nil, nil, corrupt(err)
			}
		} else if err := extractFile(root, f.Path, body); err != nil {
			return nil, nil, err
		}
		if hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
			return nil, nil, corrupt(fmt.Errorf("%s does not match its digest", f.Path))
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		return nil, nil, corrupt(errors.New("it holds more than its manifest lists"))
	}
	// The tar ends before the age file does: only reading to the end shows it was not cut.
	if _, err := io.Copy(io.Discard, dec); err != nil {
		return nil, nil, corrupt(err)
	}
	for _, need := range []string{SecretPath, StatePath, StorageDir + "/index.dat", DesiredPath, StoreDir + "/" + cplanefile.SnapshotIndexPath} {
		if !slices.ContainsFunc(m.Files, func(f File) bool { return f.Path == need }) {
			return nil, nil, corrupt(fmt.Errorf("it has no %s", need))
		}
	}
	return m, secret, nil
}

func corrupt(err error) error { return fmt.Errorf("%w: %w", ErrCorrupt, err) }

// readErr marks an error as the archive's, to tell it from one of writing the file.
type readErr struct{ r io.Reader }

func (e readErr) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		err = corrupt(err)
	}
	return n, err
}

func extractFile(root *os.Root, name string, r io.Reader) error {
	name = filepath.FromSlash(name)
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, readErr{r}); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}
