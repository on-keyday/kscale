package workload

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Secret files (Spec.SecretFiles) hand a workload_secret to a container as a
// file. An environment variable is part of the container's record, which the
// runtime keeps in its database on disk and shows to every client; a file's value
// is in neither. The record names only the path below:
//
//	<secret root>/<container>.<spec hash>/<index in SecretFiles>
//
// Each file is bind-mounted read-only at its path in the container. The root must
// be on a memory-backed filesystem (checked before every use), so these files
// never reach a disk, except through swap. The agent's own restore and rollout
// records do hold the value (record.go).
//
// The root is 0700, so on the node only the agent's user and root get to a file;
// the file is 0444, so in the container every process can read it. Handing it to the
// container's user alone would take a chown, for which the agent needs CAP_CHOWN
// when it does not run as root, and a uid, which an image may give as a name only
// its own files resolve.
//
// One directory per spec hash, which covers the values' tags: a rotated secret
// recreates the container, and its files are written next to those of the running
// one, never over them. The files go with the container (removeSecretFiles) and
// sweepSecretFiles removes what an agent that died in between left. A bind mount
// outlives the file's name, so removing one never takes it from a process.

// DefaultSecretRoot is where the agent keeps secret files. /run is a tmpfs on a
// systemd node, where only root can create this directory: for an agent that runs
// as another user its unit does (RuntimeDirectory=kscale-workload-secrets,
// RuntimeDirectoryMode=0700, RuntimeDirectoryPreserve=yes).
const DefaultSecretRoot = "/run/kscale-workload-secrets"

// WithSecretRoot sets the directory secret files are written under: the engine's
// own (it removes the containers' directories in it), at the same path for the runtime, never mounted
// into a container. Without it a spec with SecretFiles is not created.
func WithSecretRoot(dir string) Option { return func(e *Engine) { e.secretRoot = dir } }

// SecretFile is one parsed Spec.SecretFiles entry: the file Path in the container
// holds the value of the workload_secret Name.
type SecretFile struct {
	Path string
	Name string
}

// ParseSecretFiles parses "/container/path=<secret name>" entries. A secret name
// holds no "=", so the last one separates.
func ParseSecretFiles(refs []string) ([]SecretFile, error) {
	out := make([]SecretFile, 0, len(refs))
	for _, r := range refs {
		i := strings.LastIndexByte(r, '=')
		if i < 0 || !secretName.MatchString(r[i+1:]) {
			return nil, fmt.Errorf("secret file %q: want /container/path=<secret name> with the name matching %s", r, secretName)
		}
		if err := checkMountPath(r[:i]); err != nil {
			return nil, fmt.Errorf("secret file %q: %w", r, err)
		}
		out = append(out, SecretFile{Path: r[:i], Name: r[i+1:]})
	}
	return out, nil
}

// checkMountPath refuses a container path the agent does not mount a secret at.
func checkMountPath(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.ContainsFunc(p, unicode.IsControl) {
		return errors.New("container path must be a clean absolute path other than /")
	}
	for _, part := range strings.Split(p, "/") {
		if len(part) > 255 {
			return errors.New("a name in the container path is longer than 255 bytes")
		}
	}
	for _, sys := range []string{"/proc", "/sys", "/dev"} {
		if within(p, sys) {
			return fmt.Errorf("container path must not be under %s", sys)
		}
	}
	return nil
}

// within reports whether the clean absolute path p is dir or below it.
func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// validateSecretFiles also refuses paths that cannot be mounted together: the
// create would fail after the running container has been torn down. A file inside a
// volume is refused as well: the runtime would leave an empty file in the volume
// as the mount point, or fail to if the volume is read-only. What depends on the
// image is not seen here (a directory at that path, a symlink on the way): that
// create fails with the old container gone, unless update_deadline is set.
func validateSecretFiles(refs []string, vols []Volume) error {
	files, err := ParseSecretFiles(refs)
	if err != nil {
		return err
	}
	for i, f := range files {
		for _, other := range files[:i] {
			if within(f.Path, other.Path) || within(other.Path, f.Path) {
				return fmt.Errorf("secret files %s and %s: one path is the other or lies below it", other.Path, f.Path)
			}
		}
		for _, v := range vols {
			if within(f.Path, v.ContainerPath) || within(v.ContainerPath, f.Path) {
				return fmt.Errorf("secret file %s: overlaps volume %s at %s", f.Path, v.Name, v.ContainerPath)
			}
		}
	}
	return nil
}

// checkSecretFiles reports why spec's secret files could not be written: a
// workload_secret the control plane did not send, or no usable root.
func (e *Engine) checkSecretFiles(spec Spec) error {
	files, err := ParseSecretFiles(spec.SecretFiles)
	if err != nil || len(files) == 0 {
		return err
	}
	for _, f := range files {
		if _, ok := spec.Secrets[f.Name]; !ok {
			return fmt.Errorf("secret file %s: workload_secret %q does not exist", f.Path, f.Name)
		}
	}
	if e.secretRoot == "" {
		return errors.New("secret files: this agent has no directory for them")
	}
	return e.checkSecretRoot()
}

// checkSecretRoot makes the secret root if it is missing, and reports why a secret must not
// be written there.
func (e *Engine) checkSecretRoot() error {
	if err := os.MkdirAll(e.secretRoot, 0o700); err != nil {
		return fmt.Errorf("secret root: %w", err)
	}
	if err := ownDir(e.secretRoot); err != nil {
		return fmt.Errorf("secret root: %w", err)
	}
	// Not made private here: a flag that names a shared directory must not close it.
	if fi, err := os.Lstat(e.secretRoot); err != nil {
		return fmt.Errorf("secret root: %w", err)
	} else if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("secret root: %s is open to other users (mode %04o), want 0700", e.secretRoot, fi.Mode().Perm())
	}
	if err := memoryBacked(e.secretRoot); err != nil {
		return fmt.Errorf("secret root: %w", err)
	}
	return nil
}

// memoryBacked fails unless dir is on a tmpfs or ramfs (a test replaces it).
var memoryBacked = func(dir string) error {
	const tmpfsMagic, ramfsMagic = 0x01021994, 0x858458f6 // statfs(2)
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statfs %s: %w", dir, err)
	}
	if t := uint32(st.Type); t != tmpfsMagic && t != ramfsMagic {
		return fmt.Errorf("%s is not on a tmpfs; a secret written there would stay on the disk", dir)
	}
	return nil
}

// writeSecretFiles writes the files of spec's container (hash is its spec hash)
// and returns their mounts. What an earlier attempt left there is replaced.
func (e *Engine) writeSecretFiles(spec Spec, hash string) ([]*criapi.Mount, error) {
	if len(spec.SecretFiles) == 0 {
		return nil, nil
	}
	if err := e.checkSecretFiles(spec); err != nil {
		return nil, err
	}
	files, _ := ParseSecretFiles(spec.SecretFiles) // checked above
	dir := e.secretDir(spec.Name, hash)
	if err := os.RemoveAll(dir); err != nil {
		return nil, fmt.Errorf("secret files: %w", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secret files: %w", err)
	}
	mounts := make([]*criapi.Mount, 0, len(files))
	for i, f := range files {
		host := filepath.Join(dir, strconv.Itoa(i))
		err := os.WriteFile(host, []byte(spec.Secrets[f.Name].Value), 0o400)
		if err == nil {
			err = os.Chmod(host, 0o444) // whatever the umask
		}
		if err != nil {
			e.removeSecretFiles(spec.Name, hash)
			return nil, fmt.Errorf("secret file %s: %w", f.Path, err)
		}
		mounts = append(mounts, &criapi.Mount{HostPath: host, ContainerPath: f.Path, Readonly: true})
	}
	return mounts, nil
}

func secretDirName(name, hash string) string { return logDirName(name) + "." + hash }

func (e *Engine) secretDir(name, hash string) string {
	return filepath.Join(e.secretRoot, secretDirName(name, hash))
}

// removeSecretFiles removes the files of name's container with spec hash hash. A
// failure is logged; the next converge's sweep tries again.
func (e *Engine) removeSecretFiles(name, hash string) {
	if e.secretRoot == "" || hash == "" {
		return
	}
	if err := os.RemoveAll(e.secretDir(name, hash)); err != nil {
		e.logger.Warn("workload: remove secret files", "name", name, "error", err)
	}
}

// secretDirPattern is what secretDirName returns.
var secretDirPattern = regexp.MustCompile(`\.[0-9a-f]{32}$`)

// sweepSecretFiles removes every container's directory under the secret root that
// belongs to none in ctrs, the runtime's current ones. Anything not named like one
// is left, in case the root is a directory shared with something else. An exited container needs its
// files no more: it is never started again, only replaced.
func (e *Engine) sweepSecretFiles(ctrs map[string]*criapi.Container) {
	if e.secretRoot == "" {
		return
	}
	entries, err := os.ReadDir(e.secretRoot)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			e.logger.Warn("workload: sweep secret files", "error", err)
		}
		return
	}
	keep := map[string]bool{}
	for name, c := range ctrs {
		if c.State != criapi.ContainerState_CONTAINER_EXITED {
			keep[secretDirName(name, c.Labels[labelSpecHash])] = true
		}
	}
	for _, ent := range entries {
		if keep[ent.Name()] || !ent.IsDir() || !secretDirPattern.MatchString(ent.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(e.secretRoot, ent.Name())); err != nil {
			e.logger.Warn("workload: remove secret files", "dir", ent.Name(), "error", err)
		}
	}
}
