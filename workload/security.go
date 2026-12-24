package workload

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// DefaultStopTimeout is the SIGTERM grace, in seconds, for a container whose spec
// sets none (and for one being removed, which has no spec left). CRI's zero means
// "kill now", which is what every container used to get.
const DefaultStopTimeout = 10

// allowedCapabilities are the only Linux capabilities a spec may add. Containers
// run as root unless declared otherwise, by default without a user namespace, so a capability like SYS_ADMIN, NET_ADMIN
// or SYS_PTRACE hands out the node; these two only let a process lock memory and
// lift its own resource limits (an inference server pinning model weights).
var allowedCapabilities = map[string]bool{"IPC_LOCK": true, "SYS_RESOURCE": true}

// ValidateCapabilities accepts bare upper-case names from the allowlist only
// ("IPC_LOCK", not "CAP_IPC_LOCK"): CRI takes them in that form.
func ValidateCapabilities(caps []string) error {
	for _, c := range caps {
		if !allowedCapabilities[c] {
			return fmt.Errorf("capability %q not allowed (allowed: IPC_LOCK, SYS_RESOURCE)", c)
		}
	}
	return nil
}

// Seccomp modes (Spec.Seccomp). "" runs as SeccompRuntimeDefault too, but has
// its own spec hash: the one a container had before the field existed, when
// every container ran unconfined.
const (
	SeccompRuntimeDefault = "runtime-default" // the container runtime's own profile
	SeccompUnconfined     = "unconfined"      // no system call filter
)

// labelSeccomp is the seccomp mode a container was created with. A container
// without it is from an agent that predates the field, so unconfined.
const labelSeccomp = "kscale-seccomp"

// ValidateSeccomp accepts "" and the two modes. A profile file on the node
// (CRI's Localhost) is not offered: nothing delivers one there.
func ValidateSeccomp(mode string) error {
	switch mode {
	case "", SeccompRuntimeDefault, SeccompUnconfined:
		return nil
	}
	return fmt.Errorf("seccomp %q: want %s (the default) or %s", mode, SeccompRuntimeDefault, SeccompUnconfined)
}

// seccompMode is the mode a container of s is created with.
func (s Spec) seccompMode() string {
	switch {
	case s.Seccomp != "":
		return s.Seccomp
	case s.Unfiltered:
		return SeccompUnconfined
	}
	return SeccompRuntimeDefault
}

// linuxConfig is the container's CRI Linux section: the user, the seccomp profile, the
// AppArmor profile if one is declared, added capabilities, the other restrictions,
// resource limits and the OOM score. The seccomp profile is always stated: what the
// runtime does without one is up to the node's configuration. userns is the
// sandbox's user namespace (nil = the node's): CRI wants the same in both.
func linuxConfig(spec Spec, userns *criapi.UserNamespace) *criapi.LinuxContainerConfig {
	profile := criapi.SecurityProfile_RuntimeDefault
	if spec.seccompMode() == SeccompUnconfined {
		profile = criapi.SecurityProfile_Unconfined
	}
	sc := &criapi.LinuxContainerSecurityContext{Seccomp: &criapi.SecurityProfile{ProfileType: profile}}
	if user, _ := ParseRunAs(spec.RunAs); user != nil { // validated
		// The gid always goes along: without one the runtime takes the one in the
		// image's /etc/passwd, or root's.
		sc.RunAsUser = &criapi.Int64Value{Value: int64(user.UID)}
		sc.RunAsGroup = &criapi.Int64Value{Value: int64(user.GID)}
	}
	// Left out if not declared: the runtime then applies its default where the node has
	// AppArmor. Asking for that default would fail on a node without.
	if spec.ApparmorProfile != "" {
		sc.Apparmor = &criapi.SecurityProfile{ProfileType: criapi.SecurityProfile_Localhost, LocalhostRef: spec.ApparmorProfile}
	}
	sc.NoNewPrivs, sc.ReadonlyRootfs = spec.noNewPrivs(), spec.ReadonlyRootfs
	if userns != nil {
		sc.NamespaceOptions = &criapi.NamespaceOption{UsernsOptions: userns}
	}
	if len(spec.Capabilities) > 0 {
		sc.Capabilities = &criapi.Capability{AddCapabilities: append([]string(nil), spec.Capabilities...)}
	}
	return &criapi.LinuxContainerConfig{Resources: createResources(spec.Limits()), SecurityContext: sc}
}

// maxEnvFileBytes caps one env file: these hold a key or a token, not data.
const maxEnvFileBytes = 64 << 10

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// EnvFile is one parsed Spec.EnvFiles entry: the env var Key gets the content of
// Path inside volume Volume. It keeps secrets out of the declaration (which admin
// and monitor can list); only the reference is declared.
type EnvFile struct {
	Key    string
	Volume string
	Path   string // relative to the volume directory
}

// ParseEnvFiles parses "KEY=volume/path" entries.
func ParseEnvFiles(refs []string) ([]EnvFile, error) {
	out := make([]EnvFile, 0, len(refs))
	for _, r := range refs {
		key, ref, ok := strings.Cut(r, "=")
		if !ok || !envName.MatchString(key) {
			return nil, fmt.Errorf("env file %q: want KEY=volume/path with KEY a valid env name", r)
		}
		vol, p, ok := strings.Cut(ref, "/")
		if !ok || !volumeName.MatchString(vol) || strings.Contains(vol, "..") {
			return nil, fmt.Errorf("env file %q: want KEY=volume/path with volume matching %s", r, volumeName)
		}
		if p == "" || path.IsAbs(p) || path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../") {
			return nil, fmt.Errorf("env file %q: path inside the volume must be clean and relative", r)
		}
		out = append(out, EnvFile{Key: key, Volume: vol, Path: p})
	}
	return out, nil
}

// readEnvFiles resolves each env file inside its volume directory. The volume may
// be shared with a container that can plant symlinks in it, so each file is opened
// through os.Root, which refuses any path resolving outside the volume. One
// trailing newline is dropped (files written by echo / editors).
func (e *Engine) readEnvFiles(refs []EnvFile) ([]*criapi.KeyValue, error) {
	out := make([]*criapi.KeyValue, 0, len(refs))
	for _, r := range refs {
		dir := filepath.Join(e.volumeRoot, r.Volume)
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("env file %s: volume %s is not a plain directory under %s", r.Key, r.Volume, e.volumeRoot)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, fmt.Errorf("env file %s: %w", r.Key, err)
		}
		v, err := readCapped(root, r.Path)
		root.Close()
		if err != nil {
			return nil, fmt.Errorf("env file %s (%s/%s): %w", r.Key, r.Volume, r.Path, err)
		}
		v = strings.TrimSuffix(strings.TrimSuffix(v, "\n"), "\r")
		out = append(out, &criapi.KeyValue{Key: r.Key, Value: v})
	}
	return out, nil
}

func readCapped(root *os.Root, name string) (string, error) {
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxEnvFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxEnvFileBytes {
		return "", fmt.Errorf("larger than %d bytes", maxEnvFileBytes)
	}
	return string(b), nil
}
