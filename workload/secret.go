package workload

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Secret is a workload_secret as the control plane hands it to the node: the
// value, and Tag, a digest of the value keyed by a key only the control plane
// holds. Tag enters the spec hash (a changed value recreates the container), except
// that of an ImagePullSecret (pullauth.go); the
// agent never derives anything from the value itself.
type Secret struct {
	Value string `json:"value"`
	Tag   string `json:"tag"`
}

// SecretEnv is one parsed Spec.SecretEnv entry: env var Key gets the value of the
// workload_secret Name.
type SecretEnv struct {
	Key  string
	Name string
}

// secretName is what a workload_secret may be called: a label-like name, so a
// reference cannot be confused with a path or carry separators.
var secretName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// MaxSecretBytes caps a secret value, as maxEnvFileBytes caps an env file: these
// hold a key or a token, not data.
const MaxSecretBytes = maxEnvFileBytes

// ValidateSecret checks a workload_secret before the control plane stores it.
// The value may become an environment variable (it is not known here whether a
// container takes it as a file), so it cannot hold a NUL byte, and it
// travels as a protobuf string, so it must be UTF-8. Empty is refused: it is
// almost always an apply that forgot the value.
func ValidateSecret(name, value string) error {
	if !secretName.MatchString(name) {
		return fmt.Errorf("workload_secret name %q: want %s", name, secretName)
	}
	switch {
	case value == "":
		return fmt.Errorf("workload_secret %q: value is empty", name)
	case len(value) > MaxSecretBytes:
		return fmt.Errorf("workload_secret %q: value larger than %d bytes", name, MaxSecretBytes)
	case strings.IndexByte(value, 0) >= 0:
		return fmt.Errorf("workload_secret %q: value contains a NUL byte (an environment variable cannot)", name)
	case !utf8.ValidString(value):
		return fmt.Errorf("workload_secret %q: value is not valid UTF-8", name)
	}
	return nil
}

// ParseSecretEnv parses "KEY=<secret name>" entries.
func ParseSecretEnv(refs []string) ([]SecretEnv, error) {
	out := make([]SecretEnv, 0, len(refs))
	for _, r := range refs {
		key, name, ok := strings.Cut(r, "=")
		if !ok || !envName.MatchString(key) || !secretName.MatchString(name) {
			return nil, fmt.Errorf("secret env %q: want KEY=<secret name> with KEY a valid env name and the name matching %s", r, secretName)
		}
		out = append(out, SecretEnv{Key: key, Name: name})
	}
	return out, nil
}

// SecretNames returns the distinct workload_secret names a container's secretEnv,
// secretFiles and imagePullSecret ("" = none) reference, in first-reference order.
// Malformed entries are skipped (Validate refuses them).
func SecretNames(secretEnv, secretFiles []string, imagePullSecret string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, r := range secretEnv {
		if ref, err := ParseSecretEnv([]string{r}); err == nil {
			add(ref[0].Name)
		}
	}
	for _, r := range secretFiles {
		if ref, err := ParseSecretFiles([]string{r}); err == nil {
			add(ref[0].Name)
		}
	}
	if secretName.MatchString(imagePullSecret) {
		add(imagePullSecret)
	}
	return out
}

// secretNames is SecretNames of s.
func (s Spec) secretNames() []string {
	return SecretNames(s.SecretEnv, s.SecretFiles, s.ImagePullSecret)
}

// resolveSecretEnv turns spec's secret references into env entries. A reference
// to a secret the control plane did not send (it does not exist) is an error, so
// the caller refuses to create the container before tearing down the running one.
func resolveSecretEnv(spec Spec) ([]*criapi.KeyValue, error) {
	refs, err := ParseSecretEnv(spec.SecretEnv)
	if err != nil {
		return nil, err
	}
	out := make([]*criapi.KeyValue, 0, len(refs))
	for _, r := range refs {
		s, ok := spec.Secrets[r.Name]
		if !ok {
			return nil, fmt.Errorf("secret env %s: workload_secret %q does not exist", r.Key, r.Name)
		}
		out = append(out, &criapi.KeyValue{Key: r.Key, Value: s.Value})
	}
	return out, nil
}
