package workload

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/on-keyday/kscale/ca"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// A container's identity (Spec.IdentityDir) is a short-lived client certificate for the
// control plane, with its key, in one file:
//
//	<secret root>/<container>.identity/client.container.boot
//
// The directory is mounted read-only at IdentityDir. The control plane drives it: it asks
// for a public key (NewIdentityKey), signs it, and sends the certificate (InstallIdentity),
// before the push that creates the container and again well before the certificate expires.
//
//   - The key is made here and is nowhere but in that file, on a tmpfs: not in the
//     declaration, the runtime's records, or the agent's restore and rollout records.
//   - The directory is mounted, not the file: a bind mount of a file would keep
//     showing the first certificate. A new file is renamed over the old one, and key and
//     certificate are one file, so a reader sees one matching pair or the other.
//   - The container is not created while there is no file. After a node reboot without the
//     control plane it therefore waits for it: nobody else can issue a certificate. A file
//     that is there but expired does not hold the container back.
//
// The file is the form every kscale client caches its enrollment in, under the name it looks
// for (client.ClientCertPath with the role "container").

// IdentityFile is the file in IdentityDir.
const IdentityFile = "client.container.boot"

const identityDirSuffix = ".identity"

// identityName is what a container with an identity may be called: its name is a label of
// the certificate's CommonName, where names compare without case.
var identityName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validateIdentity(s Spec, vols []Volume) error {
	if s.IdentityDir == "" {
		return nil
	}
	if !identityName.MatchString(s.Name) {
		return fmt.Errorf("identity_dir: the container's name %q becomes part of a certificate's name: want lower-case letters, digits and inner hyphens, at most 63", s.Name)
	}
	if err := checkMountPath(s.IdentityDir); err != nil {
		return fmt.Errorf("identity_dir %q: %w", s.IdentityDir, err)
	}
	for _, v := range vols {
		if within(s.IdentityDir, v.ContainerPath) || within(v.ContainerPath, s.IdentityDir) {
			return fmt.Errorf("identity_dir %s: overlaps volume %s at %s", s.IdentityDir, v.Name, v.ContainerPath)
		}
	}
	files, err := ParseSecretFiles(s.SecretFiles)
	if err != nil {
		return err
	}
	for _, f := range files {
		if within(s.IdentityDir, f.Path) || within(f.Path, s.IdentityDir) {
			return fmt.Errorf("identity_dir %s: overlaps secret file %s", s.IdentityDir, f.Path)
		}
	}
	return nil
}

func (e *Engine) identityDir(name string) string {
	return filepath.Join(e.secretRoot, name+identityDirSuffix)
}

// identityReady reports why name can have no identity on this node.
func (e *Engine) identityReady(name string) error {
	if !identityName.MatchString(name) {
		return fmt.Errorf("identity: container name %q", name)
	}
	if e.secretRoot == "" {
		return errors.New("identity: this agent has no directory for secrets")
	}
	if err := e.checkSecretRoot(); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

// NewIdentityKey makes a key pair for the identity of spec's container and returns the
// public key. The private key waits in memory for InstallIdentity; the file the container
// reads stays as it is until then.
//
// If the container was made from this very spec, has exited and is not to run again, there
// is no key: the credential is removed and ended reported. Only the secrets' tags are
// looked at, not their values.
func (e *Engine) NewIdentityKey(ctx context.Context, spec Spec) (_ ed25519.PublicKey, ended bool, _ error) {
	if err := e.identityReady(spec.Name); err != nil {
		return nil, false, err
	}
	if spec.Restart != "always" {
		e.mu.Lock()
		defer e.mu.Unlock()
		_, ctrs, err := e.managed(ctx)
		if err != nil {
			return nil, false, fmt.Errorf("identity: %w", err)
		}
		if c := ctrs[spec.Name]; c != nil && c.State == criapi.ContainerState_CONTAINER_EXITED && c.Labels[labelSpecHash] == specHash(spec) {
			return nil, true, e.removeIdentity(spec.Name, false)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, fmt.Errorf("identity: %w", err)
	}
	e.identityMu.Lock()
	defer e.identityMu.Unlock()
	e.identityKeys[spec.Name] = priv
	return pub, false, nil
}

// InstallIdentity writes the certificate for the last NewIdentityKey of name, with that
// key and the CA certificate (both DER), where its container reads it.
func (e *Engine) InstallIdentity(name string, cert, caCert []byte) error {
	if err := e.identityReady(name); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert)
	if err != nil {
		return fmt.Errorf("identity: certificate: %w", err)
	}
	if _, err := x509.ParseCertificate(caCert); err != nil {
		return fmt.Errorf("identity: CA certificate: %w", err)
	}
	e.identityMu.Lock()
	defer e.identityMu.Unlock()
	key, ok := e.identityKeys[name]
	if !ok {
		return fmt.Errorf("identity: no key of container %q waits for a certificate", name)
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(key.Public()) {
		return fmt.Errorf("identity: the certificate is not for the last key made for container %q", name)
	}
	bundle, err := (&ca.BootstrapInfo{CACert: caCert, PeerCert: caCert, SelfCert: cert, PrivateKey: key}).DumpResult()
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	if err := writeIdentity(e.identityDir(name), bundle); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	delete(e.identityKeys, name)
	return nil
}

// writeIdentity replaces the file in dir. Every user may read it: the secret root above
// keeps the node's other users out, and in the container the process may run as any uid
// (as for secret_files).
func writeIdentity(dir string, bundle []byte) error {
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := ownDir(dir); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil { // whatever the umask
		return err
	}
	// One name, so that what a write that died left is replaced by the next.
	tmp := filepath.Join(dir, "."+IdentityFile+".new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	err := os.WriteFile(tmp, bundle, 0o400)
	if err == nil {
		err = os.Chmod(tmp, 0o444)
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, IdentityFile))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// identityMount is the mount of spec's identity (none without IdentityDir); an error when
// it has not been delivered.
func (e *Engine) identityMount(spec Spec) ([]*criapi.Mount, error) {
	if spec.IdentityDir == "" {
		return nil, nil
	}
	if err := e.identityReady(spec.Name); err != nil {
		return nil, err
	}
	dir := e.identityDir(spec.Name)
	if _, err := os.Lstat(filepath.Join(dir, IdentityFile)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("identity: the control plane has not issued a certificate for the container on this node yet")
		}
		return nil, fmt.Errorf("identity: %w", err)
	}
	return []*criapi.Mount{{HostPath: dir, ContainerPath: spec.IdentityDir, Readonly: true}}, nil
}

// removeIdentity removes name's credential. mounted: a container may still have the
// directory mounted. It then stays, empty: a new one at the same path would not be the one
// the container sees, if it is declared with the identity again before it is replaced.
func (e *Engine) removeIdentity(name string, mounted bool) error {
	e.identityMu.Lock()
	defer e.identityMu.Unlock()
	delete(e.identityKeys, name)
	dir := e.identityDir(name)
	if !mounted {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("identity: %w", err)
		}
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	for _, ent := range entries {
		if err := os.Remove(filepath.Join(dir, ent.Name())); err != nil {
			return fmt.Errorf("identity: %w", err)
		}
	}
	return nil
}

// sweepIdentities removes the identities, and the keys that wait for a certificate, of
// containers that are not declared with one. Called with e.mu held, after an Apply.
func (e *Engine) sweepIdentities(ctx context.Context) {
	if e.secretRoot == "" {
		return
	}
	declared := func(name string) bool { return e.desired[name].IdentityDir != "" }
	e.identityMu.Lock()
	for name := range e.identityKeys {
		if !declared(name) {
			delete(e.identityKeys, name)
		}
	}
	e.identityMu.Unlock()
	entries, err := os.ReadDir(e.secretRoot)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			e.logger.Warn("workload: sweep identities", "error", err)
		}
		return
	}
	var stale []string
	for _, ent := range entries {
		name, ok := strings.CutSuffix(ent.Name(), identityDirSuffix)
		if ok && ent.IsDir() && identityName.MatchString(name) && !declared(name) {
			stale = append(stale, name)
		}
	}
	if len(stale) == 0 {
		return
	}
	// What is there after the converge: an old container may still wait for its replacement.
	_, ctrs, listErr := e.managed(ctx)
	for _, name := range stale {
		c := ctrs[name]
		mounted := listErr != nil || c != nil && c.State != criapi.ContainerState_CONTAINER_EXITED
		if err := e.removeIdentity(name, mounted); err != nil {
			e.logger.Warn("workload: remove identity", "name", name, "error", err)
		}
	}
}
