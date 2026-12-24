package client

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/objtrsf/objproto"
)

// RequireCAPinUsage is the usage of every enrolling binary's --require-ca-pin.
const RequireCAPinUsage = "refuse to enroll unless <data>/bootstrap.<role>.ca-pin names the control plane's root CA (sha256:<hex> of its public key, as cli --resource certificate --op ca prints it). Off: without that file the CA the control plane presents is trusted on first use, with a warning."

// RequireCAPinFlag registers --require-ca-pin on fs.
func RequireCAPinFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("require-ca-pin", false, RequireCAPinUsage)
}

// BootstrapTokenPath is where an enrolling client of role reads its bootstrap token.
func BootstrapTokenPath(dataDir, role string) string {
	return filepath.Join(dataDir, "bootstrap."+role+".token")
}

// CAPinPath is where an enrolling client of role reads the pins of the root CA it
// expects, next to its bootstrap token.
func CAPinPath(dataDir, role string) string {
	return filepath.Join(dataDir, "bootstrap."+role+".ca-pin")
}

// ReadCAPinPolicy reads the pins at path (ca.ParseCAPinPolicy). A missing file
// means no pins; any other read or parse error is returned (a link that leads nowhere is
// not a missing file, storage.NotThere), and so is a file that
// holds no pin, so that a damaged pin file never degrades to trust on first use.
func ReadCAPinPolicy(path string, require bool) (ca.CAPinPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if err := storage.NotThere(path, err); err != nil {
			return ca.CAPinPolicy{}, fmt.Errorf("read CA pin: %w", err)
		}
		return ca.CAPinPolicy{Require: require}, nil
	}
	p, err := ca.ParseCAPinPolicy(string(data), require)
	if err != nil {
		return ca.CAPinPolicy{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(p.Pins) == 0 {
		return ca.CAPinPolicy{}, fmt.Errorf("%s: holds no CA pin", path)
	}
	return p, nil
}

// WriteCAPin writes the pin of the CA certificate caDER to path, in the form
// ReadCAPinPolicy reads.
func WriteCAPin(path string, caDER []byte) error {
	pin, err := ca.CAPin(caDER)
	if err != nil {
		return err
	}
	// Through a rename, so that a client reading the file never sees it half written.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(pin + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// EnrollFromDataDir enrolls as role the way every kscale binary does: it reuses the
// cert cached at ClientCertPath(dataDir, role), or else enrolls with the token at
// BootstrapTokenPath and checks the CA against the pins at CAPinPath. The token and
// the pins are read only when no cert is cached; a cached cert is used as it is,
// whatever CA it was enrolled against. keys is where the private key is (KeyStoreFlag; nil:
// in the file), as in EnrollWithKeys.
func EnrollFromDataDir(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, dataDir, role, commonName string, requireCAPin bool, keys ca.KeyStore) (*ca.BootstrapInfo, error) {
	savePath := ClientCertPath(dataDir, role)
	var token []byte
	var pin ca.CAPinPolicy
	if _, err := os.Stat(savePath); err != nil {
		if err := storage.NotThere(savePath, err); err != nil {
			return nil, fmt.Errorf("%s cached cert: %w", role, err)
		}
		token, err = os.ReadFile(BootstrapTokenPath(dataDir, role))
		if err != nil {
			return nil, fmt.Errorf("read %s bootstrap token: %w", role, err)
		}
		pin, err = ReadCAPinPolicy(CAPinPath(dataDir, role), requireCAPin)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", role, err)
		}
	}
	return EnrollWithKeys(ctx, ep, cid, commonName, token, role, savePath, pin, keys)
}
