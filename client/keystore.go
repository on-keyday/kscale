package client

import (
	"errors"
	"flag"
	"log/slog"
	"sync"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/tpmkey"
)

// KeyStoreUsage is the usage of every enrolling binary's --key-store.
const KeyStoreUsage = "where the private key of this client's certificate is: file (default), unencrypted in <data>/client.<role>.boot, or tpm, in this machine's TPM 2.0 (" + tpmkey.DefaultDevice + "), so that a copy of the file is of no use elsewhere. For tpm the control plane has to know P-256 keys: upgrade it first. A key in the file moves to the TPM at the next renewal; the way back is a new enrollment."

// KeyStoreFlag registers --key-store on fs. After fs.Parse the result points to the selected
// store, which is nil for the file.
func KeyStoreFlag(fs *flag.FlagSet) *ca.KeyStore {
	keys := new(ca.KeyStore)
	fs.Func("key-store", KeyStoreUsage, func(value string) error {
		switch value {
		case "file":
			*keys = nil
		case "tpm":
			*keys = tpmkey.Device(tpmkey.DefaultDevice)
		default:
			return errors.New("want file or tpm")
		}
		return nil
	})
	return keys
}

var keyInFileWarned sync.Map // savePath -> struct{}

// warnKeyInFile logs when the key of boot, saved at savePath, is in the file though a store
// is selected for it. The next renewal moves it, which may be long after the client started,
// so whether the store can make a key is tried now. Once per process and file: a client
// reconnects every few seconds while the control plane is away.
func warnKeyInFile(boot *ca.BootstrapInfo, savePath string) {
	if boot.Keys == nil {
		return
	}
	if _, ok := boot.PrivateKey.(ca.SavedKey); ok {
		return
	}
	if _, warned := keyInFileWarned.LoadOrStore(savePath, struct{}{}); warned {
		return
	}
	key, err := boot.Keys.NewKey()
	if err != nil {
		slog.Error("the private key is still in the certificate file, and the selected key store cannot make one: the certificate is not renewed until it can", "path", savePath, "error", err)
		return
	}
	if _, ok := key.(ca.SavedKey); ok {
		slog.Warn("the private key is still in the certificate file, not in the selected key store; the next renewal replaces it with one that is", "path", savePath)
	}
}
