package l4lbdrv

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/internal/ebpfobj"
)

// sharedKeyLen is the length of the QUIC-LB key (AES-128).
const sharedKeyLen = 16

type CryptoInitBinding struct {
	CryptoInit   *ebpf.Program `ebpf:"crypto_init"`
	CryptoCtxMap *ebpf.Map     `ebpf:"__crypto_ctx_map"`
}

// InitCrypto writes sharedKey into the crypto context map pinned at cryptoMap,
// creating and pinning the map if there is none, by running obj (init_crypto.o).
func InitCrypto(logger *slog.Logger, obj Object, cryptoMap, cryptoMapDir string, sharedKey []byte) error {
	spec, err := obj.cryptoSpec()
	if err != nil {
		return err
	}

	var cryptoMapExists bool
	var cryptoMapPass string

	if _, exists := os.Stat(cryptoMap); !os.IsNotExist(exists) {
		spec.Maps["__crypto_ctx_map"].Pinning = ebpf.PinByName
		cryptoMapExists = true
		cryptoMapPass = cryptoMapDir
	}

	var bindings CryptoInitBinding
	if err := spec.LoadAndAssign(&bindings, &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			LogLevel:     0,
			LogSizeStart: 1 * 1024 * 1024,
		},
		Maps: ebpf.MapOptions{
			PinPath: cryptoMapPass,
		},
	}); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			for _, line := range ve.Log {
				slog.Error("Full verifier log", slog.String("line", line))
			}
		}
		return fmt.Errorf("failed to bind spec: %w", ebpfobj.LoadError(err))
	}
	// fail closes what was loaded: a failing reload is retried on every reconnect.
	fail := func(err error) error {
		bindings.CryptoInit.Close()
		bindings.CryptoCtxMap.Close()
		return err
	}

	if len(sharedKey) != sharedKeyLen {
		return fail(fmt.Errorf("shared key must be %d bytes, got %d bytes", sharedKeyLen, len(sharedKey)))
	}
	var quicLBContext QuiclbSharedKey
	copy(quicLBContext.Key[:], sharedKey)

	logger.Info("Running crypto init program to set shared key")
	_, err = bindings.CryptoInit.Run(&ebpf.RunOptions{
		Context: &quicLBContext,
	})
	if err != nil {
		return fail(fmt.Errorf("failed to test crypto init: %w", err))
	}

	if !cryptoMapExists {
		err = bindings.CryptoCtxMap.Pin(cryptoMap)
		if err != nil {
			return fail(fmt.Errorf("failed to pin crypto context map %q: %w", cryptoMap, err))
		}
		logger.Info("Crypto context map pinned", slog.String("path", cryptoMap))
	} else {
		logger.Info("Crypto context map already exists, using existing map", slog.String("path", cryptoMap))
	}

	if err := bindings.CryptoInit.Close(); err != nil {
		return fmt.Errorf("failed to close crypto init program: %w", err)
	}
	if err := bindings.CryptoCtxMap.Close(); err != nil {
		return fmt.Errorf("failed to close crypto context map: %w", err)
	}

	return nil
}
