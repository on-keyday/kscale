package l4lbdrv

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"syscall"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/internal/ebpfobj"
)

// sharedKeyLen is the length of the QUIC-LB key (AES-128).
const sharedKeyLen = 16

type CryptoInitBinding struct {
	CryptoInit   *ebpf.Program `ebpf:"crypto_init"`
	CryptoCtxMap *ebpf.Map     `ebpf:"__crypto_ctx_map"`
	// Status is what the last run of CryptoInit came to: 0 or a negative errno. The
	// program itself returns 0 whatever happened. Reading it maps .bss, which the kernel
	// allows only while it sees no kptr there: init_crypto.c's dummy must stay volatile.
	Status *ebpf.Variable `ebpf:"status"`
}

// contextError is why the last run of CryptoInit left no context with its key in the
// map, nil if it did. Replacing an earlier context is no error (init_crypto.c).
func (b *CryptoInitBinding) contextError() error {
	var status int32
	if err := b.Status.Get(&status); err != nil {
		return fmt.Errorf("read the status of crypto init: %w", err)
	}
	if status != 0 {
		return fmt.Errorf("crypto init made no AES context for the QUIC-LB key (does the kernel have ecb(aes)?): %w", syscall.Errno(-status))
	}
	return nil
}

// InitCrypto writes sharedKey into the crypto context map pinned at cryptoMap,
// creating and pinning the map if there is none, by running obj (init_crypto.o).
// If the kernel cannot create the context, that is an error, no map is pinned, and one
// that was there keeps its context: without a context lb.c drops every packet that it
// routes by a QUIC-LB connection ID.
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
	// Not an ObjectError: it is the kernel that lacks the cipher or the memory.
	if err := bindings.contextError(); err != nil {
		return fail(err)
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
