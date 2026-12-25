//go:build linux

package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// withoutCipher is init_crypto.o asking for a cipher that no kernel has, as a kernel
// without ecb(aes) sees the real one. "aes)" is replaced and not the whole name, which
// the compiler may store as two immediates.
func withoutCipher(t *testing.T) Object {
	t.Helper()
	o := mustObject(t, "../c/init_crypto.o")
	if !bytes.Contains(o.Data, []byte("aes)")) {
		t.Fatal("init_crypto.o does not contain the cipher's name")
	}
	return Object{Name: "no-cipher.o", Data: bytes.ReplaceAll(o.Data, []byte("aes)"), []byte("xyz)"))}
}

// TestInitCryptoReportsNoContext: a crypto_init that could not create the context is an
// error. It pins no map at start, and leaves a running balancer the key it has.
func TestInitCryptoReportsNoContext(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	dir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-l4lbdrv-crypto-")
	if err != nil {
		t.Fatalf("pin dir on bpffs: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pin := filepath.Join(dir, "__crypto_ctx_map")
	// A key and a connection ID of the QUIC-LB draft's test vectors.
	key, _ := hex.DecodeString("8f95f09245765f80256934e50c66207f")
	encrypted, _ := hex.DecodeString("0720b1d07b359d3c")
	decrypted, _ := hex.DecodeString("07ed793aee080dbf")
	good, bad := mustObject(t, "../c/init_crypto.o"), withoutCipher(t)

	refused := func(what string, err error) {
		t.Helper()
		var oe *ObjectError
		if !errors.Is(err, unix.EOPNOTSUPP) || errors.As(err, &oe) {
			t.Fatalf("%s without the cipher: %v, want EOPNOTSUPP and no ObjectError", what, err)
		}
	}

	refused("InitCrypto", InitCrypto(slog.Default(), bad, pin, dir, key))
	if _, err := os.Stat(pin); !os.IsNotExist(err) {
		t.Fatalf("a map without a context was pinned (stat: %v)", err)
	}
	badFile := filepath.Join(t.TempDir(), "no-cipher.o")
	if err := os.WriteFile(badFile, bad.Data, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: badFile, EBPFPinDir: dir},
		&DynamicConfig{VIP: netip.MustParseAddr("192.0.2.10"), SharedKey: key, MTU: 1500})
	refused("New", err)

	// The second run gives a map that has a context a new one, which is no error.
	for range 2 {
		if err := InitCrypto(slog.Default(), good, pin, dir, key); err != nil {
			t.Fatalf("InitCrypto: %v", err)
		}
	}
	refused("InitCrypto over a pinned map", InitCrypto(slog.Default(), bad, pin, dir, []byte("another key 0123")))

	b, err := BindBalancer(slog.Default(), mustObject(t, "../c/lb.o"), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	in := &TestDecrypt{Len: uint8(len(encrypted))}
	copy(in.ConnectionId[:], encrypted)
	data, err := binary.Append(nil, binary.NativeEndian, in)
	if err != nil {
		t.Fatal(err)
	}
	ret, out, err := b.TestDecrypt.Test(data)
	if err != nil || ret != 0 || !bytes.HasPrefix(out, decrypted) {
		t.Fatalf("decrypt with the first key after the failed change: ret %d, %x, err %v; want %x", int32(ret), out, err, decrypted)
	}
}

// TestCryptoObjectWithoutStatus: an init_crypto.o that cannot say whether it worked is
// refused before anything is loaded.
func TestCryptoObjectWithoutStatus(t *testing.T) {
	if _, err := os.Stat("../c/init_crypto.o"); err != nil {
		t.Skip("needs `make -C l4lb/c`")
	}
	o := mustObject(t, "../c/init_crypto.o")
	if err := o.CheckCrypto(); err != nil {
		t.Fatal(err)
	}
	o.Data = bytes.ReplaceAll(o.Data, []byte("\x00status\x00"), []byte("\x00statuz\x00"))
	if err := o.CheckCrypto(); err == nil || !strings.Contains(err.Error(), "no variable status") {
		t.Fatalf("without status: %v", err)
	}
}
