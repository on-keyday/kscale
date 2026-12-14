package lbconnid

import (
	"bytes"
	"testing"
)

func configBits(t *testing.T, g *QUICLBConnIDGenerator) uint8 {
	t.Helper()
	cid, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatalf("GenerateConnectionID: %v", err)
	}
	if cid.Len() != g.ConnectionIDLen() {
		t.Fatalf("CID length %d, want %d", cid.Len(), g.ConnectionIDLen())
	}
	return cid.Bytes()[0] >> 5
}

func TestConfigIDBeforeSetConfigIsReserved(t *testing.T) {
	g := NewQUICLBConnIDGenerator(42, 17)
	if got := configBits(t, g); got != UnconfiguredConfigID {
		t.Fatalf("codepoint before SetConfig = %d, want 0b111", got)
	}
	if got := g.ConfigID(); got != UnconfiguredConfigID {
		t.Fatalf("ConfigID() = %d, want %d", got, UnconfiguredConfigID)
	}
}

// TestSetConfigIsIdempotent: the codepoint is what the control plane assigned, not a
// count of pushes — the old generator advanced it on every SyncSecret, so a re-push of
// the same key moved it.
func TestSetConfigIsIdempotent(t *testing.T) {
	g := NewQUICLBConnIDGenerator(42, 17)
	k := bytes.Repeat([]byte{0x5a}, KeyLen)
	for i, wantChanged := range []bool{true, false} {
		changed, err := g.SetConfig(3, k)
		if err != nil {
			t.Fatalf("SetConfig #%d: %v", i, err)
		}
		if changed != wantChanged {
			t.Fatalf("SetConfig #%d changed = %v, want %v", i, changed, wantChanged)
		}
		for n := 0; n < 8; n++ {
			if got := configBits(t, g); got != 3 {
				t.Fatalf("after SetConfig #%d: codepoint %d, want 3", i, got)
			}
		}
	}
	// A new key under a new ID switches the codepoint.
	k2 := bytes.Repeat([]byte{0xa5}, KeyLen)
	if changed, err := g.SetConfig(4, k2); err != nil || !changed {
		t.Fatalf("SetConfig(4, k2) = %v, %v; want changed", changed, err)
	}
	if got := configBits(t, g); got != 4 {
		t.Fatalf("codepoint %d, want 4", got)
	}
}

func TestSetConfigRejects(t *testing.T) {
	g := NewQUICLBConnIDGenerator(42, 17)
	k := bytes.Repeat([]byte{1}, KeyLen)
	if _, err := g.SetConfig(UnconfiguredConfigID, k); err == nil {
		t.Fatal("SetConfig(7, …) accepted the reserved codepoint")
	}
	if _, err := g.SetConfig(2, k[:8]); err == nil {
		t.Fatal("SetConfig accepted an 8-byte key")
	}
	// A refused call leaves the generator unconfigured.
	if got := configBits(t, g); got != UnconfiguredConfigID {
		t.Fatalf("codepoint after refused SetConfig = %d, want 0b111", got)
	}
}

// TestCIDHidesServerID: with a config the CID body is encrypted with its key, so
// the server ID does not show through.
func TestCIDHidesServerID(t *testing.T) {
	g := NewQUICLBConnIDGenerator(0x01020304, 17)
	if _, err := g.SetConfig(0, bytes.Repeat([]byte{7}, KeyLen)); err != nil {
		t.Fatal(err)
	}
	cid, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cid.Bytes()[1:5], []byte{1, 2, 3, 4}) {
		t.Fatal("server ID appears in the clear in an encrypted CID")
	}
}
