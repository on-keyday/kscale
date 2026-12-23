package wire

import (
	"bytes"
	"testing"
)

// TestControlBytes: the mandatory section of RFC 5880 4.1, bit by bit.
func TestControlBytes(t *testing.T) {
	c := &Control{DetectMult: 3, Length: 24, MyDiscriminator: 0x01020304, YourDiscriminator: 0x05060708,
		DesiredMinTxInterval: 300000, RequiredMinRxInterval: 1000000}
	c.SetVersion(1)
	c.SetDiag(Diag_DetectionTimeExpired)
	c.SetSta(State_Up)
	c.SetPoll(true)
	c.SetControlPlaneIndependent(true)
	want := []byte{0x21, 0xe8, 3, 24, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x04, 0x93, 0xe0, 0, 0x0f, 0x42, 0x40, 0, 0, 0, 0}
	if got := c.MustEncodeCopy(nil); !bytes.Equal(got, want) {
		t.Fatalf("encoded %x, want %x", got, want)
	}
	d := &Control{}
	if err := d.DecodeExact(want); err != nil {
		t.Fatal(err)
	}
	if *d != *c || d.Sta() != State_Up || d.Diag() != Diag_DetectionTimeExpired || d.Final() {
		t.Fatalf("decoded %+v, want %+v", d, c)
	}
	if err := d.DecodeExact(want[:23]); err == nil {
		t.Fatal("23 bytes decoded")
	}
}
