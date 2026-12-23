package tpmkey

import (
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// Attributes are what the TPM recorded about k when it made it.
func Attributes(t *testing.T, k *Key) tpm2.TPMAObject {
	t.Helper()
	area, err := k.pub.Contents()
	if err != nil {
		t.Fatal(err)
	}
	return area.ObjectAttributes
}
