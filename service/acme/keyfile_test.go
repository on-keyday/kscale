package acme

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The private key Obtain distributes must be flagged Private: a SendFile without it lands
// on the node as 0644, readable by every other user there, and a key sitting world-readable
// on a machine serving the certificate is no longer a secret.
func TestKeyFileRequestFlagsPrivateKey(t *testing.T) {
	const name = "example.com.key"
	pem := []byte("-----BEGIN PRIVATE KEY-----\nmjw==\n-----END PRIVATE KEY-----\n")
	req := keyFileRequest(name, pem)

	if !req.Private {
		t.Error("the key request is not Private: the agent writes the key 0644, world-readable")
	}
	if req.SaveAs != name {
		t.Errorf("save_as = %q, want %q", req.SaveAs, name)
	}
	if req.FileName != name {
		t.Errorf("file_name = %q, want %q", req.FileName, name)
	}
	if string(req.Content) != string(pem) {
		t.Errorf("content = %q, want the key PEM as obtained", req.Content)
	}
	// The digest is of the content itself, so a node that receives a damaged body refuses
	// it and keeps the key it already has rather than storing a broken one.
	sum := sha256.Sum256(pem)
	if want := "sha256:" + hex.EncodeToString(sum[:]); req.Digest != want {
		t.Errorf("digest = %q, want %s", req.Digest, want)
	}
}
