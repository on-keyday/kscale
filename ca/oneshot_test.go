package ca

import "testing"

// A bootstrap or a cert renewal connection has nothing left to serve once the
// handshake hands over the certificate; any other app is a served peer.
func TestHandshakeResultOneShot(t *testing.T) {
	for app, want := range map[string]bool{
		"bootstrap":   true,
		"update_cert": true,
		"net":         false,
		"admin":       false,
		"monitor":     false,
	} {
		if got := (&HandshakeResult{App: app}).OneShot(); got != want {
			t.Errorf("OneShot(%q) = %v, want %v", app, got, want)
		}
	}
}
