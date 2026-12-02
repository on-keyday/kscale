package server

import (
	"crypto/tls"
	"slices"
	"testing"
)

// The TCP listener offers h2 and http/1.1 by ALPN: serving a hand-made
// tls.NewListener, net/http never adds h2 itself, so without this every HTTPS
// client fell back to HTTP/1.1. The shared config (also HTTP/3's) is untouched.
func TestTCPTLSConfigOffersH2(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS12}
	got := tcpTLSConfig(base)
	if !slices.Equal(got.NextProtos, []string{"h2", "http/1.1"}) {
		t.Fatalf("NextProtos %v", got.NextProtos)
	}
	if base.NextProtos != nil || got == base {
		t.Fatal("the shared config was modified")
	}
	if got.MinVersion != tls.VersionTLS12 {
		t.Fatal("clone lost the base settings")
	}
}
