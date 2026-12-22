package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// writeCert writes <name>.crt and <name>.key for host, with the serial number
// that tells the certificates of one host apart.
func writeCert(t *testing.T, dir, name, host string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{host}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, b := range map[string]*pem.Block{name + ".crt": {Type: "CERTIFICATE", Bytes: der}, name + ".key": {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// siteServer runs a Server whose default certificate is default.crt (serial 1,
// for default.example), and returns its HTTPS and HTTP/3 addresses.
func siteServer(t *testing.T) (s *Server, dir, tcpAddr, udpAddr string) {
	t.Helper()
	dir = t.TempDir()
	writeCert(t, dir, "default", "default.example", 1)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr = l.Addr().String()
	l.Close()
	s, err = NewServer(Config{
		OriginURL: "http://127.0.0.1:1", InsecureListenAddr: "127.0.0.1:0", SecureListenAddr: tcpAddr, HTTP3ListenAddr: "127.0.0.1:0",
		FileDir: root, ServerCertFile: "default.crt", ServerKeyFile: "default.key",
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.SetCustomStreamListener(func(network, address string, logger *slog.Logger) (net.PacketConn, error) {
		pc, err := ListenObservedPacketConn(network, address, logger)
		if err != nil {
			return nil, err
		}
		udpAddr = pc.LocalAddr().String()
		return pc, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := s.Start(ctx); err != nil { // listens on both before it returns
		t.Fatal(err)
	}
	return s, dir, tcpAddr, udpAddr
}

// wantCerts connects over TCP and QUIC with each server name ("" = no SNI) and
// checks the serial number of the certificate it is given.
func wantCerts(t *testing.T, tcpAddr, udpAddr string, want map[string]int64) {
	t.Helper()
	for name, serial := range want {
		conf := &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h2"}}
		c, err := tls.Dial("tcp", tcpAddr, conf)
		if err != nil {
			t.Fatalf("TCP, server name %q: %v", name, err)
		}
		// Dial fills in the address it dialled as the name; an IP is not sent.
		if got := c.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != serial {
			t.Errorf("TCP, server name %q: certificate %d, want %d", name, got, serial)
		}
		c.Close()

		conf = conf.Clone()
		conf.NextProtos = []string{"h3"}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		q, err := quic.DialAddr(ctx, udpAddr, conf, nil)
		cancel()
		if err != nil {
			t.Fatalf("QUIC, server name %q: %v", name, err)
		}
		if got := q.ConnectionState().TLS.PeerCertificates[0].SerialNumber.Int64(); got != serial {
			t.Errorf("QUIC, server name %q: certificate %d, want %d", name, got, serial)
		}
		q.CloseWithError(0, "")
	}
}

// Each declared site is answered with its own certificate; no server name and
// an undeclared one with the default. Sites change on the running server.
func TestSiteCertificateBySNI(t *testing.T) {
	s, dir, tcpAddr, udpAddr := siteServer(t)
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"": 1, "a.example": 1, "default.example": 1})

	writeCert(t, dir, "a", "a.example", 10)
	writeCert(t, dir, "b", "b.example", 20)
	a := Site{Hostname: "a.example", CertPath: "a.crt", KeyPath: "a.key"}
	b := Site{Hostname: "b.example", CertPath: "b.crt", KeyPath: "b.key"}
	if failed := s.SetSites([]Site{a, b}); len(failed) != 0 {
		t.Fatal(failed)
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{
		"a.example": 10, "A.Example": 10, "b.example": 20,
		"": 1, "unknown.example": 1, "www.a.example": 1,
	})

	s.SetSites([]Site{b})
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 1, "b.example": 20})
}

// Renewing one certificate changes that one only, and one that fails to load
// keeps its previous certificate without holding up the others.
func TestSiteCertificatesReloadIndependently(t *testing.T) {
	s, dir, tcpAddr, udpAddr := siteServer(t)
	writeCert(t, dir, "a", "a.example", 10)
	writeCert(t, dir, "b", "b.example", 20)
	sites := []Site{{"a.example", "a.crt", "a.key"}, {"b.example", "b.crt", "b.key"}}
	if failed := s.SetSites(sites); len(failed) != 0 {
		t.Fatal(failed)
	}

	writeCert(t, dir, "b", "b.example", 21)
	if err := s.ReloadTlsCert(); err != nil {
		t.Fatal(err)
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 10, "b.example": 21, "": 1})

	// b's files are broken while a and the default are renewed.
	if err := os.WriteFile(filepath.Join(dir, "b.key"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeCert(t, dir, "a", "a.example", 11)
	writeCert(t, dir, "default", "default.example", 2)
	if err := s.ReloadTlsCert(); err == nil {
		t.Error("ReloadTlsCert does not report b's broken key")
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 11, "b.example": 21, "": 2})
	if failed := s.SetSites(sites); len(failed) != 1 || failed["b.example"] == nil {
		t.Errorf("SetSites: %v, want b.example only", failed)
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 11, "b.example": 21})

	// The default's files are broken: the sites are renewed all the same.
	if err := os.Remove(filepath.Join(dir, "default.crt")); err != nil {
		t.Fatal(err)
	}
	writeCert(t, dir, "b", "b.example", 22)
	if err := s.ReloadTlsCert(); err == nil {
		t.Error("ReloadTlsCert does not report the default's missing file")
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 11, "b.example": 22, "": 2})
}

// A site declared before its certificate arrives, or with one for another host,
// is reported and answered with the default certificate until a right one loads.
func TestSiteWithoutCertificate(t *testing.T) {
	s, dir, tcpAddr, udpAddr := siteServer(t)
	sites := []Site{{"a.example", "a.crt", "a.key"}}
	if failed := s.SetSites(sites); failed["a.example"] == nil {
		t.Error("a missing file is not reported")
	}
	writeCert(t, dir, "a", "other.example", 9)
	if failed := s.SetSites(sites); failed["a.example"] == nil {
		t.Error("another host's certificate is not reported")
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 1})
	writeCert(t, dir, "a", "a.example", 10)
	if failed := s.SetSites(sites); len(failed) != 0 {
		t.Error(failed)
	}
	wantCerts(t, tcpAddr, udpAddr, map[string]int64{"a.example": 10})
}

// Without a default certificate no HTTPS listener opens, so a site is reported
// as not served even though its own certificate is fine.
func TestSiteNeedsDefaultCertificate(t *testing.T) {
	s, dir, _, _ := siteServer(t)
	writeCert(t, dir, "a", "a.example", 10)
	sites := []Site{{"a.example", "a.crt", "a.key"}}
	s.SetCertPath("")
	if failed := s.SetSites(sites); failed["a.example"] == nil {
		t.Error("not reported")
	}
	if err := s.ReloadTlsCert(); err != nil {
		t.Errorf("reload of the site alone: %v", err)
	}
	s.SetCertPath("default.crt")
	if failed := s.SetSites(sites); len(failed) != 0 {
		t.Error(failed)
	}
}
