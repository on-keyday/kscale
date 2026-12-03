package reqlog

import (
	"crypto/rsa"
	"crypto/tls"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// tlsProbe opens a TLS connection with conf, sends data inside it, reads until the
// server closes and returns the one conn record.
func tlsProbe(t *testing.T, mutate func(*tls.Config), conf *tls.Config, data string) (*ConnInfo, *ConnTracker) {
	t.Helper()
	srv, sink, tr := serverWithTrackerConf(t, true, mutate)
	defer srv.Close()
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), conf)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, data)
	io.ReadAll(c)
	c.Close()
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns := byKind(rs, KindConn)
	if len(conns) != 1 {
		t.Fatalf("want 1 conn record, got %+v", rs)
	}
	return conns[0].Conn, tr
}

func clientConf() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
}

// A probe that is not HTTP, sent inside a completed TLS 1.3 session (the shape of
// nmap -sV after it found TLS): the decrypted bytes are on the record.
func TestTLSPlaintextNonHTTPProbe(t *testing.T) {
	probe := "OPTIONS / RTSP/1.0\r\n\r\n"
	ci, tr := tlsProbe(t, nil, clientConf(), probe)
	if !ci.HandshakeOK || ci.Requests != 0 || string(ci.TLSFirstBytes) != probe || ci.TLSFirstBytesTruncated {
		t.Fatalf("conn %+v tls plaintext %q", ci, ci.TLSFirstBytes)
	}
	// The connection's secrets are dropped once it is written out.
	if n := tr.keys.len(); n != 0 {
		t.Fatalf("%d key log entries left", n)
	}
}

// HelloRetryRequest (the server wants another key share): two ClientHellos, the
// same client random, still decrypted.
func TestTLSPlaintextAfterHelloRetry(t *testing.T) {
	probe := "HELP\r\n\r\n"
	ci, _ := tlsProbe(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} },
		clientConf(), probe)
	if !ci.HandshakeOK || string(ci.TLSFirstBytes) != probe {
		t.Fatalf("conn %+v tls plaintext %q", ci, ci.TLSFirstBytes)
	}
}

// Only the first FirstBytesLimit plaintext bytes are kept, marked as cut.
func TestTLSPlaintextTruncated(t *testing.T) {
	junk := strings.Repeat("B", FirstBytesLimit+100)
	ci, _ := tlsProbe(t, nil, clientConf(), junk)
	if len(ci.TLSFirstBytes) != FirstBytesLimit || string(ci.TLSFirstBytes) != junk[:FirstBytesLimit] || !ci.TLSFirstBytesTruncated {
		t.Fatalf("got %d plaintext bytes truncated=%v", len(ci.TLSFirstBytes), ci.TLSFirstBytesTruncated)
	}
	if len(ci.FirstBytes) != FirstBytesLimit || !ci.FirstBytesTruncated {
		t.Fatalf("raw first bytes %d truncated=%v", len(ci.FirstBytes), ci.FirstBytesTruncated)
	}
}

// An h2 client: the plaintext is the HTTP/2 preface and frames.
func TestTLSPlaintextH2(t *testing.T) {
	srv, sink, _ := serverWithTrackerConf(t, true, nil)
	defer srv.Close()
	client := srv.Client()
	resp, err := client.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("not h2: %s", resp.Proto)
	}
	client.CloseIdleConnections()
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	c := byKind(rs, KindConn)
	if len(c) != 1 || !strings.HasPrefix(string(c[0].Conn.TLSFirstBytes), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
		t.Fatalf("h2 plaintext: %+v", rs)
	}
}

// Every TLS 1.3 cipher suite, from a client that is not Go (Go's cannot be told
// which one to offer): OpenSSL, when it is installed.
func TestTLSPlaintextOpenSSLSuites(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	for _, suite := range []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"} {
		t.Run(suite, func(t *testing.T) {
			srv, sink, _ := serverWithTrackerConf(t, true, nil)
			defer srv.Close()
			probe := "PROBE " + suite + "\r\n\r\n"
			cmd := exec.Command("openssl", "s_client", "-quiet", "-tls1_3", "-ciphersuites", suite,
				"-connect", srv.Listener.Addr().String())
			cmd.Stdin = strings.NewReader(probe)
			done := make(chan error, 1)
			go func() { done <- cmd.Run() }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				cmd.Process.Kill()
				t.Fatal("openssl did not finish")
			}
			rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
			c := byKind(rs, KindConn)
			if len(c) != 1 || string(c[0].Conn.TLSFirstBytes) != probe {
				t.Fatalf("%s: %+v", suite, rs)
			}
		})
	}
}

// TLS 1.2, every record protection Go's server offers (AES-GCM with SHA256 and
// SHA384 PRFs, ChaCha20-Poly1305, AES-CBC-SHA1), for the server certificate's key type.
func TestTLSPlaintextTLS12Suites(t *testing.T) {
	srv, _, _ := serverWithTrackerConf(t, true, nil)
	_, isRSA := srv.Certificate().PublicKey.(*rsa.PublicKey)
	srv.Close()
	suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA}
	if isRSA {
		suites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA}
	}
	for _, suite := range suites {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			probe := "HELP " + tls.CipherSuiteName(suite) + "\r\n\r\n"
			ci, tr := tlsProbe(t, nil, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12,
				CipherSuites: []uint16{suite}}, probe)
			if !ci.HandshakeOK || ci.Version != "TLS1.2" || string(ci.TLSFirstBytes) != probe {
				t.Fatalf("conn %+v tls plaintext %q", ci, ci.TLSFirstBytes)
			}
			if n := tr.keys.len(); n != 0 {
				t.Fatalf("%d key log entries left", n)
			}
		})
	}
}

// A resumed TLS 1.2 session (abbreviated handshake: no key exchange, the client's
// CCS and Finished come right after its ClientHello) is decrypted too.
func TestTLSPlaintextTLS12Resumed(t *testing.T) {
	srv, sink, _ := serverWithTrackerConf(t, true, nil)
	defer srv.Close()
	conf := &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	for i, probe := range []string{"FIRST\r\n\r\n", "SECOND\r\n\r\n"} {
		c, err := tls.Dial("tcp", srv.Listener.Addr().String(), conf)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 && !c.ConnectionState().DidResume {
			t.Fatal("second connection did not resume")
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, probe)
		io.ReadAll(c)
		c.Close()
		rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == i+1 })
		cs := byKind(rs, KindConn)
		if len(cs) != i+1 || string(cs[i].Conn.TLSFirstBytes) != probe {
			t.Fatalf("connection %d: %+v", i, rs)
		}
	}
}

// Secrets of a connection that never got written out do not stay forever.
func TestKeyLogSweepsOldSecrets(t *testing.T) {
	k := newKeyLog()
	for i := 0; i < keyLogSweepAt+1; i++ {
		var cr [32]byte
		cr[0], cr[1] = byte(i), byte(i>>8)
		k.m[cr] = &tlsSecrets{added: time.Now().Add(-2 * keyLogTTL)}
	}
	io.WriteString(k, "CLIENT_RANDOM "+strings.Repeat("ff", 32)+" "+strings.Repeat("11", 48)+"\n")
	if n := k.len(); n != 1 {
		t.Fatalf("%d entries after the sweep, want only the fresh one", n)
	}
}
