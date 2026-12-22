package encrypt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
)

// fakeACME is an ACME CA (RFC 8555) whose authorizations are valid from the
// start, so no challenge is solved. It signs what it is asked to and does not
// check the requests' signatures.
type fakeACME struct {
	*httptest.Server
	key      *ecdsa.PrivateKey
	cert     *x509.Certificate
	serial   int64
	leaf     []byte   // the last certificate, PEM
	replaces []string // of every order
	window   string   // renewalInfo's answer
	ariPath  string   // the last renewalInfo request's
}

func newFakeACME(t *testing.T) *fakeACME {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1, 2, 3},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeACME{key: key, serial: 0x1000}
	if f.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	f.Server = httptest.NewTLSServer(mux) // lego refuses a directory without TLS
	t.Cleanup(f.Close)
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEGO_CA_CERTIFICATES", root)
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	post := func(path string, h func(w http.ResponseWriter, payload []byte)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var jws struct{ Payload string }
			if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
				t.Error(err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil {
				t.Error(err)
			}
			w.Header().Set("Replay-Nonce", "n")
			h(w, payload)
		})
	}
	order := func(status string) map[string]any {
		return map[string]any{
			"status": status, "identifiers": []map[string]string{{"type": "dns", "value": "www.example.com"}},
			"authorizations": []string{f.URL + "/authz"}, "finalize": f.URL + "/finalize", "certificate": f.URL + "/cert",
		}
	}
	mux.HandleFunc("GET /dir", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]string{
			"newNonce": f.URL + "/nonce", "newAccount": f.URL + "/account", "newOrder": f.URL + "/order", "renewalInfo": f.URL + "/ari",
		})
	})
	mux.HandleFunc("HEAD /nonce", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Replay-Nonce", "n") })
	mux.HandleFunc("GET /ari/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.ariPath = r.PathValue("id")
		w.Header().Set("Retry-After", "7200")
		w.Write([]byte(f.window))
	})
	post("/account", func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Location", f.URL+"/account/1")
		reply(w, 201, map[string]string{"status": "valid"})
	})
	post("/order", func(w http.ResponseWriter, payload []byte) {
		var o struct{ Replaces string }
		json.Unmarshal(payload, &o)
		f.replaces = append(f.replaces, o.Replaces)
		w.Header().Set("Location", f.URL+"/order/1")
		reply(w, 201, order("ready"))
	})
	post("/authz", func(w http.ResponseWriter, _ []byte) {
		reply(w, 200, map[string]any{"status": "valid", "identifier": map[string]string{"type": "dns", "value": "www.example.com"}})
	})
	post("/finalize", func(w http.ResponseWriter, payload []byte) {
		var req struct{ CSR string }
		json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Error(err)
			return
		}
		f.serial++
		leaf := &x509.Certificate{SerialNumber: big.NewInt(f.serial), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
		if der, err = x509.CreateCertificate(rand.Reader, leaf, f.cert, csr.PublicKey, f.key); err != nil {
			t.Error(err)
		}
		f.leaf = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		reply(w, 200, order("valid"))
	})
	post("/cert", func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.leaf)
		w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.cert.Raw}))
	})
	return f
}

func testCA(t *testing.T) *ca.CA {
	t.Helper()
	secret := make([]byte, 32)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(filepath.Join(dir, "certs"), time.Now, secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, filepath.Join(dir, "ca-state.bin"), secret)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An order is stored with its key, a renewal names the certificate it replaces,
// and the CA's renewal window comes with its Retry-After.
func TestOrderRenewAndRenewalInfo(t *testing.T) {
	srv, caObj := newFakeACME(t), testCA(t)
	domains := []string{"www.example.com"}
	if _, err := StoredCertificate(caObj, domains, srv.URL+"/dir"); !errors.Is(err, storage.ErrNotExist) {
		t.Fatalf("before the first order: %v", err)
	}
	agent, err := SetupAcme(caObj, nil, "admin@example.com", srv.URL+"/dir")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.GetCertificate(t.Context(), slog.New(slog.DiscardHandler), domains); err != nil {
		t.Fatal(err)
	}
	// Two thirds of its lifetime are ahead: not ordered again.
	res, err := agent.GetCertificate(t.Context(), slog.New(slog.DiscardHandler), domains)
	if err != nil || !res.Cached || len(srv.replaces) != 1 || srv.replaces[0] != "" {
		t.Fatalf("second call: cached %v, orders %q, %v", res != nil && res.Cached, srv.replaces, err)
	}
	first := res.Certificates[0]

	srv.window = `{"suggestedWindow":{"start":"2026-12-01T00:00:00Z","end":"2026-12-02T00:00:00Z"}}`
	w, retry, err := agent.RenewalInfo(first)
	if err != nil || retry != 2*time.Hour || w.End.Sub(w.Start) != 24*time.Hour {
		t.Errorf("RenewalInfo: %v, %v, %v", w, retry, err)
	}
	if _, err := agent.OrderCertificate(domains, first); err != nil {
		t.Fatal(err)
	}
	if len(srv.replaces) != 2 || srv.replaces[1] == "" || srv.replaces[1] != srv.ariPath {
		t.Errorf("replaces %q, want the id renewalInfo was asked for, %q", srv.replaces, srv.ariPath)
	}
	stored, err := StoredCertificate(caObj, domains, srv.URL+"/dir")
	if err != nil {
		t.Fatal(err)
	}
	if got := stored.Certificates[0].SerialNumber.Int64(); got != srv.serial {
		t.Errorf("stored certificate %x, want the renewed %x", got, srv.serial)
	}
	if _, err := tls.X509KeyPair(stored.CertPEM, stored.KeyPEM); err != nil {
		t.Errorf("the stored key does not fit the stored certificate: %v", err)
	}
}
