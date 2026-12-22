package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/popcache/cache"
	"github.com/on-keyday/kscale/popcache/control"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// agent is one popcacheagent process, without its connection: the test pushes
// what the control plane would.
type agent struct {
	*dataplane.Detached
	svc  *popcacheServices
	ctrl *control.Controller
	log  *syncBuffer
	stop func() // the process ends
}

func startAgent(t *testing.T, dir string, after time.Duration) *agent {
	t.Helper()
	files := filepath.Join(dir, "dp_files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	a := &agent{log: &syncBuffer{}}
	logger := slog.New(slog.NewTextHandler(a.log, nil))
	ctrl, err := control.New(logger, files, cache.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.ctrl, a.svc = ctrl, newPopcacheServices(ctrl)
	a.Detached = dataplane.NewDetached(ctx, dataplane.Config{DataDir: dir, App: "popcache", Hooks: ctrl, Services: a.svc.record,
		Restore: dataplane.RestoreConfig{After: after, MaxAge: 24 * time.Hour}}, logger)
	a.stop = cancel // closes the listeners
	t.Cleanup(a.stop)
	return a
}

func freePort(t *testing.T) uint32 {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return uint32(l.Addr().(*net.TCPAddr).Port)
}

func writeCert(t *testing.T, path, host string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{host}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	out := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// onRequestWasm is a module whose on_request does nothing.
var onRequestWasm = []byte("\x00asm\x01\x00\x00\x00" + "\x01\x04\x01\x60\x00\x00" + "\x03\x02\x01\x00" +
	"\x07\x0e\x01\x0aon_request\x00\x00" + "\x0a\x04\x01\x02\x00\x0b")

func origin(t *testing.T, body string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
	t.Cleanup(s.Close)
	return s.URL
}

func get(port uint32) (string, error) {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func waitGet(t *testing.T, a *agent, port uint32, want string) {
	t.Helper()
	var got string
	var err error
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if got, err = get(port); err == nil && got == want {
			return
		}
	}
	t.Fatalf("GET :%d = %q, %v; want %q\n%s", port, got, err, want, a.log)
}

func servedName(t *testing.T, port uint32, sni string) string {
	t.Helper()
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, ServerName: sni})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].DNSNames[0]
}

func do(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const never = time.Hour

// serveOnce runs a process that the control plane configures and starts, and ends
// it. The record stays in dir.
func serveOnce(t *testing.T, dir string, cfg *pb.PopcacheControlServiceApplyConfigRequest, body string) {
	t.Helper()
	a := startAgent(t, dir, never)
	settle, _ := a.Connect()
	ctx := t.Context()
	_, err := a.svc.control.ApplyConfig(ctx, cfg)
	do(t, err)
	_, err = a.StartDataplane(ctx, &wkt.Empty{})
	do(t, err)
	settle()
	waitGet(t, a, cfg.Port, body)
	a.stop()
	waitClosed(t, cfg.Port)
}

func TestRestartWithoutControlPlaneServesAgain(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	files := filepath.Join(dir, "dp_files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCert(t, filepath.Join(files, "default.pem"), "default.example")
	writeCert(t, filepath.Join(files, "site.pem"), "site.example")
	if err := os.WriteFile(filepath.Join(files, "m.wasm"), onRequestWasm, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "one"), Port: freePort(t), HttpsPort: freePort(t), Http3Port: freePort(t),
		CertPath: "default.pem", KeyPath: "default.pem", WasmComputeMaxMs: 70}

	a := startAgent(t, dir, never)
	a.Connect()
	_, err := a.svc.control.ApplyConfig(ctx, cfg)
	do(t, err)
	_, err = a.svc.control.SetSites(ctx, &pb.PopcacheControlServiceSetSitesRequest{Sites: []*pb.EdgeSite{{Hostname: "site.example", CertPath: "site.pem", KeyPath: "site.pem"}}})
	do(t, err)
	for id := uint32(1); id <= 3; id++ {
		_, err = a.svc.wasm.Register(ctx, &pb.WasmServiceRegisterRequest{Id: id, BinaryPath: "m.wasm", Method: "GET", Path: fmt.Sprintf("/m%d", id), AllowedHosts: []string{"a.example"}})
		do(t, err)
	}
	_, err = a.svc.wasm.Unregister(ctx, &pb.WasmServiceUnregisterRequest{Id: 2})
	do(t, err)
	_, err = a.SyncSecret(ctx, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("0123456789abcdef"), ConfigId: 1})
	do(t, err)
	_, err = a.StartDataplane(ctx, &wkt.Empty{})
	do(t, err)
	waitGet(t, a, cfg.Port, "one")
	a.stop()
	waitClosed(t, cfg.Port)
	waitClosed(t, cfg.HttpsPort)

	path := filepath.Join(dir, "applied.popcache.json")
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record: %v, %v", fi, err)
	}

	b := startAgent(t, dir, 200*time.Millisecond)
	waitGet(t, b, cfg.Port, "one")
	if got := servedName(t, cfg.HttpsPort, "site.example"); got != "site.example" {
		t.Errorf("site certificate: %s", got)
	}
	if got := servedName(t, cfg.HttpsPort, "other.example"); got != "default.example" {
		t.Errorf("default certificate: %s", got)
	}
	mods, err := b.svc.wasm.ListAttached(ctx, &wkt.Empty{})
	do(t, err)
	if len(mods.Info) != 2 || mods.Info[0].Id != 1 || mods.Info[1].Id != 3 || mods.Info[0].AllowedHosts[0] != "a.example" {
		t.Errorf("modules: %+v", mods.Info)
	}
	if got := b.ctrl.Server().PopcacheConfig(); got.WasmComputeMax != 70*time.Millisecond {
		t.Errorf("wasm budget: %v", got.WasmComputeMax)
	}
	if !strings.Contains(b.log.String(), "QUIC-LB config active") {
		t.Error("the QUIC-LB config was not restored")
	}
	if strings.Contains(b.log.String(), "0123456789abcdef") {
		t.Error("the secret is in the log")
	}
}

func TestControlPlaneReplacesTheRestoredConfig(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	old := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "old"), Port: freePort(t)}
	serveOnce(t, dir, old, "old")

	a := startAgent(t, dir, time.Millisecond)
	waitGet(t, a, old.Port, "old")
	a.Connect()

	// The same listen settings: only the origin moves, the listener stays.
	_, err := a.svc.control.ApplyConfig(ctx, &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "new"), Port: old.Port})
	do(t, err)
	if strings.Contains(a.log.String(), "reopening the listeners") {
		t.Error("the listeners were reopened for the same settings")
	}
	if got := a.ctrl.Server().PopcacheConfig().Origin; got == old.Origin {
		t.Error("the origin was not replaced")
	}
	a.stop()
	waitClosed(t, old.Port)

	// Another port: the listeners the restore opened move to it, once.
	b := startAgent(t, dir, time.Millisecond)
	waitGet(t, b, old.Port, "new")
	b.Connect()
	moved := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "newer"), Port: freePort(t)}
	_, err = b.svc.control.ApplyConfig(ctx, moved)
	do(t, err)
	waitGet(t, b, moved.Port, "newer")
	if _, err := get(old.Port); err == nil {
		t.Error("the restored port still answers")
	}
	later := freePort(t)
	_, err = b.svc.control.ApplyConfig(ctx, &pb.PopcacheControlServiceApplyConfigRequest{Port: later})
	do(t, err)
	if _, err := get(later); err == nil {
		t.Error("a later port change took effect without a start")
	}
}

func TestConnectedInTimeUsesNoRecord(t *testing.T) {
	dir := t.TempDir()
	old := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "old"), Port: freePort(t)}
	serveOnce(t, dir, old, "old")
	a := startAgent(t, dir, 300*time.Millisecond)
	settle, _ := a.Connect()
	time.Sleep(500 * time.Millisecond)
	settle()
	time.Sleep(200 * time.Millisecond)
	if _, err := get(old.Port); err == nil || strings.Contains(a.log.String(), "restoring") {
		t.Fatalf("the record was used\n%s", a.log)
	}
}

// A node the control plane stopped stays stopped.
func TestStoppedNodeIsNotStarted(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	a := startAgent(t, dir, never)
	a.Connect()
	port := freePort(t)
	_, err := a.svc.control.ApplyConfig(ctx, &pb.PopcacheControlServiceApplyConfigRequest{Origin: "http://127.0.0.1:1", Port: port})
	do(t, err)
	_, err = a.StartDataplane(ctx, &wkt.Empty{})
	do(t, err)
	_, err = a.StopDataplane(ctx, &wkt.Empty{})
	do(t, err)
	a.stop()

	b := startAgent(t, dir, time.Millisecond)
	waitLog(t, b, "run=stopped")
	time.Sleep(200 * time.Millisecond)
	if _, err := get(port); err == nil {
		t.Fatal("a stopped node serves")
	}
}

func waitLog(t *testing.T, a *agent, want string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if strings.Contains(a.log.String(), want) {
			return
		}
	}
	t.Fatalf("no %q in the log:\n%s", want, a.log)
}

func TestUnusableRecordIsNotRestored(t *testing.T) {
	src := t.TempDir()
	cfg := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "x"), Port: freePort(t)}
	serveOnce(t, src, cfg, "x")
	good, err := os.ReadFile(filepath.Join(src, "applied.popcache.json"))
	do(t, err)
	day := time.Now().UTC().Format("2006-01-02")
	for name, c := range map[string]struct{ from, to, reason string }{
		"too old":       {`"saved_at": "` + day, `"saved_at": "2020-01-01`, "beyond the"},
		"other version": {`"version": 1`, `"version": 2`, "version 2, want 1"},
		"damaged":       {`"services": {`, `"services": `, "decode"},
		"newer field":   {`"origin":`, `"deny": true, "origin":`, `unknown field`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Replace(good, []byte(c.from), []byte(c.to), 1)
			if bytes.Equal(bad, good) {
				t.Fatalf("nothing to replace in %s", good)
			}
			dir := t.TempDir()
			do(t, os.WriteFile(filepath.Join(dir, "applied.popcache.json"), bad, 0o600))
			a := startAgent(t, dir, time.Millisecond)
			waitLog(t, a, "nothing restored")
			if !strings.Contains(a.log.String(), c.reason) {
				t.Errorf("no reason %q in the log:\n%s", c.reason, a.log)
			}
			if _, err := get(cfg.Port); err == nil {
				t.Error("served from an unusable record")
			}
		})
	}
}

// A module that does not register keeps the node from starting, as a refused push
// does; the restore is tried again.
func TestMissingModuleKeepsTheNodeStopped(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	a := startAgent(t, dir, never)
	wasm := filepath.Join(dir, "dp_files", "m.wasm")
	do(t, os.WriteFile(wasm, onRequestWasm, 0o644))
	cfg := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "x"), Port: freePort(t)}
	a.Connect()
	_, err := a.svc.control.ApplyConfig(ctx, cfg)
	do(t, err)
	_, err = a.svc.wasm.Register(ctx, &pb.WasmServiceRegisterRequest{Id: 1, BinaryPath: "m.wasm", Method: "GET", Path: "/m"})
	do(t, err)
	_, err = a.StartDataplane(ctx, &wkt.Empty{})
	do(t, err)
	a.stop()
	waitClosed(t, cfg.Port)
	do(t, os.Remove(wasm))

	b := startAgent(t, dir, 100*time.Millisecond)
	waitLog(t, b, "wasm module 1")
	if _, err := get(cfg.Port); err == nil {
		t.Fatal("serves without the module")
	}
	do(t, os.WriteFile(wasm, onRequestWasm, 0o644))
	waitGet(t, b, cfg.Port, "x")
}

func waitClosed(t *testing.T, port uint32) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, err := get(port); err != nil {
			return
		}
	}
	t.Fatalf("port %d still answers", port)
}

// The control plane turns TLS on, but the certificate is not on the node yet: the
// restored listeners keep serving, and move once it arrives.
func TestRestoredListenersWaitForTheCertificate(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	old := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "x"), Port: freePort(t)}
	serveOnce(t, dir, old, "x")
	a := startAgent(t, dir, time.Millisecond)
	waitGet(t, a, old.Port, "x")
	a.Connect()
	next := &pb.PopcacheControlServiceApplyConfigRequest{Port: freePort(t), HttpsPort: freePort(t), Http3Port: freePort(t), CertPath: "c.pem", KeyPath: "c.pem"}
	_, err := a.svc.control.ApplyConfig(ctx, next)
	do(t, err)
	if got, err := get(old.Port); err != nil || got != "x" {
		t.Fatalf("the restored listener: %q, %v", got, err)
	}
	pemFile := filepath.Join(t.TempDir(), "c.pem")
	writeCert(t, pemFile, "c.example")
	content, err := os.ReadFile(pemFile)
	do(t, err)
	_, err = a.SendFile(ctx, &pb.DataplaneServiceSendFileRequest{SaveAs: "c.pem", Content: content})
	do(t, err)
	waitGet(t, a, next.Port, "x")
	if got := servedName(t, next.HttpsPort, "c.example"); got != "c.example" {
		t.Errorf("certificate: %s", got)
	}
}

// A port that is taken fails the start, so the restore is tried again.
func TestRestoreRetriesATakenPort(t *testing.T) {
	dir := t.TempDir()
	cfg := &pb.PopcacheControlServiceApplyConfigRequest{Origin: origin(t, "x"), Port: freePort(t)}
	serveOnce(t, dir, cfg, "x")
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.Port))
	do(t, err)
	a := startAgent(t, dir, 100*time.Millisecond)
	waitLog(t, a, "will retry")
	l.Close()
	waitGet(t, a, cfg.Port, "x")
}
