package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/client"
)

// The root issuer writes the CA's pin beside the first-admin token, in the form an
// enrolling client reads, so a copy of the token's directory carries the pin.
func TestRootIssuer_WritesCAPinBesideToken(t *testing.T) {
	dir := t.TempDir()
	caObj, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var changes bytes.Buffer
	cancel() // runRootIssuer ticks once at start, then returns on ctx
	runRootIssuer(ctx, caObj, dir, time.Minute, time.Hour, audit.NewLoggerAudit(&changes), slog.New(slog.NewTextHandler(io.Discard, nil)))

	if _, err := os.Stat(client.BootstrapTokenPath(dir, "admin")); err != nil {
		t.Fatalf("no first-admin token: %v", err)
	}
	if want := "resource=bootstrap_token action=generate key=admin/"; !strings.Contains(changes.String(), want) || !strings.Contains(changes.String(), "outcome=allowed") {
		t.Errorf("the token is not recorded (%s): %s", want, changes.String())
	}
	pin, err := client.ReadCAPinPolicy(client.CAPinPath(dir, "admin"), true)
	if err != nil {
		t.Fatalf("read the written pin: %v", err)
	}
	want := caObj.CAInfo().PublicKeyPin
	got, err := os.ReadFile(client.CAPinPath(dir, "admin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want+"\n" || len(pin.Pins) != 1 {
		t.Fatalf("pin file = %q, want %q", got, want+"\n")
	}
}

// One tick of the root issuer, as at a control plane start.
func startRootIssuer(caObj *ca.CA, dir string) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runRootIssuer(ctx, caObj, dir, time.Minute, time.Hour, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// Tokens survive a restart: the one in the file is kept, and one whose file was never
// written does not hold up the next.
func TestRootIssuer_Restart(t *testing.T) {
	dir := t.TempDir()
	caObj, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := client.BootstrapTokenPath(dir, "admin")
	startRootIssuer(caObj, dir)
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	startRootIssuer(caObj, dir)
	if again, err := os.ReadFile(path); err != nil || !bytes.Equal(again, first) {
		t.Fatalf("a restart replaced a usable token (err=%v)", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	startRootIssuer(caObj, dir)
	if next, err := os.ReadFile(path); err != nil || bytes.Equal(next, first) {
		t.Fatalf("no new token after the file was lost: %v", err)
	}
}
