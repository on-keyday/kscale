package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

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
	cancel() // runRootIssuer ticks once at start, then returns on ctx
	runRootIssuer(ctx, caObj, dir, time.Minute, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if _, err := os.Stat(client.BootstrapTokenPath(dir, "admin")); err != nil {
		t.Fatalf("no first-admin token: %v", err)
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
