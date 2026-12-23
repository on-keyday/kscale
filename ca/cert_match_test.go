package ca

import (
	"bytes"
	"context"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/objtrsf/transport"
)

// serveCA makes c the environment's CA and serves its handshakes on a new pipe.
func (e *graceEnv) serveCA(c *CA) {
	e.ca = c
	peer, self := transport.InMemoryPipeSession(slog.Default())
	e.sess = self
	go func() {
		for conn := range peer.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
}

// restoreByCopy puts back copies of the storage and the state taken together, without
// SkipSerialsAfterRestore, as copying the files by hand does, and serves the CA from them.
func (e *graceEnv) restoreByCopy(t *testing.T, storageCopy string, state []byte) {
	t.Helper()
	e.certStorage.Close()
	if err := os.RemoveAll(e.storageDir); err != nil {
		t.Fatal(err)
	}
	copyDir(t, storageCopy, e.storageDir)
	if err := os.WriteFile(e.statePath, state, 0o600); err != nil {
		t.Fatal(err)
	}
	e.serveCA(e.restart(t))
}

func sameSerial(t *testing.T, a, b *BootstrapInfo) {
	t.Helper()
	if x, y := parse(t, a.SelfCert).SerialNumber, parse(t, b.SelfCert).SerialNumber; x.Cmp(y) != 0 {
		t.Fatalf("serials %v and %v differ: the test no longer reproduces a serial issued twice", x, y)
	}
}

// refused checks that boot's certificate neither authenticates nor renews.
func (e *graceEnv) refused(t *testing.T, cn, when string, boot *BootstrapInfo) {
	t.Helper()
	if _, err := e.ca.VerifyCertificate(boot.SelfCert, "app", EqualAppName); err == nil {
		t.Errorf("%s: certificate accepted", when)
	}
	// At the same time: a refused client waits seconds for the answer that does not come.
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := e.handshake(boot); err == nil {
			t.Errorf("%s: handshake succeeded", when)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := e.renew(cn, boot); err == nil {
			t.Errorf("%s: renewal succeeded", when)
		}
	}()
}

// A CA put back to an older copy of its storage and state issues serials it had already
// issued. The certificate that held such a serial must not pass as the one that holds it
// now, neither while that one is current nor while it is the previous one after a renewal.
func TestReissuedSerialDoesNotAdmitEarlierCertificate(t *testing.T) {
	t.Parallel()
	e := newGraceEnv(t)
	const cn = "node1.grace.test"
	c1 := e.enroll(t, cn, time.Hour)
	if err := e.handshake(c1); err != nil {
		t.Fatal(err)
	}
	storageCopy := filepath.Join(t.TempDir(), "storage")
	copyDir(t, e.storageDir, storageCopy)
	state, err := os.ReadFile(e.statePath)
	if err != nil {
		t.Fatal(err)
	}

	// After the copy the name is renewed. This certificate leaks.
	leaked, err := e.renew(cn, c1)
	if err != nil {
		t.Fatal(err)
	}

	e.restoreByCopy(t, storageCopy, state)
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	fresh := e.enroll(t, cn, time.Hour)
	sameSerial(t, leaked, fresh)
	e.refused(t, cn, "same serial as the current certificate", leaked)
	e.refused(t, cn, "revoked before the re-enrollment", c1)
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate: %v", err)
	}

	// Renew without presenting the new certificate: fresh is now the previous one.
	e.renewAndDiscard(t, cn, fresh)
	e.refused(t, cn, "same serial as the previous certificate", leaked)
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("handshake with the previous certificate: %v", err)
	}
	if _, err := e.renew(cn, fresh); err != nil {
		t.Fatalf("renewal with the previous certificate: %v", err)
	}
}

// writeSerialRecord writes cn's previous-certificate record the way the CA did when it held
// the serial only.
func (e *graceEnv) writeSerialRecord(t *testing.T, cn string, held *BootstrapInfo) {
	t.Helper()
	cert := parse(t, held.SelfCert)
	sn, err := storage.SerialNumberFromBigInt(new(big.Int).Set(cert.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	mgr := e.ca.prevCertManagerID()
	v := storage.ValidityInfo{NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}
	if err := e.ca.UpdateBlob(mgr, cn, v, sn.MustEncode()); err != nil {
		t.Fatal(err)
	}
}

// A CA upgraded over a storage with a record that holds only the serial: the certificate it
// names still connects and renews, that renewal writes a record holding the certificate, and
// presenting the current certificate retires either.
func TestSerialOnlyPreviousRecordStillAccepted(t *testing.T) {
	t.Parallel()
	e := newGraceEnv(t)
	const cn = "node2.grace.test"
	held := e.enroll(t, cn, time.Hour)
	e.renewAndDiscard(t, cn, held)
	e.writeSerialRecord(t, cn, held)
	e.serveCA(e.restart(t))

	if err := e.handshake(held); err != nil {
		t.Fatalf("handshake with the certificate a serial-only record names: %v", err)
	}
	renewed, err := e.renew(cn, held)
	if err != nil {
		t.Fatalf("renewal with the certificate a serial-only record names: %v", err)
	}
	if err := e.handshake(held); err != nil {
		t.Fatalf("handshake after the record was written again: %v", err)
	}
	body, err := e.ca.LoadBlob(e.ca.prevCertManagerID(), cn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, held.SelfCert) {
		t.Fatal("the renewal did not replace the serial-only record with the certificate")
	}
	e.writeSerialRecord(t, cn, held)
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the current certificate: %v", err)
	}
	e.refused(t, cn, "retired", held)
}
