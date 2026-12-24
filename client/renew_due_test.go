package client

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

// dueCertExp is a lifetime whose certificate is due for renewal as soon as it is issued:
// the CA sets NotBefore five minutes before issuance, which is more than a third of the
// eleven minutes from there to NotAfter. The test CA renews to one hour (RenewCertExp),
// which is not due for a quarter of an hour.
const dueCertExp = 6 * time.Minute

func (e *expiredCA) enroll(t *testing.T, cn, path string, certExp time.Duration) *ca.BootstrapInfo {
	t.Helper()
	boot, err := Enroll(context.Background(), e.sess, testCID(t), cn, e.token(t, certExp), "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return boot
}

// A cached certificate that is due but not expired is renewed by Enroll, without a token and
// with the expired-renew window off; the result is saved and connects, and is itself left
// alone by the next Enroll.
func TestEnrollRenewsDueCachedCert(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d1.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)
	if !certRenewalDue(old, time.Now()) || certExpired(old, time.Now()) {
		t.Fatal("test certificate is not due-but-valid")
	}
	got, err := Enroll(context.Background(), e.sess, testCID(t), cn, nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll with a due cached cert: %v", err)
	}
	if bytes.Equal(got.SelfCert, old.SelfCert) {
		t.Fatal("Enroll returned the due certificate unrenewed")
	}
	if !notAfter(t, got).After(notAfter(t, old)) {
		t.Fatal("renewed certificate does not outlast the one it replaced")
	}
	if !bytes.Equal(savedCert(t, path), got.SelfCert) {
		t.Fatal("renewed certificate not saved")
	}
	if err := e.handshake(t, got); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
	again, err := Enroll(context.Background(), e.sess, testCID(t), cn, nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll after the renewal: %v", err)
	}
	if !bytes.Equal(again.SelfCert, got.SelfCert) {
		t.Fatal("a certificate that is not due was renewed")
	}
}

// When the renewal of a due certificate fails (here: nothing answers), Enroll returns the
// cached certificate, which is still valid, and no error.
func TestEnrollDueRenewalFailureKeepsCache(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d2.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)

	_, silent := transport.InMemoryPipeSession(slog.Default()) // its peer never accepts
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	got, err := Enroll(ctx, silent, testCID(t), cn, nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll with an unreachable control plane: %v", err)
	}
	if !bytes.Equal(got.SelfCert, old.SelfCert) || !bytes.Equal(savedCert(t, path), old.SelfCert) {
		t.Fatal("failed renewal changed the cached certificate")
	}
	if err := e.handshake(t, got); err != nil {
		t.Fatalf("handshake with the cached certificate after a failed renewal: %v", err)
	}
}

// Two holders of the same due certificate (two commands run from one data dir): the second
// gets what the first saved instead of renewing again, which would leave the first's result
// refused.
func TestRenewIfDueSecondHolderGetsSaved(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d3.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)

	first, renewed, err := RenewIfDue(context.Background(), e.sess, testCID(t), cn, "app", path, old)
	if err != nil || !renewed {
		t.Fatalf("first renewal: renewed=%v err=%v", renewed, err)
	}
	second, renewed, err := RenewIfDue(context.Background(), e.sess, testCID(t), cn, "app", path, old)
	if err != nil {
		t.Fatalf("second renewal: %v", err)
	}
	if renewed || !bytes.Equal(second.SelfCert, first.SelfCert) {
		t.Fatalf("second holder renewed again (renewed=%v)", renewed)
	}
	if err := e.handshake(t, first); err != nil {
		t.Fatalf("handshake with the first renewal's certificate: %v", err)
	}
}

// The renewal lock is held across file descriptions, as it is across processes: a second
// taker waits until the first lets go.
func TestRenewalLockExcludesSecondTaker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.app.boot")
	unlock, err := lockRenewal(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	// Past the process's own mutex, straight at the file lock.
	got := make(chan func(), 1)
	go func() {
		u, err := lockRenewalFile(context.Background(), path+".lock")
		if err != nil {
			t.Error(err)
			close(got)
			return
		}
		got <- u
	}()
	select {
	case <-got:
		t.Fatal("file lock taken while held")
	case <-time.After(200 * time.Millisecond):
	}
	// A taker whose context ends gives up and takes nothing.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if u, err := lockRenewalFile(ctx, path+".lock"); err == nil {
		u()
		t.Fatal("file lock taken while held (bounded taker)")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bounded taker: %v", err)
	}
	unlock()
	select {
	case u := <-got:
		if u != nil {
			u()
		}
	case <-time.After(5 * time.Second):
		t.Fatal("file lock not released")
	}
}

// A data dir that cannot take the lock file fails the renewal before anything is asked of
// the CA: the certificate held stays the one the CA knows.
func TestRenewalLockFailureRenewsNothing(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d4.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)

	missing := filepath.Join(t.TempDir(), "no-such-dir", "client.app.boot")
	if _, _, err := RenewIfDue(context.Background(), e.sess, testCID(t), cn, "app", missing, old); err == nil {
		t.Fatal("renewal without a lock file succeeded")
	}
	if err := e.handshake(t, old); err != nil {
		t.Fatalf("handshake with the certificate held after the failed renewal: %v", err)
	}
	// And it is still the current certificate, not the previous one: a renewal from it works.
	if _, renewed, err := RenewIfDue(context.Background(), e.sess, testCID(t), cn, "app", path, old); err != nil || !renewed {
		t.Fatalf("renewal after the failed one: renewed=%v err=%v", renewed, err)
	}
}

// A handshake refused for an expired certificate says so, around the refusal it ends in.
func TestConnectNamesExpiredCertificate(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	old := e.enrollExpired(t, "d5.expired.test", path)
	p, _, err := Connect(context.Background(), e.sess, testCID(t), "app", old, time.Second, slog.Default())
	if err == nil {
		p.Close()
		t.Fatal("expired certificate connected")
	}
	var expired *CertExpiredError
	if !errors.As(err, &expired) {
		t.Fatalf("error does not name the expiry: %v", err)
	}
	if !expired.NotAfter.Equal(notAfter(t, old)) || expired.Err == nil {
		t.Fatalf("expiry error = %+v", expired)
	}
}

// Several holders of the same due certificate enroll at once: one renewal runs, all get its
// result, and that result connects.
func TestEnrollConcurrentDueRenewsOnce(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d6.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)

	const n = 4
	cids := make([]objproto.ConnectionID, n)
	for i := range cids {
		cids[i] = testCID(t)
	}
	certs := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Enroll(context.Background(), e.sess, cids[i], cn, nil, "app", path, ca.CAPinPolicy{})
			if err == nil {
				certs[i] = got.SelfCert
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("Enroll %d: %v", i, errs[i])
		}
		if bytes.Equal(certs[i], old.SelfCert) || !bytes.Equal(certs[i], certs[0]) {
			t.Fatalf("Enroll %d did not get the one renewed certificate", i)
		}
	}
	if !bytes.Equal(savedCert(t, path), certs[0]) {
		t.Fatal("the renewed certificate is not the saved one")
	}
	if err := e.handshake(t, CachedCert(path, nil)); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
}

// The saved certificate is newer than the one held and is itself due: the renewal starts
// from the saved one (the held one may no longer be accepted), not from the held one.
func TestRenewIfDueRenewsNewerSavedWhenDue(t *testing.T) {
	e := newExpiredCA(t, 0)
	e.ca.RenewCertExp = func(string, string) time.Duration { return dueCertExp + time.Minute } // renewals stay due
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d7.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)

	first, renewed, err := RenewIfDue(context.Background(), e.sess, testCID(t), cn, "app", path, old)
	if err != nil || !renewed {
		t.Fatalf("first renewal: renewed=%v err=%v", renewed, err)
	}
	if err := e.handshake(t, first); err != nil { // presents first: old is retired at the CA
		t.Fatalf("handshake with the first renewal's certificate: %v", err)
	}
	second, renewed, err := RenewIfDue(context.Background(), e.sess, testCID(t), cn, "app", path, old)
	if err != nil || !renewed {
		t.Fatalf("renewal by the holder of the retired certificate: renewed=%v err=%v", renewed, err)
	}
	if bytes.Equal(second.SelfCert, first.SelfCert) || !bytes.Equal(savedCert(t, path), second.SelfCert) {
		t.Fatal("the saved certificate was not renewed and saved")
	}
	if err := e.handshake(t, second); err != nil {
		t.Fatalf("handshake with the second renewal's certificate: %v", err)
	}
}

// The renewal runs over a WebSocket address as it does over the in-memory pipe: a fresh
// connection id on the address the client was given.
func TestEnrollRenewsDueCachedCertOverWebSocket(t *testing.T) {
	e := newExpiredCA(t, 0)
	logger := slog.New(slog.DiscardHandler)
	mux := http.NewServeMux()
	srv, err := transport.WebSocketEndpoint(mux, transport.WebSocketConfig{Logger: logger, Path: demo.WebSocketPath, Mode: objproto.EndpointModeServer})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for conn := range srv.GetNewActiveConnectionChannel() {
			go func() {
				_, _ = e.ca.CAHandshake(context.Background(), logger, conn, "server", ca.EqualAppName, func(string) error { return nil })
				conn.Close()
			}()
		}
	}()
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	addr := "ws:" + ts.Listener.Addr().String() + "-*"
	cid, cli, err := Endpoint(logger, addr)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d8.expired.test"
	old, err := Enroll(context.Background(), cli, cid, cn, e.token(t, dueCertExp), "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("enroll over ws: %v", err)
	}
	cid2, err := ResolveConnectionID(addr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Enroll(context.Background(), cli, cid2, cn, nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll with a due cached cert over ws: %v", err)
	}
	if bytes.Equal(got.SelfCert, old.SelfCert) || !bytes.Equal(savedCert(t, path), got.SelfCert) {
		t.Fatal("due certificate not renewed and saved over ws")
	}
	p, _, err := Connect(context.Background(), cli, cid2, "app", got, time.Second, logger)
	if err != nil {
		t.Fatalf("connect over ws with the renewed certificate, on the id the renewal was derived from: %v", err)
	}
	p.Close()
}

// Another process renews the shared file, and presents the result, between this process's
// read of the cache and its own renewal; this process's renewal then fails (here: it cannot
// get the lock in time). Enroll returns the certificate the other one saved, not the one it
// read first, which the CA no longer accepts.
func TestEnrollFailedRenewalReturnsCertSavedMeanwhile(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "d9.expired.test"
	old := e.enroll(t, cn, path, dueCertExp)

	// The other process: it holds the file lock for its whole renewal.
	unlockOther, err := lockRenewalFile(context.Background(), path+".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer unlockOther()

	type result struct {
		boot *ca.BootstrapInfo
		err  error
	}
	done := make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cid := testCID(t)
	go func() {
		b, err := Enroll(ctx, e.sess, cid, cn, nil, "app", path, ca.CAPinPolicy{})
		done <- result{b, err}
	}()
	time.Sleep(300 * time.Millisecond) // Enroll has read the cache and waits for the lock

	renewed, err := ca.UpdateCertProtocol(context.Background(), e.sess, testCID(t), cn, "app", old)
	if err != nil {
		t.Fatalf("the other process's renewal: %v", err)
	}
	dumped, err := renewed.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, dumped, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(t, renewed); err != nil { // presented: the CA retires old
		t.Fatalf("the other process's handshake: %v", err)
	}

	r := <-done
	if r.err != nil {
		t.Fatalf("Enroll: %v", r.err)
	}
	if bytes.Equal(r.boot.SelfCert, old.SelfCert) {
		t.Fatal("Enroll returned the certificate it read before the other process renewed it")
	}
	if !bytes.Equal(r.boot.SelfCert, renewed.SelfCert) {
		t.Fatal("Enroll did not return the saved certificate")
	}
	if err := e.handshake(t, r.boot); err != nil {
		t.Fatalf("handshake with what Enroll returned: %v", err)
	}
}

// A waiter on this process's own renewal of the path gives up with its context.
func TestRenewalLockInProcessWaitEndsWithContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.app.boot")
	unlock, err := lockRenewal(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if u, err := lockRenewal(ctx, path); err == nil {
		u()
		t.Fatal("renewal lock taken twice")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter: %v", err)
	}
	unlock()
	u, err := lockRenewal(context.Background(), path)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	u()
}
