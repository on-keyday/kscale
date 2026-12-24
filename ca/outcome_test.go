package ca

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"testing"
	"time"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

// countEnv is graceEnv whose tests can wait until the server is done with a handshake: the
// client has its answer before that.
type countEnv struct {
	*graceEnv
	done    chan struct{}
	timeout time.Duration // of the server's side of a handshake, when not 0
}

func newCountEnv(t *testing.T, window time.Duration) *countEnv {
	t.Helper()
	e := &countEnv{graceEnv: newExpiredEnv(t, 24*time.Hour, window), done: make(chan struct{}, 16)}
	serve := func(conn objproto.Connection) {
		ctx := context.Background()
		if e.timeout != 0 {
			var cancel func()
			ctx, cancel = context.WithTimeout(ctx, e.timeout)
			defer cancel()
		}
		_, _ = e.ca.CAHandshake(ctx, slog.Default(), conn, "server", EqualAppName, func(string) error { return nil })
		conn.Close()
		e.done <- struct{}{}
	}
	e.server.Store(&serve)
	return e
}

func (e *countEnv) counts() map[string]uint64 {
	m := map[string]uint64{}
	for _, c := range e.ca.OperationCounts() {
		m[c.Operation+" "+c.Result] = c.Count
	}
	for _, c := range e.ca.SessionCloseCounts() {
		m["close "+c.Reason] = c.Count
	}
	return m
}

// wantCounted runs do, waits for the handshakes it makes, and checks that exactly want were
// counted, once each, and that the set of counts is what it was.
func (e *countEnv) wantCounted(t *testing.T, handshakes int, do func(), want ...string) {
	t.Helper()
	before := e.counts()
	do()
	for range handshakes {
		select {
		case <-e.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the server did not finish the handshake")
		}
	}
	after := e.counts()
	if !slices.Equal(slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after))) {
		t.Fatalf("the set of counts changed: %v, then %v", before, after)
	}
	var got []string
	for k, n := range after {
		for range n - before[k] {
			got = append(got, k)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("counted %q, want %q", got, want)
	}
}

func (e *countEnv) connectAs(role, app string, boot *BootstrapInfo) {
	conn, _ := HandshakeProtocol(context.Background(), e.sess, mustCID(), role, app, boot)
	if conn != nil {
		conn.Close()
	}
}

func TestOperationCounts(t *testing.T) {
	e := newCountEnv(t, 2*time.Hour)
	ignore := func(_ *BootstrapInfo, _ error) {}
	enroll := func(cn string) (boot *BootstrapInfo) {
		t.Helper()
		e.wantCounted(t, 1, func() { boot = e.enroll(t, cn, time.Hour) }, "bootstrap ok")
		return boot
	}
	enrollExpired := func(cn string, ago time.Duration) (boot *BootstrapInfo) {
		t.Helper()
		e.wantCounted(t, 1, func() { boot = e.enrollExpired(t, cn, ago) }, "bootstrap ok")
		return boot
	}

	const cn = "cnt1.grace.test"
	boot := enroll(cn)
	e.wantCounted(t, 1, func() { e.connectAs("client", "app", boot) }, "connect ok")
	var renewed *BootstrapInfo
	e.wantCounted(t, 1, func() { renewed = must(e.renew(cn, boot)) }, "renew ok")
	e.wantCounted(t, 1, func() { e.connectAs("client", "app", renewed) }, "connect ok")
	// The previous certificate: another serial than the name's current one.
	e.wantCounted(t, 1, func() { e.connectAs("client", "app", boot) }, "connect cert_replaced")
	e.wantCounted(t, 1, func() { ignore(e.renew(cn, boot)) }, "renew cert_replaced")

	// What the peer writes is not a name in the counts (wantCounted checks the set).
	e.wantCounted(t, 1, func() { e.connectAs("role-of-the-peer", "app", renewed) }, "connect ok")
	e.wantCounted(t, 1, func() { e.connectAs("client", "app-of-the-peer", renewed) }, "connect usage_mismatch")

	e.wantCounted(t, 0, func() {
		if err := e.ca.RevokeCertificate(cn); err != nil {
			t.Fatal(err)
		}
	}, "revoke ok")
	e.wantCounted(t, 0, func() { _ = e.ca.RevokeCertificate(cn) }, "revoke not_found")
	e.wantCounted(t, 0, func() { _ = e.ca.DeleteCertificate(e.ca.mgrID, cn) }, "revoke not_found")
	e.wantCounted(t, 1, func() { e.connectAs("client", "app", renewed) }, "connect cert_revoked")
	e.wantCounted(t, 1, func() { ignore(e.renew(cn, renewed)) }, "renew cert_revoked")

	e.wantCounted(t, 1, func() { _ = e.bootstrap(t, cn, []byte("no such token"), "app", CAPinPolicy{}) }, "bootstrap token_invalid")

	renewable := enrollExpired("cnt2.grace.test", time.Hour)
	e.wantCounted(t, 1, func() { e.connectAs("client", "app", renewable) }, "connect cert_expired")
	e.wantCounted(t, 1, func() { must(e.renew("cnt2.grace.test", renewable)) }, "renew_expired ok")
	late := enrollExpired("cnt3.grace.test", 3*time.Hour)
	e.wantCounted(t, 1, func() { e.connectAs("client", "app", late) }, "connect renew_window_passed")
	e.wantCounted(t, 1, func() { ignore(e.renew("cnt3.grace.test", late)) }, "renew_expired renew_window_passed")
}

// A peer that sends garbage was refused; one that sends nothing was not, and the CA did not
// fail either.
func TestOperationCountsUnreadablePeer(t *testing.T) {
	e := newCountEnv(t, 0)
	e.timeout = 300 * time.Millisecond
	open := func() objproto.Connection {
		conn, err := objproto.DoECDHHandshake(context.Background(), e.sess, mustCID(), ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	e.wantCounted(t, 1, func() { _, _, _ = open().SendMessage([]byte{0xff}) }, "connect bad_request")
	e.wantCounted(t, 1, func() { open() }, "connect incomplete")

	// A renewal that is accepted, and then does not send its new key.
	boot := e.enroll(t, "cnt6.grace.test", time.Hour)
	<-e.done
	e.wantCounted(t, 1, func() {
		if err := HandshakeProtocolEx(context.Background(), open(), "update_cert", "app", boot); err != nil {
			t.Fatal(err)
		}
	}, "renew incomplete")
}

// Certificates issued without a handshake count once each, whichever way ReplaceCertificate takes.
func TestOperationCountsIssue(t *testing.T) {
	e := newCountEnv(t, 0)
	const cn = "cnt4.grace.test"
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	replace := func() { must(e.ca.ReplaceCertificate(cn, pub, "app", time.Hour, nil)) }
	e.wantCounted(t, 0, replace, "issue ok") // the first one of the name
	e.wantCounted(t, 0, replace, "issue ok") // in place of that one
	e.wantCounted(t, 0, func() { _, _ = e.ca.IssueCertificate(cn, pub, "app", time.Hour) }, "issue internal")
	// A certificate that is not one of the CA's names (another manager's) is none of its operations.
	e.wantCounted(t, 0, func() { _ = e.ca.DeleteCertificate(e.ca.prevCertManagerID(), cn) })
	defer e.migrate(t)()
	e.wantCounted(t, 0, func() { _, _, _ = e.ca.UpdateCertificate(cn, pub, "app", time.Hour) }, "issue on_migration")
	e.wantCounted(t, 0, func() { _ = e.ca.RevokeCertificate(cn) }, "revoke on_migration")
}

func TestSessionCloseCounts(t *testing.T) {
	e := newCountEnv(t, 0)
	g := e.ca.NewSessionGuard(slog.Default())
	closed := 0
	track := func(boot *BootstrapInfo) { g.Track(parse(t, boot.SelfCert), func(string) { closed++ }) }

	old := e.enroll(t, "cnt5.grace.test", time.Hour)
	<-e.done
	track(old)
	e.wantCounted(t, 0, func() {
		if err := e.ca.RevokeCertificate("cnt5.grace.test"); err != nil {
			t.Fatal(err)
		}
	}, "revoke ok", "close revoked")
	fresh := e.enroll(t, "cnt5.grace.test", time.Hour)
	<-e.done
	e.wantCounted(t, 0, func() { track(old) }, "close replaced")
	track(fresh)
	e.skew.Store(int64(2 * time.Hour))
	e.wantCounted(t, 0, func() { g.Sweep(); g.Sweep() }, "close expired")
	if closed != 3 {
		t.Fatalf("closed %d connections, want 3", closed)
	}
}

// Every code a client can be refused with has a result, one a handshake can end with, and
// every operation and result has a name of its own.
func TestResultsComplete(t *testing.T) {
	want := map[pbca.HandshakeRejectCode]string{
		pbca.HandshakeRejectCode_REJECT_ON_MIGRATION:        "on_migration",
		pbca.HandshakeRejectCode_REJECT_INTERNAL:            "internal",
		pbca.HandshakeRejectCode_REJECT_BAD_REQUEST:         "bad_request",
		pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID:       "token_invalid",
		pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED:    "name_not_allowed",
		pbca.HandshakeRejectCode_REJECT_NAME_IN_USE:         "name_in_use",
		pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH:      "usage_mismatch",
		pbca.HandshakeRejectCode_REJECT_CERT_UNTRUSTED:      "cert_untrusted",
		pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT:    "cert_replaced",
		pbca.HandshakeRejectCode_REJECT_CERT_EXPIRED:        "cert_expired",
		pbca.HandshakeRejectCode_REJECT_RENEW_WINDOW_PASSED: "renew_window_passed",
		pbca.HandshakeRejectCode_REJECT_CA_EXPIRED:          "ca_expired",
		pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED: "renewal_not_allowed",
	}
	for code := range rejectInfo {
		r := resultOf(opConnect, refuse(code, errors.New("refused")))
		if resultNames[r] != want[code] || !opConnect.possible(r) {
			t.Errorf("code %d counts as %q, want %q", code, resultNames[r], want[code])
		}
	}
	for _, names := range [][]string{operationNames[:], resultNames[:]} {
		seen := map[string]bool{"": true}
		for i, n := range names {
			if seen[n] {
				t.Errorf("name %d of %q is empty or used twice", i, names)
			}
			seen[n] = true
		}
	}
}

// OnIssuance hears of enrollments and renewals and of failures on the CA's side, not of
// what the peer was refused: that anyone can repeat.
func TestOnIssuance(t *testing.T) {
	e := newCountEnv(t, 0)
	got := make(chan Issuance, 16)
	e.ca.OnIssuance = func(i Issuance) { got <- i }
	next := func() Issuance {
		t.Helper()
		<-e.done
		if len(got) != 1 {
			t.Fatalf("%d issuances told, want 1", len(got))
		}
		return <-got
	}
	const cn = "iss1.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	if i := next(); i.CommonName != cn || i.TokenID == "" || i.From == "" || i.Err != nil {
		t.Errorf("enrollment: %+v", i)
	}
	if _, err := e.renew(cn, boot); err != nil {
		t.Fatal(err)
	}
	if i := next(); i.CommonName != cn || i.TokenID != "" || i.From == "" || i.Err != nil {
		t.Errorf("renewal: %+v", i)
	}
	_ = e.bootstrap(t, cn, []byte("no such token"), "app", CAPinPolicy{})
	<-e.done
	if len(got) != 0 {
		t.Errorf("a refused enrollment was told: %+v", <-got)
	}

	e.ca.noteIssuance(Issuance{Err: refuse(pbca.HandshakeRejectCode_REJECT_NAME_IN_USE, errors.New("in use"))})
	if len(got) != 0 {
		t.Errorf("a refusal was told: %+v", <-got)
	}
	e.ca.noteIssuance(Issuance{Err: errors.New("disk full")})
	if len(got) != 1 {
		t.Error("a failure on the CA's side was not told")
	}
}
