package edgecertificate

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/popcache/encrypt"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

const day = 24 * time.Hour

// fakeIssuer issues certificates of the given lifetime at the test's clock.
type fakeIssuer struct {
	now      time.Time
	lifetime time.Duration
	stored   *encrypt.AcmeResponse
	orders   []time.Time
	orderErr error
	notReady error
	window   encrypt.Window
	retry    time.Duration
	ariErr   error
	asked    int
	readErr  error
	replaced []bool // of every order: did it name a predecessor
	during   func() // runs while an order does
}

func (f *fakeIssuer) Stored(Spec) (*encrypt.AcmeResponse, error) { return f.stored, f.readErr }
func (f *fakeIssuer) Ready() error                               { return f.notReady }
func (f *fakeIssuer) RenewalInfo(Spec, *x509.Certificate) (encrypt.Window, time.Duration, error) {
	f.asked++
	return f.window, f.retry, f.ariErr
}
func (f *fakeIssuer) Order(_ Spec, replaces *x509.Certificate) error {
	f.orders = append(f.orders, f.now)
	f.replaced = append(f.replaced, replaces != nil)
	if f.during != nil {
		f.during()
	}
	if f.orderErr != nil {
		return f.orderErr
	}
	f.readErr = nil
	f.stored = &encrypt.AcmeResponse{Certificates: []*x509.Certificate{{
		SerialNumber: big.NewInt(int64(len(f.orders))), NotBefore: f.now, NotAfter: f.now.Add(f.lifetime),
	}}}
	return nil
}

type fixture struct {
	*fakeIssuer
	svc *Service
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{fakeIssuer: &fakeIssuer{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), lifetime: 90 * day, ariErr: errors.New("no ARI")}}
	store := New()
	f.svc = &Service{Handlers: store, Renewer: f.renewer(store)}
	f.apply(t, "www.example.com")
	return f
}

func (f *fixture) renewer(store *Handlers) *Renewer {
	r := NewRenewer(store, f.fakeIssuer, slog.New(slog.DiscardHandler))
	r.Now = func() time.Time { return f.now }
	return r
}

func (f *fixture) apply(t *testing.T, domains ...string) {
	t.Helper()
	if _, err := f.svc.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site", Domains: domains, CaDirUrl: "https://ca.example/dir"}); err != nil {
		t.Fatal(err)
	}
}

// run moves the clock on by d, checking every step.
func (f *fixture) run(d, step time.Duration) {
	for end := f.now.Add(d); f.now.Before(end); f.now = f.now.Add(step) {
		f.svc.Renewer.check(context.Background())
	}
}

func (f *fixture) get(t *testing.T) *pbaccess.ResourceEdgeCertificateActionGetResponseDTO {
	t.Helper()
	it, err := f.svc.Get(t.Context(), &pbaccess.ResourceEdgeCertificateActionGetArgsDTO{Name: "site"})
	if err != nil {
		t.Fatal(err)
	}
	return it
}

// Without ARI each certificate is renewed two thirds into its lifetime, whatever
// that lifetime is, and only then.
func TestRenewsByLifetime(t *testing.T) {
	for _, lifetime := range []time.Duration{90 * day, 45 * day, 6 * day} {
		f := newFixture(t)
		f.lifetime = lifetime
		f.run(lifetime, time.Hour)
		if len(f.orders) != 2 || f.orders[1].Sub(f.orders[0]) != lifetime/3*2 {
			t.Errorf("%v: orders at %v", lifetime, f.orders)
		}
	}
}

// The CA's window decides, one time is picked per window, and a window moved into
// the past (a revocation) renews at the next question.
func TestRenewsInWindow(t *testing.T) {
	f := newFixture(t)
	start := f.now
	f.ariErr, f.retry = nil, 12*time.Hour
	f.window = encrypt.Window{Start: start.Add(20 * day), End: start.Add(22 * day)}
	f.run(day, time.Hour)
	picked := f.get(t).RenewAt
	f.run(day, time.Hour)
	if got := f.get(t).RenewAt; got != picked {
		t.Errorf("the same window gave %s, then %s", picked, got)
	}
	if f.asked != 4 {
		t.Errorf("asked %d times in 48 h, want every 12 h", f.asked)
	}
	for len(f.orders) < 2 && f.now.Before(start.Add(30*day)) {
		f.run(time.Hour, time.Hour)
	}
	if len(f.orders) != 2 || f.orders[1].Before(f.window.Start) || f.orders[1].After(f.window.End.Add(time.Hour)) {
		t.Fatalf("orders at %v, want the second in the window", f.orders)
	}

	issued := f.orders[1]
	f.window = encrypt.Window{Start: issued.Add(-2 * day), End: issued.Add(-day)}
	f.run(day, time.Hour)
	if len(f.orders) < 3 {
		t.Error("not renewed when the window moved into the past")
	}
	// A CA that says so about every new certificate does not get an order a minute.
	n := len(f.orders)
	f.run(day, time.Minute)
	if n = len(f.orders) - n; n > 5 {
		t.Errorf("%d orders in a day", n)
	}
}

// Failures widen the interval, also across a restart, and show in get, diff and
// as problems. A success clears them.
func TestBackoff(t *testing.T) {
	f := newFixture(t)
	f.orderErr = errors.New("CA says no")
	f.run(11*time.Hour, time.Minute)
	n := len(f.orders)
	for i := 2; i < n; i++ {
		if f.orders[i].Sub(f.orders[i-1]) < 2*f.orders[i-1].Sub(f.orders[i-2])-2*time.Minute {
			t.Errorf("the interval does not double: %v", f.orders)
		}
	}
	it := f.get(t)
	if n < 4 || int(it.Failures) != n || !strings.Contains(it.LastError, "CA says no") || it.NextAttempt == "" {
		t.Fatalf("%d orders, get: %+v", n, it)
	}
	d, err := f.svc.Diff(t.Context(), nil)
	if err != nil || len(d.Entries) != 1 || !strings.Contains(d.Entries[0], "CA says no") {
		t.Errorf("diff: %v, %v", d, err)
	}

	raw, err := f.svc.Renewer.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Renewer = f.renewer(f.svc.Handlers) // the control plane restarts
	if err := f.svc.Renewer.Restore(raw); err != nil {
		t.Fatal(err)
	}
	f.run(time.Hour, time.Minute)
	if len(f.orders) != n {
		t.Errorf("%d more orders in the hour after the restart", len(f.orders)-n)
	}
	f.orderErr = nil
	f.run(12*time.Hour, time.Minute)
	if it = f.get(t); it.Failures != 0 || it.LastError != "" || it.NotAfter == "" {
		t.Errorf("after a success: %+v", it)
	}
}

// An order the control plane died in counts as failed on disk before it starts.
func TestOrderCountedBeforeItStarts(t *testing.T) {
	f := newFixture(t)
	var onDisk string
	f.svc.Renewer.Flush = func(context.Context) error {
		if len(f.orders) != 0 {
			t.Error("flushed after the order")
		}
		raw, err := f.svc.Renewer.Snapshot()
		onDisk = string(raw)
		return err
	}
	f.svc.Renewer.check(t.Context())
	if !strings.Contains(onDisk, `"failures":1`) || !strings.Contains(onDisk, `"next_attempt"`) {
		t.Errorf("on disk when the order started: %s", onDisk)
	}
}

// No dns node: no order and no failure, but the reason shows. Other domains, or a
// delete and apply, start from zero.
func TestNotReadyAndReset(t *testing.T) {
	f := newFixture(t)
	f.notReady = errors.New("no dns node")
	f.run(time.Hour, time.Minute)
	if it := f.get(t); len(f.orders) != 0 || it.Failures != 0 || it.LastError != "no dns node" {
		t.Errorf("not ready: %d orders, %+v", len(f.orders), it)
	}
	f.notReady, f.orderErr = nil, errors.New("CA says no")
	f.svc.Renewer.check(t.Context())
	f.svc.Renewer.check(t.Context())
	f.apply(t, "www.example.com") // the same again is no reason to retry
	f.svc.Renewer.check(t.Context())
	if len(f.orders) != 1 {
		t.Fatalf("%d orders, want 1", len(f.orders))
	}
	f.apply(t, "www.example.com", "example.com")
	f.svc.Renewer.check(t.Context())
	if len(f.orders) != 2 {
		t.Fatalf("other domains: %d orders, want 2", len(f.orders))
	}
	if _, err := f.svc.Delete(t.Context(), &pbaccess.ResourceEdgeCertificateActionDeleteArgsDTO{Name: "site"}); err != nil {
		t.Fatal(err)
	}
	f.apply(t, "www.example.com", "example.com")
	f.svc.Renewer.check(t.Context())
	if len(f.orders) != 3 {
		t.Errorf("delete and apply: %d orders, want 3", len(f.orders))
	}
}

// A certificate that is already stored (acme obtain) is used, not ordered again.
func TestAdoptsStored(t *testing.T) {
	f := newFixture(t)
	f.stored = &encrypt.AcmeResponse{Certificates: []*x509.Certificate{{SerialNumber: big.NewInt(77), NotBefore: f.now.Add(-day), NotAfter: f.now.Add(89 * day)}}}
	changed := 0
	f.svc.Renewer.OnChange(func() { changed++ })
	f.run(day, time.Hour)
	if len(f.orders) != 0 || changed != 1 || f.get(t).NotAfter == "" {
		t.Errorf("%d orders, %d changes", len(f.orders), changed)
	}
	if got := f.svc.ManagedBy([]string{"WWW.example.com"}, "https://ca.example/dir"); got != "site" {
		t.Errorf("ManagedBy = %q", got)
	}
}

// A running order is not shown as failed, and one that ends after the certificate
// was deleted and applied again leaves the new declaration alone.
func TestWhileOrdering(t *testing.T) {
	f := newFixture(t)
	f.orderErr = errors.New("CA says no")
	f.during = func() {
		if it := f.get(t); it.Failures != 0 || it.LastError != "" {
			t.Errorf("while the first order runs: %+v", it)
		}
		if _, err := f.svc.Delete(t.Context(), &pbaccess.ResourceEdgeCertificateActionDeleteArgsDTO{Name: "site"}); err != nil {
			t.Fatal(err)
		}
		f.apply(t, "www.example.com")
	}
	f.svc.Renewer.check(t.Context())
	f.during = nil
	if it := f.get(t); it.Failures != 0 {
		t.Errorf("the new declaration got the old order's failure: %+v", it)
	}
	f.svc.Renewer.check(t.Context())
	if len(f.orders) != 2 {
		t.Errorf("%d orders, want the new declaration tried at once", len(f.orders))
	}
}

// A stored certificate that cannot be read is no reason to order at first; if it
// stays unreadable a new one replaces it.
func TestUnreadableStored(t *testing.T) {
	f := newFixture(t)
	f.svc.Renewer.check(t.Context())
	f.readErr = errors.New("damaged")
	f.run(15*time.Minute, time.Minute)
	if it := f.get(t); len(f.orders) != 1 || !strings.Contains(it.LastError, "damaged") {
		t.Errorf("%d orders, %+v", len(f.orders), it)
	}
	f.readErr = nil // it was a passing error
	f.run(time.Hour, time.Minute)
	if it := f.get(t); len(f.orders) != 1 || it.Failures != 0 || it.LastError != "" {
		t.Errorf("readable again: %d orders, %+v", len(f.orders), it)
	}
	f.readErr = errors.New("damaged")
	f.run(2*time.Hour, time.Minute)
	if it := f.get(t); len(f.orders) != 2 || it.Failures != 0 {
		t.Errorf("damaged for good: %d orders, %+v", len(f.orders), it)
	}
}

// An order names the certificate it replaces; as the CA may refuse just that, the
// second attempt does not.
func TestReplaces(t *testing.T) {
	f := newFixture(t)
	f.svc.Renewer.check(t.Context())
	f.now = f.now.Add(61 * day)
	f.orderErr = errors.New("CA says no")
	f.run(20*time.Minute, time.Minute)
	if want := []bool{false, true, false}; !slices.Equal(f.replaced, want) {
		t.Errorf("named a predecessor: %v, want %v", f.replaced, want)
	}
}

func TestProblems(t *testing.T) {
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		lifetime time.Duration
		at       time.Duration
		failures int
		want     string // "", "renewal", "warning", "critical"
	}{
		{"90 days, fresh", 90 * day, day, 0, ""},
		{"90 days, just due", 90 * day, 61 * day, 1, ""},
		{"90 days, failing", 90 * day, 62 * day, 3, "renewal"},
		{"90 days, 20 left", 90 * day, 70 * day, 5, "warning"},
		{"90 days, 10 left", 90 * day, 80 * day, 9, "critical"},
		{"6 days, 3 left", 6 * day, 3 * day, 0, ""},
		{"6 days, 30 h left", 6 * day, 114 * time.Hour, 2, "warning"},
		{"6 days, 12 h left", 6 * day, 132 * time.Hour, 2, "critical"},
		{"expired", 6 * day, 7 * day, 2, "critical"},
	} {
		st := Status{NotBefore: issued, NotAfter: issued.Add(tc.lifetime), RenewAt: issued.Add(tc.lifetime / 3 * 2), Failures: tc.failures, LastError: "why"}
		got := ""
		for _, p := range st.Problems(issued.Add(tc.at)) {
			switch {
			case p.Critical:
				got = "critical"
			case p.Expiring:
				got = "warning"
			default:
				got = "renewal"
			}
			if !strings.Contains(p.Message, "why") {
				t.Errorf("%s: no reason in %q", tc.name, p.Message)
			}
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestApplyValidates(t *testing.T) {
	good := pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "a", Domains: []string{"*.Example.com"}, CaDirUrl: "https://ca.example/dir"}
	for name, change := range map[string]func(*pbaccess.ResourceEdgeCertificateActionApplyArgsDTO){
		"name with a path": func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) { r.Name = "../a" },
		"no domains":       func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) { r.Domains = nil },
		"a URL as domain": func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) {
			r.Domains = []string{"https://example.com"}
		},
		"a domain twice": func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) {
			r.Domains = []string{"example.com", "Example.com"}
		},
		"no CA":             func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) { r.CaDirUrl = "" },
		"CA without TLS":    func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) { r.CaDirUrl = "http://ca.example/dir" },
		"email with a name": func(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) { r.Email = "A <a@example.com>" },
	} {
		f := newFixture(t)
		req := good
		change(&req)
		if _, err := f.svc.Apply(t.Context(), &req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := newFixture(t)
	if resp, err := f.svc.Apply(t.Context(), &good); err != nil || resp.Domains[0] != "*.example.com" {
		t.Errorf("a good one: %+v, %v", resp, err)
	}
}

// Every order is recorded with how it ended, and a check that orders nothing is not.
func TestOrdersAreRecorded(t *testing.T) {
	f := newFixture(t)
	var log strings.Builder
	f.svc.Renewer.Changes = audit.NewLoggerAudit(&log)
	f.orderErr = errors.New("refused")
	f.run(time.Minute, time.Minute)
	f.orderErr = nil
	f.now = f.now.Add(retryBase)
	f.run(3*time.Minute, time.Minute)
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "action=order key=site outcome=failed") || !strings.Contains(lines[1], "action=order key=site outcome=allowed") {
		t.Errorf("records:\n%s", log.String())
	}
}
