package edgecertificate

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/popcache/encrypt"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Spec is what a certificate is requested with.
type Spec struct {
	Domains  []string
	CADirURL string
	Email    string
}

func specOf(it *pbaccess.ResourceEdgeCertificateActionGetResponseDTO) Spec {
	return Spec{Domains: it.Domains, CADirURL: it.CaDirUrl, Email: it.Email}
}

// key identifies the certificate a renewal state is about.
func (s Spec) key() string { return s.CADirURL + " " + strings.Join(s.Domains, ",") }

// Issuer obtains and keeps the certificates (service/acme.Issuer; a fake in tests).
type Issuer interface {
	// Stored returns the kept certificate and key, nil if there is none.
	Stored(Spec) (*encrypt.AcmeResponse, error)
	// Ready says why an order cannot succeed right now, nil if it may.
	Ready() error
	// Order obtains a certificate and keeps it: Stored returns it from then on.
	Order(spec Spec, replaces *x509.Certificate) error
	// RenewalInfo asks the CA for its suggested renewal window (RFC 9773).
	RenewalInfo(spec Spec, leaf *x509.Certificate) (encrypt.Window, time.Duration, error)
}

const (
	// A failed order is tried again after retryBase, doubled with every further
	// failure up to retryMax. The first hour then holds three orders; Let's Encrypt
	// refuses more than five failed validations per name and hour.
	retryBase = 10 * time.Minute
	retryMax  = 12 * time.Hour
	// orderInterval keeps orders apart after a success, should a CA call for the
	// renewal of the certificate it has just issued.
	orderInterval = 6 * time.Hour

	// The CA is asked for its window again after its Retry-After, kept within
	// these limits, and after ariRetry when it gave no usable answer (RFC 9773
	// sections 4.3.2 and 4.3.3).
	ariMin   = time.Minute
	ariMax   = 24 * time.Hour
	ariRetry = 6 * time.Hour
)

func retryDelay(failures int) time.Duration {
	d := retryBase
	for i := 1; i < failures && d < retryMax; i++ {
		d *= 2
	}
	return min(d, retryMax)
}

// state is the renewal state of one certificate. It is persisted, so a restart of
// the control plane neither resets the retry interval nor picks another time in
// the CA's window.
type state struct {
	Spec string `json:"spec"` // Spec.key: another spec starts from zero

	// The certificate in hand. Kept when the storage drops it as expired.
	Serial    string    `json:"serial,omitempty"`
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`

	RenewAt time.Time      `json:"renew_at,omitzero"`
	Window  encrypt.Window `json:"window,omitzero"` // the window RenewAt was picked from
	NextARI time.Time      `json:"next_ari,omitzero"`

	Failures    int       `json:"failures,omitempty"` // orders failed since the last success
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`

	epoch uint64 // Renewer.epochs when it was read
}

// File is one certificate as it is delivered: chain and key in one file, so that
// a node replaces both or neither.
type File struct {
	Name    string
	Content []byte
}

// Renewer keeps every declared certificate issued: it orders one when there is
// none or its renewal is due, and tells its subscribers when one changed.
type Renewer struct {
	Store  *Handlers
	Issuer Issuer
	Logger *slog.Logger
	// Now is the clock, nil for time.Now.
	Now func() time.Time
	// Flush, if set, returns when the state is on disk (desiredstate.Manager.Flush).
	Flush func(context.Context) error
	// Changes records every order that ended; nil = not recorded.
	Changes audit.ChangeAudit

	kick chan struct{}

	mu     sync.Mutex
	states map[string]state
	epochs map[string]uint64 // by name, counts the deletes: a check begun before one keeps nothing
	// ordering holds, while an order runs, the state from before it: that order is
	// counted as failed in states, but has not failed.
	ordering map[string]state
	gen      uint64
	onChange []func()
}

// NewRenewer returns a Renewer for the certificates declared in store.
func NewRenewer(store *Handlers, issuer Issuer, logger *slog.Logger) *Renewer {
	r := &Renewer{Store: store, Issuer: issuer, Logger: logger, kick: make(chan struct{}, 1), states: map[string]state{}, epochs: map[string]uint64{}, ordering: map[string]state{}}
	store.OnChange(func() {
		r.changed() // a stored certificate may fit the new declaration
		select {
		case r.kick <- struct{}{}:
		default:
		}
	})
	return r
}

func (r *Renewer) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run checks every certificate now, every tick, and when a declaration changes.
func (r *Renewer) Run(ctx context.Context, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for ctx.Err() == nil {
		r.check(ctx)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-r.kick:
		}
	}
}

// check goes through the certificates once, in order of name. Not for concurrent use.
func (r *Renewer) check(ctx context.Context) {
	items := r.Store.Desired()
	slices.SortFunc(items, func(a, b *pbaccess.ResourceEdgeCertificateActionGetResponseDTO) int {
		return strings.Compare(a.Name, b.Name)
	})
	for _, it := range items {
		if ctx.Err() != nil {
			return
		}
		r.checkOne(ctx, it.Name, specOf(it))
	}
}

func (r *Renewer) checkOne(ctx context.Context, name string, spec Spec) {
	st := r.state(name, spec)
	log := r.Logger.With("edge_certificate", name)

	leaf, err := r.adopt(name, spec, &st)
	now := r.now()
	if err != nil {
		if now.Before(st.NextAttempt) && st.Failures > 0 {
			return
		}
		log.Error("edge_certificate: stored certificate unreadable", "error", err)
		st.LastError = "read the stored certificate: " + err.Error()
		if st.Failures < failuresToReport-1 {
			// It may pass (a storage migration): try to read again before ordering.
			st.Failures++
			st.NextAttempt = now.Add(retryDelay(st.Failures))
			r.commit(name, st)
			return
		}
		// It does not (a damaged file): a new certificate replaces it.
	} else if st.Failures == 0 {
		st.LastError = "" // from an order not started
		if leaf == nil {
			st.NextAttempt = time.Time{} // orderInterval is about a certificate that is there
		}
	}
	if leaf != nil && now.Before(leaf.NotAfter) && !now.Before(st.NextARI) {
		r.askWindow(spec, leaf, &st, log)
		now = r.now()
	}
	if leaf != nil && now.Before(st.RenewAt) {
		if st.Failures > 0 { // no longer due: read again, or the CA moved its window
			st.Failures, st.LastError, st.NextAttempt = 0, "", time.Time{}
		}
		r.commit(name, st)
		return
	}
	if now.Before(st.NextAttempt) {
		r.commit(name, st)
		return
	}
	if err := r.Issuer.Ready(); err != nil { // not the CA's refusal: no reason to wait longer
		if st.Failures == 0 {
			st.LastError = err.Error()
		}
		r.commit(name, st)
		return
	}

	// The order counts as failed until it succeeds, on disk too: a control plane
	// that dies during orders must not start one at every restart.
	defer r.setOrdering(name, st)()
	st.Failures++
	st.NextAttempt = now.Add(retryDelay(st.Failures))
	previous := st.LastError
	st.LastError = "the last order did not finish"
	r.commit(name, st)
	if r.Flush != nil {
		fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := r.Flush(fctx)
		cancel()
		if err != nil {
			log.Warn("edge_certificate: renewal state not known to be on disk", "error", err)
		}
	}
	log.Info("edge_certificate: ordering a certificate", "domains", spec.Domains, "ca", spec.CADirURL, "attempt", st.Failures, "previous_error", previous)
	replaces := leaf
	if st.Failures%2 == 0 {
		// A CA may refuse the order because of the certificate it names, such as one
		// issued to an account since deleted: every other attempt goes without.
		replaces = nil
	}
	err = r.Issuer.Order(spec, replaces)
	if err == nil {
		var got *x509.Certificate
		if got, err = r.adopt(name, spec, &st); err == nil && got == nil {
			err = errors.New("the certificate obtained is not in the storage")
		}
	}
	audit.RecordUngated(r.Changes, audit.ChangeRecord{Resource: "edge_certificate", Action: "order", Key: name,
		Cause: "no usable certificate, or its renewal is due", Err: err})
	now = r.now()
	if err != nil {
		st.LastError = err.Error()
		st.NextAttempt = now.Add(retryDelay(st.Failures))
		log.Error("edge_certificate: order failed", "failures", st.Failures, "next_attempt", st.NextAttempt, "expires", st.NotAfter, "error", err)
	} else {
		st.Failures, st.LastError = 0, ""
		st.NextAttempt = now.Add(orderInterval)
		log.Info("edge_certificate: certificate obtained", "expires", st.NotAfter)
	}
	r.commit(name, st)
}

// adopt loads the stored certificate into st and returns it, nil if there is none.
// One that is not the certificate st is about (a renewal, or `acme obtain`'s) is
// announced to the subscribers.
func (r *Renewer) adopt(name string, spec Spec, st *state) (*x509.Certificate, error) {
	pair, err := r.Issuer.Stored(spec)
	if err != nil || pair == nil {
		return nil, err
	}
	leaf := pair.Certificates[0]
	if serial := leaf.SerialNumber.Text(16); serial != st.Serial {
		*st = state{
			epoch: st.epoch, Spec: st.Spec, Serial: serial, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
			RenewAt: encrypt.RenewAt(leaf.NotBefore, leaf.NotAfter, nil, 0),
		}
		r.commit(name, *st)
		r.changed()
	}
	return leaf, nil
}

// askWindow asks the CA for its suggested window and picks the renewal time in it,
// once per window: a new pick at every answer would drift to the window's start.
// Without a usable answer the time picked before stays.
func (r *Renewer) askWindow(spec Spec, leaf *x509.Certificate, st *state, log *slog.Logger) {
	w, retryAfter, err := r.Issuer.RenewalInfo(spec, leaf)
	now := r.now()
	if err == nil && !w.UsableFor(leaf.NotAfter) {
		err = fmt.Errorf("unusable window %s to %s", w.Start, w.End)
	}
	if err != nil {
		st.NextARI = now.Add(ariRetry)
		log.Info("edge_certificate: no renewal window from the CA", "renew_at", st.RenewAt, "error", err)
		return
	}
	if retryAfter <= 0 {
		retryAfter = ariRetry
	}
	st.NextARI = now.Add(min(max(retryAfter, ariMin), ariMax))
	if !w.Start.Equal(st.Window.Start) || !w.End.Equal(st.Window.End) {
		st.Window = w
		st.RenewAt = encrypt.RenewAt(leaf.NotBefore, leaf.NotAfter, &w, rand.Float64())
		log.Info("edge_certificate: renewal window from the CA", "start", w.Start, "end", w.End, "renew_at", st.RenewAt)
	}
}

// state returns the state of name, a new one if it is about another spec.
func (r *Renewer) state(name string, spec Spec) state {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.states[name]
	if !ok || st.Spec != spec.key() {
		st = state{Spec: spec.key()}
	}
	st.epoch = r.epochs[name]
	return st
}

// setOrdering marks that an order for name runs, with the state from before it;
// call the result when the order is over.
func (r *Renewer) setOrdering(name string, before state) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ordering[name] = before
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.ordering, name)
	}
}

// commit keeps st, unless name was deleted or given another spec meanwhile.
func (r *Renewer) commit(name string, st state) {
	items := r.Store.Desired()
	r.mu.Lock()
	defer r.mu.Unlock()
	if st.epoch != r.epochs[name] {
		return
	}
	for _, it := range items {
		if it.Name == name && specOf(it).key() == st.Spec {
			r.states[name] = st
			return
		}
	}
	delete(r.states, name)
}

func (r *Renewer) forget(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.epochs[name]++
	delete(r.ordering, name)
	delete(r.states, name)
}

// OnChange registers a callback for every change of what Files returns.
func (r *Renewer) OnChange(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onChange = append(r.onChange, f)
}

func (r *Renewer) changed() {
	stored := r.Store.Generation()
	r.mu.Lock()
	// Not below the store's, whose apply asks for the outcome of its own generation.
	r.gen = desiredstate.NextGeneration(max(r.gen, stored))
	cbs := slices.Clone(r.onChange)
	r.mu.Unlock()
	for _, f := range cbs {
		f()
	}
}

// Generation is the generation of what Files returns; read it before Files.
func (r *Renewer) Generation() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gen
}

// Files returns every declared certificate there is, read from the storage. An
// unreadable one is left out and named in the error.
func (r *Renewer) Files() ([]File, error) {
	var files []File
	var errs []error
	for _, it := range r.Store.Desired() {
		pair, err := r.Issuer.Stored(specOf(it))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", it.Name, err))
			continue
		}
		if pair != nil {
			files = append(files, File{Name: FileName(it.Name), Content: slices.Concat(pair.CertPEM, pair.KeyPEM)})
		}
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Name, b.Name) })
	return files, errors.Join(errs...)
}

// Snapshot and Restore persist the renewal states (desiredstate.Store).
func (r *Renewer) Snapshot() (json.RawMessage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return json.Marshal(r.states)
}

func (r *Renewer) Restore(raw json.RawMessage) error {
	m := map[string]state{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if m == nil {
		m = map[string]state{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = m
	return nil
}
