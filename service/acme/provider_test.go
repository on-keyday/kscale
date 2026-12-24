package acme

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
)

// fakeNodes are dns nodes that keep their challenges as the built-in server does.
type fakeNodes struct {
	mu     sync.Mutex
	refuse map[string]int // how many calls the node refuses yet
	held   map[string][]dnsChallenge
}

func (f *fakeNodes) call(_ context.Context, p *peer.Peer, setup bool, c dnsChallenge) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cn := p.CommonName()
	if f.refuse[cn] > 0 {
		f.refuse[cn]--
		return errors.New("domain mismatch")
	}
	f.held[cn] = slices.DeleteFunc(f.held[cn], func(h dnsChallenge) bool { return h == c })
	if setup {
		f.held[cn] = append(f.held[cn], c)
	}
	return nil
}

func (f *fakeNodes) count(cn string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.held[cn])
}

func newFake(t *testing.T) (*Challenges, *fakeNodes, func(dpType, cn string)) {
	b := dpbroker.New()
	s := NewChallenges(t.Context(), b, slog.New(slog.DiscardHandler))
	f := &fakeNodes{refuse: map[string]int{}, held: map[string][]dnsChallenge{}}
	s.call, s.retry = f.call, time.Millisecond
	return s, f, func(dpType, cn string) {
		b.Add(dpType, peer.NewPeer(idleClient{}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
	}
}

func TestANodeThatConnectsDuringAChallengeGetsIt(t *testing.T) {
	s, f, connect := newFake(t)
	if err := s.Present("example.com", "", "k"); err == nil {
		t.Error("a challenge without a dns node was accepted")
	}
	if err := s.CleanUp("example.com", "", "k"); err == nil {
		t.Error("a cleanup without a dns node reports nothing")
	}

	connect("dns", "a")
	for _, key := range []string{"apex", "wildcard"} {
		if err := s.Present("example.com", "", key); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	f.refuse["b"] = 3 // it has no domain yet
	f.mu.Unlock()
	connect("dns", "b")
	connect("popcache", "p")
	for end := time.Now().Add(10 * time.Second); f.count("b") != 2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the new node has %d challenges, want 2", f.count("b"))
		}
	}
	if f.count("a") != 2 || f.count("p") != 0 {
		t.Errorf("a has %d, the popcache node %d", f.count("a"), f.count("p"))
	}

	// A node that fails keeps no other from being cleaned up.
	f.mu.Lock()
	f.refuse["a"], f.refuse["b"] = 1, 0
	f.mu.Unlock()
	if err := s.CleanUp("example.com", "", "apex"); err == nil {
		t.Error("the failed cleanup is not reported")
	}
	if f.count("a") != 2 || f.count("b") != 1 {
		t.Errorf("a has %d, b %d; want 2, 1", f.count("a"), f.count("b"))
	}
	if err := s.CleanUp("example.com", "", "wildcard"); err != nil {
		t.Error(err)
	}
	if len(s.active) != 0 {
		t.Errorf("still active: %v", s.active)
	}
}

// The setup of a node that connects may arrive after CleanUp went round.
func TestNoChallengeStaysAfterALateSetup(t *testing.T) {
	s, f, connect := newFake(t)
	connect("dns", "a")
	if err := s.Present("example.com", "", "k"); err != nil {
		t.Fatal(err)
	}
	setup, cleaned, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.call = func(ctx context.Context, p *peer.Peer, isSetup bool, c dnsChallenge) error {
		if p.CommonName() == "b" && isSetup {
			close(setup)
			<-cleaned
		}
		err := f.call(ctx, p, isSetup, c)
		if p.CommonName() == "b" && !isSetup {
			select {
			case <-cleaned:
				close(done)
			default:
			}
		}
		return err
	}
	connect("dns", "b")
	<-setup
	if err := s.CleanUp("example.com", "", "k"); err != nil {
		t.Fatal(err)
	}
	close(cleaned)
	<-done
	if n := f.count("b"); n != 0 {
		t.Errorf("the node keeps %d challenges", n)
	}
}
