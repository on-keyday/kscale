package workload

import (
	"context"
	"fmt"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Image pulls run in the background, off the converge path. A pull is one unary
// CRI RPC that may legitimately take many minutes (multi-GB images); done inline
// it held the engine mutex (stalling Converge/List/Endpoints), kept the control
// plane's ApplyContainers waiting, and — the old container being torn down first —
// left the service down for the whole download. Now ensure() only recreates once
// the image is present; until then the current container keeps running and the
// pull proceeds here, kicking a converge when it lands.
//
// Pull policy is effectively IfNotPresent: an image already in the runtime is
// never re-pulled, so a mutable tag (":latest") does not pick up a newer push, and
// nodes that pulled at different times can differ. Declare a digest where that
// matters (docs/container-image-digest.md).

// Puller is the image-pull half of the CRI, separate from Runtime so pulls can run
// on their own connection (WithPuller): a CRI connection's receive timeout bounds
// — and on expiry aborts — every in-flight call on it, so a long pull sharing the
// converge connection would need a timeout that also lets a hung runtime stall
// everything else.
type Puller interface {
	PullImage(context.Context, *criapi.PullImageRequest) (*criapi.PullImageResponse, error)
}

// Option configures an Engine.
type Option func(*Engine)

// WithPuller routes image pulls through p instead of the Runtime.
func WithPuller(p Puller) Option { return func(e *Engine) { e.puller = p } }

// WithPullConcurrency caps how many images pull at once (default 2), so one huge
// image cannot starve the rest while several large ones don't saturate the link
// and disk together.
func WithPullConcurrency(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.pullSem = make(chan struct{}, n)
		}
	}
}

// Retry backoff after a failed pull: pullBackoffBase doubling per consecutive
// failure, capped at pullBackoffMax.
const (
	pullBackoffBase = 10 * time.Second
	pullBackoffMax  = 5 * time.Minute
)

// pullKey is what makes two pulls the same one: the image, and the secret it is pulled
// with (its tag changes with the value). A login that fails so holds back no container
// that has another one, or none, and a corrected value is tried at once instead of after
// the backoff of the wrong one. The runtime sees to it that two pulls of one image share
// what they download.
type pullKey struct {
	image, secret, tag string
}

func (s Spec) pullKey() pullKey {
	return pullKey{image: s.Image, secret: s.ImagePullSecret, tag: s.Secrets[s.ImagePullSecret].Tag}
}

// pullState tracks one background pull. Absent from Engine.pulls = no
// pull wanted or the last one succeeded.
type pullState struct {
	inFlight bool
	err      error // last failure, kept until the next attempt succeeds
	failures int
	retryAt  time.Time
}

// imageReady reports whether spec's image is present in the runtime. If it is not, a
// background pull is requested (deduplicated per pullKey, delayed by backoff after
// a failure) and false is returned — the caller leaves the container as it is. The
// error (a stepError) is why nothing can be pulled: also an ImagePullSecret without a
// login for the image's registry. An image that is here needs no login.
func (e *Engine) imageReady(ctx context.Context, spec Spec) (bool, error) {
	st, err := e.rt.ImageStatus(ctx, &criapi.ImageStatusRequest{Image: &criapi.ImageSpec{Image: spec.Image}})
	if err != nil {
		return false, failedStep(ReasonImageStatusFailed, fmt.Errorf("image status %q: %w", spec.Image, err))
	}
	key := spec.pullKey()
	if st.Image != nil {
		e.forgetPull(key)
		return true, nil
	}
	auth, err := pullAuth(spec)
	if err != nil {
		return false, err
	}
	e.requestPull(key, auth)
	return false, nil
}

// forgetPull drops key's settled record: its image came another way.
func (e *Engine) forgetPull(key pullKey) {
	e.pmu.Lock()
	defer e.pmu.Unlock()
	if ps := e.pulls[key]; ps != nil && !ps.inFlight {
		delete(e.pulls, key)
	}
}

func (e *Engine) requestPull(key pullKey, auth *criapi.AuthConfig) {
	e.pmu.Lock()
	defer e.pmu.Unlock()
	ps := e.pulls[key]
	if ps == nil {
		ps = &pullState{}
		e.pulls[key] = ps
	}
	if ps.inFlight || e.now().Before(ps.retryAt) {
		return
	}
	ps.inFlight = true
	e.pullWG.Add(1)
	go e.pull(key, auth)
}

func (e *Engine) pull(key pullKey, auth *criapi.AuthConfig) {
	defer e.pullWG.Done()
	select {
	case e.pullSem <- struct{}{}:
		defer func() { <-e.pullSem }()
	case <-e.pullCtx.Done():
		e.finishPull(key, e.pullCtx.Err())
		return
	}
	image := key.image
	e.logger.Info("workload: pulling image", "image", image, "secret", key.secret)
	start := e.now()
	_, err := e.puller.PullImage(e.pullCtx, &criapi.PullImageRequest{Image: &criapi.ImageSpec{Image: image}, Auth: auth})
	if err != nil {
		err = hideValues(err, authValues(auth)) // logged here, and reported by List
		e.logger.Warn("workload: image pull failed", "image", image, "secret", key.secret, "error", err)
	} else {
		e.logger.Info("workload: image pulled", "image", image, "took", e.now().Sub(start).Round(time.Second))
	}
	e.finishPull(key, err)
}

func (e *Engine) finishPull(key pullKey, err error) {
	e.pmu.Lock()
	ps := e.pulls[key]
	if err == nil {
		delete(e.pulls, key)
	} else if ps != nil {
		ps.inFlight = false
		ps.err = err
		ps.failures++
		// The shift is capped so it can't overflow; 10s<<5 already exceeds the max.
		ps.retryAt = e.now().Add(min(pullBackoffBase<<min(ps.failures-1, 5), pullBackoffMax))
	}
	e.pmu.Unlock()
	if err == nil {
		// Wake the owner's converge loop so the container starts now, not on the
		// next tick.
		e.kick()
	}
}

// prunePulls forgets settled (not in-flight) pull records of images (and secrets) no spec to
// run (effective), or waited for, uses any more, so a failure for a since-replaced one neither lingers
// nor delays a later re-request through its backoff. Called with e.mu held.
func (e *Engine) prunePulls() {
	want := map[pullKey]bool{}
	for _, s := range e.desired {
		want[e.effective(s).pullKey()] = true
		if r := e.rollouts[s.Name]; r.waitsOn(s) {
			want[s.pullKey()] = true
		} else if r.failedOn(s) && !r.back {
			if back, err := rollbackSpec(r.good, s); err == nil {
				want[back.pullKey()] = true
			}
		}
	}
	e.pmu.Lock()
	defer e.pmu.Unlock()
	for key, ps := range e.pulls {
		if !ps.inFlight && !want[key] {
			delete(e.pulls, key)
		}
	}
}

// PullInfo is a pending background pull as List reports it.
type PullInfo struct {
	State   string    // "" (none) | PullStatePulling | PullStateFailed
	Image   string    // the image being pulled
	Error   string    // PullStateFailed: the last attempt's error
	RetryAt time.Time // PullStateFailed: when the next attempt may start
}

// PullInfo.State values (the wire's pull_state).
const (
	PullStatePulling = "PULLING"
	PullStateFailed  = "FAILED"
)

// pullInfo reports the background pull of spec's image; zero if none is pending.
func (e *Engine) pullInfo(spec Spec) PullInfo {
	e.pmu.Lock()
	defer e.pmu.Unlock()
	image := spec.Image
	ps := e.pulls[spec.pullKey()]
	switch {
	case ps == nil:
		return PullInfo{}
	case ps.inFlight:
		return PullInfo{State: PullStatePulling, Image: image}
	case ps.err != nil:
		return PullInfo{State: PullStateFailed, Image: image, Error: ps.err.Error(), RetryAt: ps.retryAt}
	default:
		return PullInfo{}
	}
}

// Close cancels in-flight pulls and waits for their goroutines to exit, and
// stops the crash-loop backoff timer.
func (e *Engine) Close() {
	e.pullCancel()
	e.pullWG.Wait()
	e.mu.Lock()
	if e.wakeTimer != nil {
		e.wakeTimer.Stop()
	}
	e.mu.Unlock()
}
