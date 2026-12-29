package workload

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/on-keyday/kscale/internal/privfile"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Updates with a deadline (Spec.UpdateDeadline). A changed declaration takes the
// old container down before anyone knows whether the new one works. With a
// deadline, the new one has that long to become healthy; if it does not, the node
// goes back to the last declaration that was. The node decides alone, from what it
// keeps itself, as a dp_object trial does (dataplane.ObjectTrial), so it also
// goes back while the control plane is out of reach.
//
//   - Healthy: one run of the container has stayed up for healthyAfter. A process
//     that runs but does not serve counts as healthy.
//   - The deadline counts from the new container's first start, or from when the
//     old one is torn down if none succeeds. A wait for the pod network does not
//     count, nor one in a crash-loop backoff that began before the attempt.
//   - An update that cannot be created yet (its image is being pulled, a secret
//     or an env file is missing) has not begun, however long that takes. If
//     nothing runs meanwhile (the old container exited, the node rebooted), the
//     last healthy declaration does until the update can be created (waiting).
//   - Likewise a failed update goes on under its restart policy while the last
//     healthy declaration cannot be created (its image is gone, say). Once the
//     node has gone back, it stays (back).
//   - An attempt is (spec hash without the secret tags, Revision). The control
//     plane pushes the same set again on every connect: that is the same attempt,
//     and one rolled back is not tried again, nor by a rotated secret. A new
//     revision (any apply of the container) is a new attempt.
//   - What goes back is what the spec hash covers: what recreates a container.
//     The rest (egress, peer_ports, local_ports, the limits, stop_timeout) stays
//     the current declaration's, so a restriction made since is not undone. A
//     change of network is not rolled back, for the same reason: host is the
//     unfiltered one.
//   - A healthy declaration without seccomp whose container was created before
//     seccomp was the default goes back without the filter (ranUnfiltered): that
//     is what was healthy, and under the filter it could fail like the update.
//   - Likewise an update that declares user_namespace "pod" goes back to a container
//     without one if that is what was healthy: root in it is the node's root again.
//     The same goes for run_as, no_new_privs, readonly_rootfs and apparmor_profile.
//   - A secret the current declaration references too is as the control plane has
//     it now: rotated, or gone if it was deleted (the container is then not
//     created; a running one stays). For one that only the healthy declaration
//     references, the control plane sends nothing, and the last value sent is
//     used.
//   - A port (Ports) that the update gave up and another container declares by
//     now stays that container's; the rolled back one runs without it, and has
//     it again once it is free (yieldPorts). Not a reason to run the update
//     again: it is known to be broken. If the other one runs the port only
//     because it was rolled back too, the one that became healthy later has it.
//   - A first declaration has nothing to go back to, and one that was healthy
//     once is left to the restart policy (restart.go).
//
// The desired set stays the control plane's throughout; only what the engine
// runs for the name differs (effective). Everything here is under Engine.mu, as an
// Apply is, so a rollback never interleaves with a newer declaration.
const (
	// healthyAfter is how long one run must last. Longer than the first
	// crash-loop backoffs, so a container that keeps exiting early never passes.
	healthyAfter = 30 * time.Second

	MinUpdateDeadline = 60   // seconds: healthyAfter and room for a retry
	MaxUpdateDeadline = 3600 // seconds
)

// Update.State values (the wire's update_state).
const (
	UpdatePending    = "PENDING"     // not healthy yet, before its deadline or not begun
	UpdateRolledBack = "ROLLED_BACK" // the container is the last healthy declaration's
	UpdateFailed     = "FAILED"      // past its deadline, and not rolled back (yet)
)

// Update is where an update with a deadline stands; zero = there is none, or it
// is healthy.
type Update struct {
	State    string
	Reason   string    // UpdateRolledBack, UpdateFailed; UpdatePending: why it has not begun
	Deadline time.Time // UpdatePending; zero = it has not begun
}

// attemptID names one try of a declaration.
type attemptID struct {
	Hash     string `json:"hash"`
	Revision uint64 `json:"revision,omitempty"`
}

// rollout is what the engine knows about one container's declarations.
type rollout struct {
	// good is the last declaration that was healthy (nil = none was), and
	// goodHash its spec hash then. Since then its Secrets follow the control plane's,
	// and all of it the current declaration while that has the same hash. The fields
	// takeUnhashed sets are not in it.
	good     *Spec
	goodHash string
	goodSeq  uint64 // orders the containers' good by when they became it

	// attempt is the current declaration's while it has a deadline and is not
	// good; zero otherwise. deadline is zero until it counts, and starts again when
	// the attempt's first container starts (started).
	attempt  attemptID
	hash     string // the declaration's spec hash, secret tags included ("" = not seen since the agent started)
	deadline time.Time
	started  bool
	failed   bool
	reason   string // why it failed
	lastErr  string // the last converge's error for the container

	// oldBackoff: when the attempt was made its container was there, exited, and
	// has not been replaced since.
	oldBackoff bool

	// notBegun: the update cannot be created yet. waiting: and good runs until it
	// can, as nothing else did. waitErr is why, "" while its image is not there
	// (pullInfo has the state).
	notBegun, waiting bool
	waitErr           string

	// back: the attempt failed and good runs instead. backErr is why it does not
	// yet, as waitErr. backID is the last container known to be good's.
	back    bool
	backErr string
	backID  string

	// runID is the desired declaration's running container and runSince when the
	// engine first knew it to run. The engine's own clock readings, not CRI's
	// started_at, which a clock step would falsify.
	runID    string
	runSince time.Time
}

func (r *rollout) clearAttempt() {
	r.attempt, r.hash, r.deadline, r.started, r.failed, r.reason = attemptID{}, "", time.Time{}, false, false, ""
	r.oldBackoff, r.notBegun, r.waiting, r.waitErr = false, false, false, ""
	r.back, r.backErr, r.backID = false, "", ""
}

func attemptOf(s Spec) attemptID {
	s.Secrets = nil // leaves the names in the hash, without their values' tags
	return attemptID{Hash: specHash(s), Revision: s.Revision}
}

func validateUpdateDeadline(s Spec) error {
	if s.UpdateDeadline == 0 {
		return nil
	}
	if s.UpdateDeadline < MinUpdateDeadline || s.UpdateDeadline > MaxUpdateDeadline {
		return fmt.Errorf("update_deadline %d: want %d to %d seconds (0 = off)", s.UpdateDeadline, MinUpdateDeadline, MaxUpdateDeadline)
	}
	if s.Restart != "always" {
		// A container that is meant to exit has no healthy state to wait for,
		// and going back would run the previous job again.
		return errors.New(`update_deadline needs restart "always"`)
	}
	return nil
}

func (s Spec) updateDeadline() time.Duration { return time.Duration(s.UpdateDeadline) * time.Second }

// rolloutStep brings name's rollout up to date with the container the runtime
// reports, and returns the spec to run: the desired one, or the one it is rolled
// back to. The error is why the update cannot be created while the spec returned
// is another, or why it cannot go back. seen is a time before the runtime was
// asked for ctr: what ctr says is not known to hold later (other containers'
// teardowns may have taken long since). Called with e.mu held, before ensure.
func (e *Engine) rolloutStep(ctx context.Context, seen time.Time, desired Spec, pod *criapi.PodSandbox, ctr *criapi.Container) (Spec, error) {
	if desired.Validate() != nil {
		return desired, nil // ensure refuses it
	}
	name, hash, now := desired.Name, specHash(desired), e.now()
	r := e.rollouts[name]
	if r == nil {
		r = &rollout{}
		e.rollouts[name] = r
	}

	isDesired := ctr != nil && ctr.Labels[labelSpecHash] == hash
	running := isDesired && ctr.State == criapi.ContainerState_CONTAINER_RUNNING
	switch {
	case !running:
		r.runID = ""
	case r.runID != ctr.Id:
		r.runID, r.runSince = ctr.Id, now
	}
	good := r.good != nil && r.goodHash == hash
	unfiltered := good && r.good.Unfiltered
	// Not while it is stopped for its disk use, which can take longer than that.
	stopping := running && e.stoppingForDisk(name, ctr)
	if running && !stopping && desired.Restart == "always" && seen.Sub(r.runSince) >= healthyAfter {
		unfiltered = ranUnfiltered(desired, ctr) // may change: recreated since, and healthy under the filter as well
		if !good {
			if r.attempt != (attemptID{}) {
				e.logger.Info("workload: update is healthy", "name", name, "container_id", ctr.Id)
			}
			r.goodHash, r.goodSeq, good = hash, e.nextGoodSeq(), true
			e.rolloutsDirty = true
		}
	}
	if good {
		// It follows the declaration while the hash is the same: ImagePullSecret is
		// outside the hash, and some values hash as none (user_namespace "host").
		healthy := desired
		takeUnhashed(&healthy, Spec{})
		healthy.Unfiltered = unfiltered
		healthy.Secrets = secretsFor(healthy, desired)
		if r.good == nil || !reflect.DeepEqual(*r.good, healthy) {
			r.good = &healthy
			e.rolloutsDirty = true
		}
	}
	if r.good != nil {
		// Also when nothing is rolled back now: a value withdrawn meanwhile must
		// not come back after a later declaration drops the reference.
		if now := secretsFor(*r.good, desired); !maps.Equal(now, r.good.Secrets) {
			r.good.Secrets = now
			e.rolloutsDirty = true
		}
	}
	if good || desired.UpdateDeadline == 0 {
		e.rolloutsDirty = e.rolloutsDirty || r.failed
		r.clearAttempt()
		return desired, nil
	}

	id := attemptOf(desired)
	again := r.attempt != id
	if !again && r.hash != "" && r.hash != hash {
		// Another secret value. What was rolled back stays so (a rotation must not
		// replace a healthy container by one known to be broken); the rest starts over.
		_, err := rollbackSpec(r.good, desired)
		again = !r.failed || err != nil
	}
	if again {
		e.rolloutsDirty = e.rolloutsDirty || r.failed
		r.clearAttempt()
		r.attempt = id
		r.oldBackoff = isDesired && ctr.State == criapi.ContainerState_CONTAINER_EXITED
	}
	r.hash = hash
	var stepErr error
	if !r.failed {
		if running {
			r.started = true
		}
		stepErr = e.rolloutWait(ctx, desired, r, isDesired, ctr)
		if r.deadline.IsZero() && isDesired {
			// Its container is there already: an agent restarted meanwhile, or
			// only fields outside the hash changed.
			r.deadline = now.Add(desired.updateDeadline())
		}
		if !r.deadline.IsZero() && !seen.Before(r.deadline) {
			if isDesired && (e.waitsForNetwork(desired, hash, pod, ctr) || r.oldBackoff && e.inBackoff(ctx, ctr)) {
				r.deadline = now.Add(desired.updateDeadline()) // it has not had its time
			} else {
				e.failAttempt(ctx, desired, r, isDesired, ctr)
			}
		}
		if !r.failed && !r.deadline.IsZero() {
			e.wakeAt(r.deadline)
			if running && !stopping { // else that may be over, and each converge would bring the next
				e.wakeAt(r.runSince.Add(healthyAfter))
			}
		}
	}
	if r.failed {
		stepErr = e.rolloutBack(ctx, desired, r)
	}
	run := e.effective(desired)
	if r.back && ctr != nil && ctr.Labels[labelSpecHash] == specHash(run) {
		e.setBackID(r, ctr.Id)
	}
	return run, stepErr
}

func (e *Engine) setBackID(r *rollout, id string) {
	if r.backID != id {
		r.backID = id
		e.rolloutsDirty = true
	}
}

// rolloutBack goes back to good from desired's failed attempt once good can be
// created, and returns why it cannot (nil while its image is being pulled, and if
// there is nothing to go back to).
func (e *Engine) rolloutBack(ctx context.Context, desired Spec, r *rollout) error {
	if r.back {
		return nil
	}
	r.backErr = ""
	s, err := rollbackSpec(r.good, desired)
	if err != nil {
		return nil
	}
	ready, err := e.creatable(ctx, s)
	if ready {
		r.back = true
		e.rolloutsDirty = true
	} else if err != nil {
		r.backErr = err.Error()
	}
	return err
}

// rolloutWait decides whether good runs until the update can be created, and
// returns why it cannot if so (nil while its image is being pulled; without a
// stand-in, ensure says why).
func (e *Engine) rolloutWait(ctx context.Context, desired Spec, r *rollout, isDesired bool, ctr *criapi.Container) error {
	was := r.waiting
	r.notBegun, r.waiting, r.waitErr = false, false, ""
	if isDesired || !r.deadline.IsZero() {
		return nil // it has begun
	}
	ready, err := e.creatable(ctx, desired)
	if ready {
		return nil
	}
	r.notBegun = true
	if err != nil {
		r.waitErr = err.Error()
	}
	if !was && ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_RUNNING {
		return nil // ensure leaves what runs alone until the update can be created
	}
	if _, err := rollbackSpec(r.good, desired); err != nil {
		return nil
	}
	r.waiting = true
	if !was {
		e.logger.Info("workload: update cannot be created yet and nothing runs; the last healthy declaration runs until it can", "name", desired.Name, "error", err)
	}
	return err
}

// creatable reports whether ensure would get as far as replacing the container
// by spec's. It requests the image if it is missing.
func (e *Engine) creatable(ctx context.Context, spec Spec) (bool, error) {
	if ok, err := e.imageReady(ctx, spec); err != nil || !ok {
		return false, err
	}
	refs, _ := ParseEnvFiles(spec.EnvFiles) // validated
	if _, err := e.readEnvFiles(refs); err != nil {
		return false, err
	}
	if _, err := resolveSecretEnv(spec); err != nil {
		return false, err
	}
	vols, _ := ParseVolumes(spec.Volumes) // validated
	user, _ := ParseRunAs(spec.RunAs)     // validated
	if _, err := e.ensureVolumes(vols, user); err != nil {
		return false, err
	}
	if err := e.ensureLogDir(spec.Name); err != nil {
		return false, err
	}
	if err := e.checkRuntimeHandler(ctx, spec); err != nil {
		return false, err
	}
	if err := e.checkApparmorProfile(spec); err != nil {
		return false, err
	}
	if _, err := e.checkUserns(ctx, spec); err != nil {
		return false, err
	}
	if _, err := e.identityMount(spec); err != nil {
		return false, err
	}
	if _, err := e.writeSecretFiles(spec, specHash(spec)); err != nil {
		return false, err
	}
	return true, nil
}

// inBackoff reports whether ctr waits in its crash-loop backoff.
func (e *Engine) inBackoff(ctx context.Context, ctr *criapi.Container) bool {
	if ctr.State != criapi.ContainerState_CONTAINER_EXITED {
		return false
	}
	_, _, wait, err := e.restartOf(ctx, ctr)
	return err == nil && wait
}

// failAttempt marks desired's attempt failed. ctr is its container if isDesired.
func (e *Engine) failAttempt(ctx context.Context, desired Spec, r *rollout, isDesired bool, ctr *criapi.Container) {
	r.failed = true
	e.rolloutsDirty = true
	r.reason = fmt.Sprintf("no run lasted %s within %s", healthyAfter, desired.updateDeadline())
	var last Exit
	if isDesired {
		last = lineageOf(ctr.Annotations).last
		if ctr.State == criapi.ContainerState_CONTAINER_EXITED {
			if st, err := e.containerStatus(ctx, ctr.Id); err == nil {
				last = exitOf(st)
			}
		}
	}
	switch {
	case !last.FinishedAt.IsZero():
		r.reason += fmt.Sprintf("; last exit %d %s", last.Code, last.Reason)
	case r.lastErr != "":
		r.reason += "; " + r.lastErr
	}
	if _, err := rollbackSpec(r.good, desired); err != nil {
		e.logger.Warn("workload: update failed; not rolled back", "name", desired.Name, "reason", r.reason, "why_not", err)
	} else {
		e.logger.Warn("workload: update failed; going back to the last healthy declaration", "name", desired.Name, "reason", r.reason)
	}
}

// ranUnfiltered reports whether ctr, a container of spec, has no seccomp filter
// although spec does not declare that: it is from an agent that predates the
// default, or the node went back to such a one.
func ranUnfiltered(spec Spec, ctr *criapi.Container) bool {
	return spec.Seccomp == "" && ctr.Labels[labelSeccomp] != SeccompRuntimeDefault
}

// secretsFor is the secrets good is created with while desired is the current
// declaration. The control plane sends what desired references, so of those a
// missing one no longer exists; about the rest it says nothing.
func secretsFor(good, desired Spec) map[string]Secret {
	var out map[string]Secret
	current := desired.secretNames()
	for _, name := range good.secretNames() {
		from := good.Secrets
		if slices.Contains(current, name) {
			from = desired.Secrets
		}
		sec, ok := from[name]
		if !ok {
			continue
		}
		if out == nil {
			out = map[string]Secret{}
		}
		out[name] = sec
	}
	return out
}

// yieldPorts splits the ports of run, which runs instead of desired, into those
// it has and those another container has: by its current declaration, or, if
// neither's has the port, by the one they went back to that became healthy later. Called
// with e.mu held.
func (e *Engine) yieldPorts(desired Spec, ports []Port) (kept, yielded []Port) {
	current, _ := ParsePorts(desired.Ports) // an invalid list owns no port, here and below
	taken := map[Port]bool{}
	for _, other := range e.desired {
		if other.Name == desired.Name || other.Network != NetworkPod {
			continue
		}
		// Not a port it only declares: rolled back itself, it does not serve it.
		declared, _ := ParsePorts(other.Ports)
		runs, _ := ParsePorts(e.effective(other).Ports)
		for _, p := range runs {
			taken[p] = taken[p] || slices.Contains(declared, p) || e.laterGood(other.Name, desired.Name)
		}
	}
	for _, p := range ports {
		if taken[p] && !slices.Contains(current, p) {
			yielded = append(yielded, p)
		} else {
			kept = append(kept, p)
		}
	}
	return kept, yielded
}

// takeUnhashed sets the fields of s outside the spec hash to from's, except Name and
// those a rollback may need from the healthy declaration: ImagePullSecret, Secrets
// and Unfiltered. The healthy declaration is kept without these fields (from is
// Spec{}): they would never be used, nor follow the current declaration, and one that
// an older agent does not know makes it refuse the whole record.
func takeUnhashed(s *Spec, from Spec) {
	s.StopTimeout = from.StopTimeout
	s.LocalPorts, s.Egress, s.PeerPorts = from.LocalPorts, from.Egress, from.PeerPorts
	s.PeerGroupPorts, s.PeerGroupMembers = from.PeerGroupPorts, from.PeerGroupMembers
	s.EgressMaxAge = from.EgressMaxAge
	s.CPULimitMillicores, s.MemoryLimitBytes, s.PidsLimit = from.CPULimitMillicores, from.MemoryLimitBytes, from.PidsLimit
	s.DiskLimitBytes, s.DiskLimitAction = from.DiskLimitBytes, from.DiskLimitAction
	s.UpdateDeadline, s.Revision = from.UpdateDeadline, from.Revision
}

// rollbackSpec is what runs instead of desired once it failed: good's container
// under desired's other fields. The error is why there is no such spec.
func rollbackSpec(good *Spec, desired Spec) (Spec, error) {
	if good == nil {
		return Spec{}, errors.New("no earlier declaration was healthy on this node")
	}
	if (good.Network == NetworkPod) != (desired.Network == NetworkPod) {
		return Spec{}, errors.New("the update changes the network mode")
	}
	if good.IdentityDir != "" && desired.IdentityDir == "" {
		return Spec{}, errors.New("the update takes the container's identity away")
	}
	s := *good
	takeUnhashed(&s, desired)
	// The login for a repository is the current one too. About another repository, which
	// may take another login at the same registry, the current declaration says
	// nothing, nor does one without a login: good's own stays.
	if desired.ImagePullSecret != "" && imageRepository(good.Image) == imageRepository(desired.Image) {
		s.ImagePullSecret = desired.ImagePullSecret
	}
	s.Secrets = secretsFor(s, desired)
	if specHash(s) == specHash(desired) {
		return Spec{}, errors.New("only secret values changed, and those are not rolled back")
	}
	if err := s.Validate(); err != nil {
		return Spec{}, fmt.Errorf("the last healthy declaration does not fit the current one: %w", err)
	}
	return s, nil
}

// laterGood reports whether a's last healthy declaration became so after b's.
func (e *Engine) laterGood(a, b string) bool {
	seq := func(name string) uint64 {
		if r := e.rollouts[name]; r != nil {
			return r.goodSeq
		}
		return 0
	}
	return seq(a) > seq(b)
}

func (e *Engine) nextGoodSeq() uint64 {
	var last uint64
	for _, r := range e.rollouts {
		last = max(last, r.goodSeq)
	}
	return last + 1
}

// effective is the spec the engine runs for a desired one: the last healthy one
// once the node went back to it (back), or while desired cannot be created and
// nothing else ran (waiting). Called with e.mu held.
func (e *Engine) effective(desired Spec) Spec {
	if r := e.rollouts[desired.Name]; r.failedOn(desired) && r.back || r.waitsOn(desired) {
		if s, err := rollbackSpec(r.good, desired); err == nil {
			return s
		}
	}
	return desired
}

func (r *rollout) waitsOn(desired Spec) bool {
	return r != nil && r.waiting && r.attempt == attemptOf(desired)
}

func (r *rollout) failedOn(desired Spec) bool {
	return r != nil && r.failed && r.attempt == attemptOf(desired)
}

// updateOf reports desired's update for List; ctr is what the runtime has for it.
// Called with e.mu held.
func (e *Engine) updateOf(desired Spec, ctr *criapi.Container) Update {
	r := e.rollouts[desired.Name]
	switch {
	case r.failedOn(desired):
		back, err := rollbackSpec(r.good, desired)
		if err != nil {
			return Update{State: UpdateFailed, Reason: fmt.Sprintf("%s; not rolled back: %v", r.reason, err)}
		}
		// Rolled back is what the runtime has, not what was decided. The current
		// hash alone does not tell: a secret may have changed since the container
		// was created, and be missing now.
		notYet := func(why string) Update {
			return Update{State: UpdateFailed, Reason: r.reason + "; not rolled back yet: " + why}
		}
		if !r.back {
			return notYet(cmp.Or(r.backErr, e.pullNote(back)))
		}
		if ctr == nil || ctr.Id != r.backID && ctr.Labels[labelSpecHash] != specHash(back) && ctr.Labels[labelSpecHash] != r.goodHash {
			return notYet(cmp.Or(r.lastErr, "its container is not there yet"))
		}
		up := Update{State: UpdateRolledBack, Reason: r.reason}
		ports, _ := ParsePorts(back.Ports) // validated
		if _, yielded := e.yieldPorts(desired, ports); len(yielded) > 0 {
			up.Reason += fmt.Sprintf("; without its ports %v, which other containers have now", yielded)
		}
		if r.lastErr != "" {
			up.Reason += "; the last healthy declaration has an error too: " + r.lastErr
		}
		return up
	case r != nil && r.notBegun && r.attempt == attemptOf(desired):
		return Update{State: UpdatePending, Reason: "not begun: " + cmp.Or(r.waitErr, e.pullNote(desired))}
	case r != nil && !r.failed && !r.deadline.IsZero():
		return Update{State: UpdatePending, Deadline: r.deadline}
	}
	return Update{}
}

// pullNote says where the pull of spec's image, which is not there, stands.
func (e *Engine) pullNote(spec Spec) string {
	switch pi := e.pullInfo(spec); pi.State {
	case PullStateFailed:
		return fmt.Sprintf("pull of %s failed: %s", spec.Image, pi.Error)
	case PullStatePulling:
		return "pulling " + spec.Image
	}
	return "the next converge goes on"
}

// rolloutReplacing starts the deadline of spec's attempt, whose container is about
// to replace what runs, unless it already counts.
func (e *Engine) rolloutReplacing(spec Spec) {
	r := e.rollouts[spec.Name]
	if r == nil || r.failed || r.attempt != attemptOf(spec) {
		return
	}
	if r.deadline.IsZero() || r.oldBackoff {
		r.oldBackoff = false
		r.deadline = e.now().Add(spec.updateDeadline())
		e.wakeAt(r.deadline)
	}
}

// rolloutStarted notes that container id of spec has just been started. From the
// attempt's first start the deadline counts anew: stopping the old container
// (stop_timeout) or waiting for the pod network may have used it up.
func (e *Engine) rolloutStarted(spec Spec, id string) {
	r := e.rollouts[spec.Name]
	if r == nil {
		return
	}
	now := e.now()
	r.runID, r.runSince = id, now
	if r.failed && r.attempt != attemptOf(spec) {
		e.setBackID(r, id)
	}
	if r.failed || r.attempt != attemptOf(spec) {
		return
	}
	if !r.started {
		r.started = true
		r.deadline = now.Add(spec.updateDeadline())
	}
	e.wakeAt(now.Add(healthyAfter))
}

// pruneRollouts forgets the containers no longer desired, and writes the record
// if anything in it changed. Called with e.mu held at the end of a converge.
func (e *Engine) pruneRollouts() {
	for name, r := range e.rollouts {
		if _, ok := e.desired[name]; !ok {
			e.rolloutsDirty = e.rolloutsDirty || r.good != nil || r.failed
			delete(e.rollouts, name)
		}
	}
	if e.rolloutsDirty && e.rolloutPath != "" {
		if err := e.saveRollouts(); err != nil {
			// Still dirty: the next converge writes it again.
			e.logger.Error("workload: rollout record write", "path", e.rolloutPath, "error", err)
			return
		}
	}
	e.rolloutsDirty = false
}

// The rollout record keeps, over an agent restart, each container's last healthy
// declaration and the attempts given up on: the runtime knows the spec hash of
// what it runs, not the spec, and a failed attempt pushed again must not run
// again. Like the restore record it holds secret values and is private to the
// agent's user. An attempt still pending is not in it: after a restart its deadline
// starts over, so time without an agent does not count against it.

// Version 1 was written by agents that ran every container unconfined and had no
// Spec.Seccomp; readRollouts takes it as that.
const rolloutRecordVersion = 2

type rolloutRecord struct {
	Version    int            `json:"version"`
	Containers []rolloutEntry `json:"containers"`
}

type rolloutEntry struct {
	Name string `json:"name"`
	Good *Spec  `json:"good,omitempty"`
	// GoodHash is the hash Good was healthy with (rollout.goodHash).
	GoodHash string         `json:"good_hash,omitempty"`
	GoodSeq  uint64         `json:"good_seq,omitempty"` // rollout.goodSeq
	Failed   *failedAttempt `json:"failed,omitempty"`
}

type failedAttempt struct {
	attemptID
	Reason string `json:"reason"`
	Back   bool   `json:"back,omitempty"`    // rollout.back
	BackID string `json:"back_id,omitempty"` // rollout.backID
}

// WithRolloutRecord keeps the rollout record at path (as WithRecord's). Without
// it the last healthy declarations are lost when the agent restarts. An
// unusable record is logged and treated as none.
func WithRolloutRecord(path string) Option {
	return func(e *Engine) {
		e.rolloutPath = path
		privfile.RemoveTemps(path)
		rollouts, err := readRollouts(path)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			e.logger.Warn("workload: rollout record not used; no update rolls back until a declaration has been healthy again", "error", err)
			return
		}
		e.rollouts = rollouts
		// Written again by the first converge: an earlier agent's record may hold
		// what readRollouts leaves out.
		e.rolloutsDirty = true
	}
}

func readRollouts(path string) (map[string]*rollout, error) {
	f, err := privfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields() // a newer agent's field may be a restriction
	var rec rolloutRecord
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("decode %s: data after the record", path)
	}
	if rec.Version != rolloutRecordVersion && rec.Version != 1 {
		return nil, fmt.Errorf("%s: version %d, want %d", path, rec.Version, rolloutRecordVersion)
	}
	out := map[string]*rollout{}
	for _, c := range rec.Containers {
		if c.Name == "" || out[c.Name] != nil || (c.Good != nil && (c.Good.Name != c.Name || c.GoodHash == "")) {
			return nil, fmt.Errorf("%s: entry %q has no name of its own or no hash", path, c.Name)
		}
		if rec.Version == 1 && c.Good != nil {
			c.Good.Unfiltered = true
		}
		if c.Good != nil {
			takeUnhashed(c.Good, Spec{}) // earlier agents recorded these too
		}
		r := &rollout{good: c.Good, goodHash: c.GoodHash, goodSeq: c.GoodSeq}
		if c.Failed != nil {
			r.attempt, r.failed, r.reason = c.Failed.attemptID, true, c.Failed.Reason
			r.back, r.backID = c.Failed.Back, c.Failed.BackID
		}
		out[c.Name] = r
	}
	return out, nil
}

func (e *Engine) saveRollouts() error {
	rec := rolloutRecord{Version: rolloutRecordVersion, Containers: []rolloutEntry{}}
	for _, name := range slices.Sorted(maps.Keys(e.rollouts)) {
		r := e.rollouts[name]
		c := rolloutEntry{Name: name, Good: r.good, GoodHash: r.goodHash, GoodSeq: r.goodSeq}
		if r.failed {
			c.Failed = &failedAttempt{attemptID: r.attempt, Reason: r.reason, Back: r.back, BackID: r.backID}
		}
		if c.Good != nil || c.Failed != nil {
			rec.Containers = append(rec.Containers, c)
		}
	}
	data, err := json.MarshalIndent(&rec, "", "  ")
	if err != nil {
		return err
	}
	return privfile.WriteDurable(e.rolloutPath, data, 0o600)
}
