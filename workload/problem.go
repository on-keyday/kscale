package workload

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Problem is one part of a declaration that the node does not have in force, and
// why. Status.Problems lists only those: a part that is as declared has none.
// What has a state of its own to report is not repeated here: a pending pull
// (PullInfo), the limits (LimitsError), a container that ran and exited (Exit,
// RestartAt), an update with a deadline (Update).
//
// A new kind of failure is a new Area or Reason here; neither the wire nor
// container diff changes for it.
type Problem struct {
	Area    string // which part: the Area constants
	Reason  string // for programs: the Reason constants
	Message string // for people: one line, without secret values (hideValues)
	// Since is when the area was first seen failing, Failures how many checks in
	// a row have found it failing since. A change of Reason restarts neither.
	// AreaDisk keeps no history: when the use was measured, and 1.
	Since    time.Time
	Failures int
}

// Problem.Area values, in the order List reports them.
const (
	AreaContainer  = "Container"  // the declared container itself: created and started
	AreaPodNetwork = "PodNetwork" // its place in the node's datapath (WithNetworkGate)
	AreaLocalPorts = "LocalPorts" // local_ports (ReportLocalPorts)
	AreaDisk       = "Disk"       // disk_limit_bytes (diskProblem, which List adds last)
)

var areaOrder = []string{AreaContainer, AreaPodNetwork, AreaLocalPorts}

// Problem.Reason values.
const (
	// AreaContainer: the step of ensure that failed.
	ReasonSpecInvalid           = "SpecInvalid"
	ReasonStatusFailed          = "StatusFailed" // the runtime did not say how the last run ended
	ReasonImageStatusFailed     = "ImageStatusFailed"
	ReasonVolumeFailed          = "VolumeFailed"
	ReasonEnvFileFailed         = "EnvFileFailed"
	ReasonSecretMissing         = "SecretMissing"
	ReasonPullSecretInvalid     = "PullSecretInvalid"     // no login for the image's registry in it
	ReasonRuntimeHandlerFailed  = "RuntimeHandlerFailed"  // the node has no handler of the declared name
	ReasonApparmorProfileFailed = "ApparmorProfileFailed" // the node does not have the declared profile
	ReasonUserNamespaceFailed   = "UserNamespaceFailed"
	ReasonLogDirFailed          = "LogDirFailed"
	ReasonSecretFileFailed      = "SecretFileFailed"
	ReasonIdentityMissing       = "IdentityMissing"
	ReasonHostsFileFailed       = "HostsFileFailed"
	ReasonRemoveFailed          = "RemoveFailed" // the old container or sandbox, or one no longer declared
	ReasonSandboxFailed         = "SandboxFailed"
	ReasonCreateFailed          = "CreateFailed"
	ReasonStartFailed           = "StartFailed"
	ReasonStopFailed            = "StopFailed"     // disk_limit_action
	ReasonConvergeFailed        = "ConvergeFailed" // any other step

	// AreaPodNetwork.
	ReasonNotInDatapath = "NotInDatapath"

	// AreaLocalPorts.
	ReasonNoPodIP         = "NoPodIP" // noted by Endpoints, which leaves the pod out
	ReasonPodNotFenced    = "PodNotFenced"
	ReasonHostRouteFailed = "HostRouteFailed"
	ReasonHostPortTaken   = "HostPortTaken" // by another container's local_ports
	ReasonListenFailed    = "ListenFailed"

	// AreaDisk.
	ReasonQuotaExceeded  = "QuotaExceeded"  // more than disk_limit_bytes
	ReasonStoppedForDisk = "StoppedForDisk" // it does not run because of that (diskhold.go)
	ReasonDiskUseUnknown = "DiskUseUnknown" // it could not be measured, or not all of it
)

// maxProblemMessage caps Problem.Message, in bytes.
const maxProblemMessage = 1024

// problem is a Problem as the engine keeps it. hash is the spec hash that was
// being run when it was found (AreaContainer only).
type problem struct {
	Problem
	hash string
}

// stepError is an error of ensure with the step it failed in (a Reason).
type stepError struct {
	reason string
	err    error
}

func (s *stepError) Error() string { return s.err.Error() }
func (s *stepError) Unwrap() error { return s.err }

func failedStep(reason string, err error) error { return &stepError{reason: reason, err: err} }

// reasonLimits marks a failure to sync the limits: Status.LimitsError reports it,
// so it makes no Problem.
const reasonLimits = "LimitsFailed"

// noteProblem records that area of name is not in force. Called with e.mu held.
func (e *Engine) noteProblem(name, area, reason, message, hash string) {
	p := e.problems[name][area]
	if p == nil {
		p = &problem{Problem: Problem{Area: area, Since: e.now()}}
		if e.problems[name] == nil {
			e.problems[name] = map[string]*problem{}
		}
		e.problems[name][area] = p
	}
	p.Reason, p.Message, p.hash = reason, oneLine(message), hash
	p.Failures++
}

// clearProblem forgets area's problem of name. Called with e.mu held.
func (e *Engine) clearProblem(name, area string) {
	delete(e.problems[name], area)
	if len(e.problems[name]) == 0 {
		delete(e.problems, name)
	}
}

// noteEnsure records what ensure returned for run, the spec it ran. Called with
// e.mu held.
func (e *Engine) noteEnsure(run Spec, err error) {
	p := e.problems[run.Name][AreaContainer]
	notStarted := p != nil && p.Reason == ReasonStartFailed && p.hash == specHash(run)
	if err != nil {
		// In a join, the step that failed comes before the limits.
		step := &stepError{reason: ReasonConvergeFailed, err: err}
		errors.As(err, &step)
		if step.reason == ReasonStatusFailed && notStarted {
			return // it says less than why the start failed
		}
		if step.reason != reasonLimits {
			e.noteProblem(run.Name, AreaContainer, step.reason, step.Error(), specHash(run))
			return
		}
	}
	// No failed step is not yet a container that runs: after a failed start, ensure
	// leaves it to its restart policy or its backoff, or holds the next one for
	// the pod network. Until the same spec has started (noteStarted), why it did
	// not is still the answer.
	if p != nil && !notStarted {
		e.clearProblem(run.Name, AreaContainer)
	}
}

// pruneProblems forgets the names not in keep. Called with e.mu held.
func (e *Engine) pruneProblems(keep map[string]bool) {
	for name := range e.problems {
		if !keep[name] {
			delete(e.problems, name)
		}
	}
}

// problemsOf is name's problems for List. running and created are the state of its
// container, both false if there is none: only then is its place in the datapath
// expected. Called with e.mu held.
func (e *Engine) problemsOf(name string, created, running bool) []Problem {
	var out []Problem
	for _, area := range areaOrder {
		p := e.problems[name][area]
		if p == nil || area == AreaPodNetwork && !created && !running {
			continue
		}
		out = append(out, p.Problem)
	}
	return out
}

// ReportLocalPorts replaces what is known about the containers' local_ports:
// failing has, by container name, the Reason and Message of each one with a port
// that is not published. The owner publishes them, so it reports after every try.
// It is not asked about a pod that Endpoints left out: ReasonNoPodIP stays.
func (e *Engine) ReportLocalPorts(failing map[string]Problem) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for name := range e.problems {
		p := e.problems[name][AreaLocalPorts]
		if _, ok := failing[name]; !ok && p != nil && p.Reason != ReasonNoPodIP {
			e.clearProblem(name, AreaLocalPorts)
		}
	}
	for name, p := range failing {
		if _, ok := e.desired[name]; ok {
			e.noteProblem(name, AreaLocalPorts, p.Reason, p.Message, "")
		}
	}
}

// oneLine makes s fit for one line of container diff.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	if len(s) <= maxProblemMessage {
		return s
	}
	cut := maxProblemMessage
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// minHiddenValue is the shortest value hideValues looks for: replacing a shorter
// one would garble ordinary words, and show the value by where that happens.
const minHiddenValue = 4

// hiddenError is an error whose text had secret values in it.
type hiddenError struct {
	msg string
	err error
}

func (h *hiddenError) Error() string { return h.msg }
func (h *hiddenError) Unwrap() error { return h.err }

// hideValues is err with every one of values taken out of its text, plain or as
// %q writes it. The runtime is given the values of env_files and secret_env, and
// what it puts into its errors is its own choice; those errors are logged and
// reach the control plane, where the monitor role reads them.
func hideValues(err error, values []string) error {
	values = slices.Clone(values)
	// Longest first: a value may be part of another.
	slices.SortFunc(values, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	msg := err.Error()
	for _, v := range values {
		if len(v) < minHiddenValue {
			continue
		}
		quoted := strconv.Quote(v)
		msg = strings.ReplaceAll(msg, v, "[hidden]")
		msg = strings.ReplaceAll(msg, quoted[1:len(quoted)-1], "[hidden]")
	}
	if msg == err.Error() {
		return err
	}
	return &hiddenError{msg: msg, err: err}
}

// secretValues are the values the node put into spec's container, for hideValues.
// The env files are read again: a value replaced since the container was created is
// not known.
func (e *Engine) secretValues(spec Spec) []string {
	var out []string
	for _, s := range spec.Secrets {
		out = append(out, s.Value)
	}
	refs, _ := ParseEnvFiles(spec.EnvFiles) // validated
	for _, r := range refs {
		if kv, err := e.readEnvFiles([]EnvFile{r}); err == nil {
			out = append(out, kv[0].Value)
		}
	}
	return out
}
