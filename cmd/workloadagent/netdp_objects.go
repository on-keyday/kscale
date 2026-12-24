package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/ebpfobj"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/workload/netdp"
)

// netdpLoader is the part of netdp.Datapath the object sources drive.
type netdpLoader interface {
	LoadObject(path string) error
	LoadEmbedded() error
	Unload() error
	// LoadedObject is the object the agent drives ("" = none).
	LoadedObject() (name, sum string)
	// Undriven: the pods run on what an earlier agent pinned and this one cannot read.
	Undriven() bool
	// UnknownMaps are those of the Undriven datapath that this agent does not know.
	UnknownMaps() []string
	// EndpointsKnown: this process was told the node's pods.
	EndpointsKnown() bool
	// Adopted: what runs was taken over from an earlier agent.
	Adopted() bool
}

// netdpObjects decides which object the datapath runs. Precedence, highest
// first: the dp_object slot "netdp", the deprecated workload_netdp_object, the
// --netdp-obj boot object. Each source replaces whatever runs when it arrives,
// except that while the dp_object slot is loaded workload_netdp_object is ignored
// (with a WARN): both declared for one node is the migration's middle step, and
// dp_object is the one that stays.
//
// workload_netdp_object names a file in the node's file store and loads it — at
// once if the file is there, else when node_file delivers it (the two reconciles
// are independent, so the selection can win the race). A file arriving under the
// currently loaded name reloads it, so the datapath can also be replaced by
// re-sending the same name with new content.
//
// When a selected object is refused for what it is (ebpfobj.Error: another layout than
// this binary's, a verifier refusal) and the agent drives no datapath, the
// object embedded in this binary stands in for it: without one no pod gets its network,
// until somebody replaces the agent or the object. It replaces a pinned datapath that this
// agent cannot read, too (netdp.NewPinned), as the selected object would have, but not
// before this process knows the node's pods, which it would cut off (endpointsSet). The load
// still fails, so the control plane records the error and the selection is tried again on
// its next push. With nothing selected nothing stands in: that is fenced, by declaration.
type netdpObjects struct {
	dp      netdpLoader
	fileDir string
	logger  *slog.Logger

	mu         sync.Mutex
	want       string // workload_netdp_object's selected name
	current    string // loaded workload_netdp_object name ("" when another source runs)
	slotLoaded bool   // the dp_object slot runs its set
	// refused is the selected object that did not load last, and why, while no selected
	// object runs ("" = none); refusedSlot: the dp_object slot had one refused.
	refused     string
	refusedSlot bool
	standIn     bool // the embedded object runs in place of the refused one
	// lost are the maps, unknown to this agent, of the datapath the stand-in replaced.
	lost []string
	// standInDue: the embedded object waits for the node's pods (endpointsSet).
	standInDue bool

	// The slot was found undeclared while an earlier agent's datapath runs: grace counts
	// the waits begun or ended for a workload_netdp_object (netdpSlot.Unload), stopGrace
	// ends the one that runs (nil: none), graceOver: one ran out.
	grace     int
	stopGrace func() bool
	graceOver bool
	afterFunc func(time.Duration, func()) (stop func() bool) // nil: time.AfterFunc
}

// legacyGrace is how long an undeclared slot keeps what an earlier agent left running, for
// a workload_netdp_object to be pushed. On connect that push comes before dp_object's, so
// it is missing only when it failed or when a dp_object changed during the connect. The
// pushes before it may wait for the container runtime, whose calls time out after 5 minutes.
// Waiting opens nothing: the datapath goes on enforcing what was declared last.
const legacyGrace = 10 * time.Minute

// load runs the object at path, selected by the dp_object slot or (slot false) by another
// source, or the embedded one if the agent would drive none. It returns nil only if the
// object at path runs. Caller holds o.mu.
func (o *netdpObjects) load(path string, slot bool) error {
	err := o.dp.LoadObject(path)
	var own *ebpfobj.Error
	refused := errors.As(err, &own)
	if name, _ := o.dp.LoadedObject(); err == nil || name == path && !refused {
		o.standIn, o.standInDue, o.lost, o.refused, o.refusedSlot = false, false, nil, "", false // it runs, perhaps not attached everywhere yet
		return err
	}
	if obj, readErr := ebpfobj.Read(path); readErr == nil {
		err = fmt.Errorf("%w (%s@sha256:%s)", err, objectName(path), obj.Sum()[:12]) // which content
	}
	if o.slotLoaded || o.current != "" {
		return err // a selected object runs on, and going back to it need not load it again
	}
	o.refused = objectName(path) + ": " + err.Error()
	o.refusedSlot = o.refusedSlot || slot
	if name, _ := o.dp.LoadedObject(); name != "" || !refused {
		if o.standIn {
			return o.standInError(err)
		}
		return err
	}
	return o.runEmbedded(err)
}

// runEmbedded has the embedded object stand in for one that was refused with err, and
// returns err with what came of it. Caller holds o.mu; the agent drives no datapath.
func (o *netdpObjects) runEmbedded(err error) error {
	if o.dp.Undriven() && !o.dp.EndpointsKnown() {
		o.standInDue = true
		return fmt.Errorf("%w (what an earlier agent pinned runs on until the node's containers are known; then the object embedded in the agent, if there is one, replaces it)", err)
	}
	lost := o.dp.UnknownMaps()
	embErr := o.dp.LoadEmbedded()
	if name, _ := o.dp.LoadedObject(); name == "" {
		return errors.Join(err, fmt.Errorf("the embedded object: %w", embErr))
	}
	o.standIn, o.lost = true, lost
	o.logger.Error("netdp: the selected object cannot run; the embedded one stands in for it", "refused", o.refused, "lost_maps", lost, "error", embErr)
	return o.standInError(err)
}

// standInError is what a push returns whose object was tried and did not load, while the
// embedded one stands in. Release tooling reads it in `node list`'s reconcile_errors: an
// error that ends with "(the object embedded in the agent runs instead)" is of a node that
// drives a datapath in spite of it, and that replaced none with a limit it does not know. Do
// not reword the ending, nor put anything after it. It does not say that the datapath is
// attached everywhere (that is in the agent's log), and an error from before the load, such
// as a file that could not be stored, lacks it.
func (o *netdpObjects) standInError(err error) error {
	return fmt.Errorf("%w (the object embedded in the agent runs instead%s)", err, o.lostNote())
}

// lostNote says what ended when the stand-in replaced a newer agent's datapath ("" = nothing
// that this agent can tell).
func (o *netdpObjects) lostNote() string {
	if len(o.lost) == 0 {
		return ""
	}
	return fmt.Sprintf("; it replaced a newer agent's datapath, and what that one enforced with %s is not enforced", strings.Join(o.lost, ", "))
}

// endpointsSet runs after the node's pods went into the datapath: an embedded object that
// waited for them replaces the pinned datapath now.
func (o *netdpObjects) endpointsSet() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.standInDue || !o.dp.EndpointsKnown() {
		return
	}
	o.standInDue = false
	if err := o.runEmbedded(errors.New(o.refused)); !o.standIn {
		var own *ebpfobj.Error
		o.standInDue = !errors.As(err, &own) && !errors.Is(err, netdp.ErrNoEmbeddedObject) // may work at the next sync
		o.logger.Error("netdp: no object stands in for the selected one", "error", err, "retried", o.standInDue)
	}
}

// objectName is the name the object at path was selected by: the dp_object store puts the
// start of the digest before it.
func objectName(path string) string {
	name := filepath.Base(path)
	if sum, rest, ok := strings.Cut(name, "-"); ok && len(sum) == 16 && strings.Trim(sum, "0123456789abcdef") == "" {
		return rest
	}
	return name
}

// loadedItem names what the agent drives as dp_object names a slot's object,
// "netdp/main=<file>@sha256:<12 hex>" ("" = nothing).
func (o *netdpObjects) loadedItem() string {
	name, sum := o.dp.LoadedObject()
	switch {
	case name == "":
		return ""
	case sum == "":
		return "netdp/" + netdpSlotRole + "=" + name // pinned:<dir>
	}
	return "netdp/" + netdpSlotRole + "=" + objectName(name) + "@sha256:" + sum[:12]
}

// localStatus is what the node's status file says (dataplane.LocalStatusReporter):
// Running once the agent drives a datapath. An agent that no object was selected for is
// Stopped without an error.
func (o *netdpObjects) localStatus() dataplane.LocalStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := dataplane.LocalStatus{AppStatus: consts.AppStatusStopped.String()}
	if item := o.loadedItem(); item != "" {
		st.AppStatus = consts.AppStatusRunning.String()
		st.LoadedObjects = []string{item}
	} else {
		st.Error = o.refused
		if o.dp.Undriven() {
			st.Degraded = "the pods run on the datapath of an earlier agent, which this one cannot drive: no new pod gets its network"
		}
	}
	if o.refused != "" {
		st.RefusedObjects = []string{"netdp: " + o.refused + o.lostNote()}
	}
	return st
}

// loadedStat reports what the agent drives unless dp_object loaded it: dp_object reports
// the sets that it loaded itself. nil if there is nothing to add.
func (o *netdpObjects) loadedStat() *pbstat.Stats {
	o.mu.Lock()
	defer o.mu.Unlock()
	item := o.loadedItem()
	if o.slotLoaded || item == "" {
		return nil
	}
	return &pbstat.Stats{DpObject: &pbstat.DpObjectStat{LoadedObjects: &pbstat.StringList{Items: []string{item}}}}
}

// boot loads the --netdp-obj object, before the agent connects: the lowest
// precedence, replaced by whichever control-plane source arrives.
func (o *netdpObjects) boot(path string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dp.LoadObject(path) // no stand-in: the caller exits
}

func (o *netdpObjects) set(name string) error {
	if name == "" {
		return nil // nothing selected: keep whatever runs
	}
	// A bare file-store name only: the path is joined under fileDir and must not
	// climb out of it.
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return fmt.Errorf("netdp object %q: want a file name in the node file store", name)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.want = name
	if o.slotLoaded {
		o.logger.Warn("netdp: workload_netdp_object ignored: dp_object declares slot netdp for this node (workload_netdp_object is deprecated; delete it)", "object", name)
		return nil
	}
	if name == o.current {
		return nil
	}
	path := filepath.Join(o.fileDir, name)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		o.logger.Info("netdp: object selected; waiting for the file", "object", name)
		return nil
	}
	return o.loadLocked(name)
}

func (o *netdpObjects) fileReceived(name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if name != o.want || o.slotLoaded {
		return
	}
	if err := o.loadLocked(name); err != nil {
		o.logger.Error("netdp: load on file arrival", "object", name, "error", err)
		// The datapath does not run the file's content, and an unchanged file is not
		// sent again: the next push of the selection (on every connect) must try it.
		o.current = ""
	}
}

func (o *netdpObjects) loadLocked(name string) error {
	if err := o.load(filepath.Join(o.fileDir, name), false); err != nil {
		return err
	}
	o.current = name
	return nil
}

// Adopted reports whether the datapath runs what a pinned earlier run left, or the
// embedded object in place of the slot's (dataplane.AdoptedSlot): dp_object loaded
// neither, and unloads both when the slot is not declared, unless Unload keeps them. One
// in place of a workload_netdp_object is not the slot's: a recorded dp_object replaces it.
func (s netdpSlot) Adopted() bool {
	s.o.mu.Lock()
	defer s.o.mu.Unlock()
	return s.o.standIn && s.o.refusedSlot || s.o.dp.Adopted()
}

// netdpSlotRole is the one role a dp_object set for slot "netdp" has.
const netdpSlotRole = "main"

// netdpSlot is the dp_object slot "netdp" (dataplane.ObjectSlot).
type netdpSlot struct{ o *netdpObjects }

// Load runs the set's "main" object. On failure the datapath keeps what it ran
// (LoadObject swaps only once the new object is ready), or, if the agent drove none, runs
// the embedded object (netdpObjects).
func (s netdpSlot) Load(files map[string]string) error {
	path, ok := files[netdpSlotRole]
	if !ok || len(files) != 1 {
		roles := make([]string, 0, len(files))
		for r := range files {
			roles = append(roles, r)
		}
		sort.Strings(roles)
		return fmt.Errorf("slot netdp takes exactly one file, role %q; got roles %q", netdpSlotRole, roles)
	}
	o := s.o
	o.mu.Lock()
	defer o.mu.Unlock()
	o.endGrace()
	if err := o.load(path, true); err != nil {
		return err
	}
	o.slotLoaded, o.current = true, ""
	if o.want != "" {
		o.logger.Warn("netdp: dp_object slot netdp replaces workload_netdp_object (deprecated; delete it)", "ignored", o.want)
	}
	return nil
}

// Unload runs when no dp_object declares slot netdp for this node any more. It
// fences the pods instead of detaching: netdp also holds the pods' egress
// default-deny, and a detached datapath would let pods reach the node and the
// LAN (see netdp.Datapath.Unload). A workload_netdp_object still declared for
// the node loads again on its next push (the CP re-sends it on change and on
// connect), not from the name remembered here: that name may have been deleted
// while dp_object was in force, and the agent is not told of deletions. So the
// node stays fenced until that push — also when, on a reconnect, the push came
// just before the SyncObjects that unloads the slot (then until the next change
// or reconnect). Fenced is the safe side; migration deletes the
// workload_netdp_object, not the dp_object.
//
// What this process did not load for the slot may be a workload_netdp_object's, which the
// dp_object set does not mention: once one was pushed, what runs is kept
// (dataplane.ErrKept; not if a dp_object was refused since: its withdrawal fences), and an
// earlier agent's datapath is kept for legacyGrace, in case the push is still to come.
// Without it the pods are fenced then: undeclared.
func (s netdpSlot) Unload() error {
	o := s.o
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.slotLoaded && !o.refusedSlot {
		if o.want != "" {
			return dataplane.ErrKept
		}
		if o.dp.Adopted() && !o.graceOver {
			o.beginGrace()
			return dataplane.ErrKept
		}
	}
	return o.unload()
}

// unload fences the pods and forgets every selection. Caller holds o.mu.
func (o *netdpObjects) unload() error {
	if err := o.dp.Unload(); err != nil {
		return err
	}
	o.endGrace()
	o.slotLoaded, o.current, o.want = false, "", ""
	o.standIn, o.standInDue, o.lost, o.refused, o.refusedSlot = false, false, nil, "", false
	return nil
}

// beginGrace fences the pods in legacyGrace unless an object is selected by then. Caller
// holds o.mu.
func (o *netdpObjects) beginGrace() {
	if o.stopGrace != nil {
		return
	}
	after := o.afterFunc
	if after == nil {
		after = func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }
	}
	o.grace++
	n := o.grace
	o.logger.Warn("netdp: no dp_object declares slot netdp; the pods are fenced unless a workload_netdp_object arrives", "within", legacyGrace)
	o.stopGrace = after(legacyGrace, func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if n != o.grace {
			return // ended
		}
		o.endGrace()
		if o.want != "" || !o.dp.Adopted() {
			return
		}
		o.graceOver = true // should this fail, the next sync does it
		if err := o.unload(); err != nil {
			o.logger.Error("netdp: unload what an earlier agent left", "error", err)
		}
	})
}

// endGrace ends the wait, if one runs. Caller holds o.mu.
func (o *netdpObjects) endGrace() {
	if o.stopGrace != nil {
		o.stopGrace()
		o.stopGrace = nil
		o.grace++
	}
}
