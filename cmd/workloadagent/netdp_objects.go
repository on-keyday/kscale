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

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/ebpfobj"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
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
// agent cannot read, too (netdp.NewPinned), as the selected object would have. The load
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
}

// load runs the object at path, selected by the dp_object slot or (slot false) by another
// source, or the embedded one if the agent would drive none. It returns nil only if the
// object at path runs. Caller holds o.mu.
func (o *netdpObjects) load(path string, slot bool) error {
	err := o.dp.LoadObject(path)
	var own *ebpfobj.Error
	refused := errors.As(err, &own)
	if name, _ := o.dp.LoadedObject(); err == nil || name == path && !refused {
		o.standIn, o.refused, o.refusedSlot = false, "", false // it runs, perhaps not attached everywhere yet
		return err
	}
	if o.slotLoaded || o.current != "" {
		return err // a selected object runs on, and going back to it need not load it again
	}
	o.refused = objectName(path) + ": " + err.Error()
	o.refusedSlot = o.refusedSlot || slot
	if name, _ := o.dp.LoadedObject(); name != "" || !refused {
		return err
	}
	embErr := o.dp.LoadEmbedded()
	if name, _ := o.dp.LoadedObject(); name == "" {
		return errors.Join(err, fmt.Errorf("the embedded object: %w", embErr))
	}
	o.standIn = true
	o.logger.Error("netdp: the selected object cannot run; the embedded one stands in for it", "refused", o.refused, "error", embErr)
	return fmt.Errorf("%w (the object embedded in the agent runs instead)", err)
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
		st.RefusedObjects = []string{"netdp: " + o.refused}
	}
	return st
}

// standInStat reports the embedded object while it runs: dp_object reports only the sets
// that it loaded itself. nil otherwise.
func (o *netdpObjects) standInStat() *pbstat.Stats {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.standIn {
		return nil
	}
	return &pbstat.Stats{DpObject: &pbstat.DpObjectStat{LoadedObjects: &pbstat.StringList{Items: []string{o.loadedItem()}}}}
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
// neither, and must unload both when the slot is not declared any more. Not while the
// refused selection is a workload_netdp_object: the empty dp_object set that comes with
// every connect would fence the pods of a node that declares its object.
func (s netdpSlot) Adopted() bool {
	s.o.mu.Lock()
	defer s.o.mu.Unlock()
	if s.o.refused != "" && !s.o.refusedSlot {
		return false
	}
	return s.o.standIn || s.o.dp.Adopted()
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
func (s netdpSlot) Unload() error {
	o := s.o
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.dp.Unload(); err != nil {
		return err
	}
	o.slotLoaded, o.current, o.want = false, "", ""
	o.standIn, o.refused, o.refusedSlot = false, "", false
	return nil
}
