// runstate.go — the hand-written desired-run surface of the generated
// expected_node store. desired_run/run_generation are readonly schema fields
// (excluded from apply, preserved across inventory re-applies); the ONLY writer
// is SetDesiredRun, called by dataplane_node start/stop — which are sugar over
// this desired state, converged by reconcile/node_run.go.
// drained_at is the same kind of field; its only writer is SetDrained, called by
// dataplane_node drain/undrain (reconcile/node_drain.go acts on it).
package expectednode

import (
	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// SetDesiredRun records the declared run-state ("running"/"stopped") for each
// node in nodes (CommonName -> dp_type), creating the inventory entry when
// absent (dp_type is only used then — an existing entry keeps its declared
// type). Every call bumps run_generation even when desired_run is unchanged:
// the bump is the operator's explicit "try again" signal, clearing a reconcile
// hold. One notify() fires for the whole batch.
func (h *Handlers) SetDesiredRun(nodes map[string]string, run string) {
	if len(nodes) == 0 {
		return
	}
	h.mu.Lock()
	for cn, dpType := range nodes {
		obj := &pbaccess.ResourceExpectedNodeActionGetResponseDTO{
			CommonName: cn,
			DpType:     dpType,
		}
		if prev := h.store[cn]; prev != nil {
			// Copy-on-write: readers (Get/List/Desired) hold pointers into the
			// store, so the existing DTO is never mutated in place.
			*obj = *prev
		}
		obj.DesiredRun = run
		obj.RunGeneration++
		// A changed object gets a new revision, so a write conditional on the one
		// read before this change conflicts.
		obj.Revision = h.nextRevisionLocked()
		h.store[cn] = obj
	}
	h.gen = desiredstate.NextGeneration(h.gen)
	h.mu.Unlock()
	h.notify()
}

// SetDrained records that each node in nodes (CommonName -> dp_type) is in
// maintenance since at, or with at "" that it no longer is. A node already in
// maintenance keeps its time. A node without an entry (connected, not declared)
// gets one for the maintenance, and loses it at the end: it would otherwise be
// reported as missing once it is gone for good. The entry stays if anything else
// wrote it meanwhile (it has another revision then): it is declared now. One
// notify() fires for the whole batch, also when nothing changed.
func (h *Handlers) SetDrained(nodes map[string]string, at string) {
	h.mu.Lock()
	changed := false
	for cn, dpType := range nodes {
		prev := h.store[cn]
		was := prev != nil && prev.DrainedAt != ""
		if was == (at != "") {
			continue
		}
		changed = true
		if at == "" && prev.DrainEntryRevision != 0 && prev.DrainEntryRevision == prev.Revision {
			delete(h.store, cn)
			continue
		}
		obj := &pbaccess.ResourceExpectedNodeActionGetResponseDTO{CommonName: cn, DpType: dpType}
		if prev != nil {
			*obj = *prev // copy-on-write, as in SetDesiredRun
		}
		obj.DrainedAt = at
		obj.Revision = h.nextRevisionLocked()
		obj.DrainEntryRevision = 0
		if prev == nil {
			obj.DrainEntryRevision = obj.Revision
		}
		h.store[cn] = obj
	}
	if changed {
		h.gen = desiredstate.NextGeneration(h.gen)
	}
	h.mu.Unlock()
	h.notify()
}

// markDeclared records that apply wrote cn's entry. The revision stays: apply has just
// given its caller that one.
func (h *Handlers) markDeclared(cn string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if prev := h.store[cn]; prev != nil && !prev.Declared {
		obj := *prev // copy-on-write, as in SetDesiredRun
		obj.Declared = true
		h.store[cn] = &obj
	}
}

// Reserved returns what of a node's memory and CPU is declared as not for
// containers; 0 for a node that is not declared.
func (h *Handlers) Reserved(cn string) (memoryBytes, cpuMillicores uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.store[cn]; e != nil {
		return e.MemoryReservedBytes, uint64(e.CpuReservedMillicores)
	}
	return 0, 0
}
