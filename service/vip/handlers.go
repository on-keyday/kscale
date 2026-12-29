// Package vip holds the hand-written business behind VipService — a declarative
// l4lb resource carved from dp_management's update_vip. Its desired-state Store
// is shared with the reconcile loop (M3): apply/delete mutate the desired VIP
// set and notify the loop, which pushes it to the l4lb dataplane nodes via
// DataplaneService.UpdateVip. Kept separate from the generated gate
// (service.VipGated).
package vip

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/on-keyday/kscale/desiredstate"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Store is the control-plane desired state: the desired VIP set, each carrying
// its icmp_echo flag (answer VIP-destined ICMP echo requests in the l4lb data
// plane) and its port_filter flag (the l4lb drops VIP-destined TCP/UDP to ports
// no declaration opens; reconcile.PortFilter). It notifies the reconcile loops
// on every change.
type Store struct {
	mu         sync.Mutex
	vips       map[string]bool // vip -> icmp_echo
	portFilter map[string]bool // vips with port_filter on (persisted apart: PortFilterPersist)
	notify     []func()
	gen        uint64          // desired-state generation, bumped under mu with every change
	deleted    map[string]bool // see Deleted
	order      []string        // the keys of vips, declared first to last
}

func NewStore() *Store {
	return &Store{vips: map[string]bool{}, portFilter: map[string]bool{}, deleted: map[string]bool{}}
}

// OnChange registers a reconcile trigger, invoked after any mutation. Several
// loops follow the VIP set (the UpdateVip push, the bgp_speaker push); register
// them all before the store changes.
func (s *Store) OnChange(f func()) { s.notify = append(s.notify, f) }

func (s *Store) changed() {
	for _, f := range s.notify {
		f()
	}
}

// Generation returns the desired-state generation. A reconcile push reads it BEFORE
// Desired(), so the set it sends includes every change up to it.
func (s *Store) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// Desired returns the current desired VIP set (sorted by VIP, for determinism)
// as the multi-field reconcile DTOs (vip + icmp_echo).
func (s *Store) Desired() []*pbaccess.ResourceVipActionGetResponseDTO {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.desiredLocked()
}

func (s *Store) desiredLocked() []*pbaccess.ResourceVipActionGetResponseDTO {
	names := make([]string, 0, len(s.vips))
	for v := range s.vips {
		names = append(names, v)
	}
	sort.Strings(names)
	out := make([]*pbaccess.ResourceVipActionGetResponseDTO, 0, len(names))
	for _, v := range names {
		out = append(out, &pbaccess.ResourceVipActionGetResponseDTO{Vip: v, IcmpEcho: s.vips[v], PortFilter: s.portFilter[v]})
	}
	return out
}

// DriftLister adapts the Store to reconcile.WatchDrift, whose Desired() []string
// is the flat set of desired VIP addresses — drift is a node reporting a VIP no
// node desires. icmp_echo is not observable in the reported set, so it is not
// part of drift.
type DriftLister struct{ Store *Store }

func (d DriftLister) Desired() []string {
	d.Store.mu.Lock()
	defer d.Store.mu.Unlock()
	out := make([]string, 0, len(d.Store.vips))
	for v := range d.Store.vips {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// flags reports the desired icmp_echo and port_filter for a VIP (false if
// absent).
func (s *Store) flags(vip string) (icmpEcho, portFilter bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vips[vip], s.portFilter[vip]
}

// Filtered reports whether a desired VIP has port_filter on.
func (s *Store) Filtered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.portFilter) > 0
}

// apply stores the VIP; the caller calls changed.
func (s *Store) apply(vip string, icmpEcho, portFilter bool) uint64 {
	s.mu.Lock()
	if _, ok := s.vips[vip]; !ok {
		s.order = append(s.order, vip)
	}
	s.vips[vip] = icmpEcho
	delete(s.deleted, vip)
	if portFilter {
		s.portFilter[vip] = true
	} else {
		delete(s.portFilter, vip)
	}
	s.gen = desiredstate.NextGeneration(s.gen)
	gen := s.gen
	s.mu.Unlock()
	return gen
}

// Deleted returns the VIPs that were deleted and not applied again (sorted; persisted
// by DeletedPersist), without those whose address a desired VIP has in another
// spelling. That a VIP is not in Desired does not say that it was deleted: the desired
// state may have been lost.
func (s *Store) Deleted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deletedLocked()
}

func (s *Store) deletedLocked() []string {
	desired := map[netip.Addr]bool{}
	for v := range s.vips {
		if a, err := netip.ParseAddr(v); err == nil {
			desired[a.Unmap()] = true
		}
	}
	var out []string
	for _, v := range slices.Sorted(maps.Keys(s.deleted)) {
		// One that is not an address was never on a node.
		if a, err := netip.ParseAddr(v); err == nil && !desired[a.Unmap()] {
			out = append(out, v)
		}
	}
	return out
}

// standby returns the desired VIPs that no node is given, each with the VIP that the
// nodes hold instead.
//
// A node (l4lb, net, workload, router) holds one VIP per address family. It is the one
// declared first: one that is added does not take the place of the one in use, and
// takes over when that is deleted. An IPv4 address in its IPv6 spelling (::ffff:a.b.c.d)
// has no part in it: the nodes do not agree on its family.
func (s *Store) standby() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.standbyLocked()
}

func (s *Store) standbyLocked() map[string]string {
	out := map[string]string{}
	held := map[bool]string{} // by whether it is IPv4
	for _, v := range s.order {
		a, err := netip.ParseAddr(v)
		if err != nil || a.Is4In6() {
			continue
		}
		first, ok := held[a.Is4()]
		if !ok {
			held[a.Is4()] = v
			continue
		}
		if b, _ := netip.ParseAddr(first); b != a { // else another spelling of it
			out[v] = first
		}
	}
	return out
}

// Assigned is the Store as the nodes are to see it: a VIP on standby is not desired
// there, and is taken off like a deleted one.
type Assigned struct{ Store *Store }

func (a Assigned) OnChange(f func())  { a.Store.OnChange(f) }
func (a Assigned) Generation() uint64 { return a.Store.Generation() }

// Sets returns the VIPs to give the nodes, and those to take off them (sorted): the
// Store's Deleted and the VIPs on standby. Both are of one moment: of two, a VIP deleted
// in between would go before the one that takes over is given.
func (a Assigned) Sets() (desired []*pbaccess.ResourceVipActionGetResponseDTO, deleted []string) {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	standby := s.standbyLocked()
	desired = slices.DeleteFunc(s.desiredLocked(), func(v *pbaccess.ResourceVipActionGetResponseDTO) bool { return standby[v.Vip] != "" })
	return desired, slices.Sorted(slices.Values(slices.AppendSeq(s.deletedLocked(), maps.Keys(standby))))
}

func (s *Store) delete(vip string) uint64 {
	s.mu.Lock()
	if _, ok := s.vips[vip]; ok {
		s.deleted[vip] = true
	}
	delete(s.vips, vip)
	s.order = slices.DeleteFunc(s.order, func(v string) bool { return v == vip })
	delete(s.portFilter, vip)
	s.gen = desiredstate.NextGeneration(s.gen)
	gen := s.gen
	s.mu.Unlock()
	s.changed()
	return gen
}

// Observer reports the observed/actual state behind a VIP: the nodes whose
// reported state includes it. Implemented over the stat cache (the dataplane
// reports its actual VIP set), it closes the reconcile loop — get/list show not
// just the desired VIP but where it is actually applied.
type Observer interface {
	AppliedNodes(vip string) []string
}

// Handlers is the VipService business over the shared Store. Observer is optional
// (nil → no status reflected).
type Handlers struct {
	pb.UnimplementedVipServiceServer
	Store    *Store
	Observer Observer
	// Withheld returns "<node>: <reason>" for the nodes a VIP is not sent to
	// (reconcile.Status.Withheld). Optional.
	Withheld func(vip string) []string
	// ConfirmPush, set by the control plane, returns the per-node reconcile push
	// errors of generation gen or later (nil if all good). Called right after the
	// change with its generation, so apply reports its failed push synchronously
	// instead of a silent OK. Optional.
	ConfirmPush func(gen uint64) error
	// CheckTable refuses port_filter when the l4lbs could not hold the
	// declared ports with it (l4route.PortTable). Asked by an apply that has it on.
	// Optional.
	CheckTable func() error
	// Lock, shared with the Services whose ports go into the same table, makes apply's
	// check and store one step against theirs. Optional.
	Lock *sync.Mutex
}

var _ pb.VipServiceServer = (*Handlers)(nil)

func (h *Handlers) appliedOn(vip string) []string {
	if h.Observer == nil {
		return nil
	}
	return h.Observer.AppliedNodes(vip)
}

// dnsWithheld returns why vip is on standby, "" if it is not.
func dnsWithheld(standby map[string]string, vip string) string {
	if standby[vip] == "" {
		return ""
	}
	return fmt.Sprintf("on standby: a node holds one VIP per address family, and %s was declared first", standby[vip])
}

func (h *Handlers) withheldFrom(vip string) []string {
	if h.Withheld == nil {
		return nil
	}
	return h.Withheld(vip)
}

// store checks and stores the VIP in one step.
func (h *Handlers) store(req *pbaccess.ResourceVipActionApplyArgsDTO) (gen uint64, err error) {
	if h.Lock != nil {
		h.Lock.Lock()
		defer h.Lock.Unlock()
	}
	if h.CheckTable != nil && req.PortFilter {
		if err := h.CheckTable(); err != nil {
			return 0, fmt.Errorf("vip %q: %w", req.Vip, err)
		}
	}
	return h.Store.apply(req.Vip, req.IcmpEcho, req.PortFilter), nil
}

func (h *Handlers) Apply(ctx context.Context, req *pbaccess.ResourceVipActionApplyArgsDTO) (*pbaccess.ResourceVipActionApplyResponseDTO, error) {
	gen, err := h.store(req)
	if err != nil {
		return nil, err
	}
	h.Store.changed() // without Lock: it pushes to every node
	resp := &pbaccess.ResourceVipActionApplyResponseDTO{Vip: req.Vip, IcmpEcho: req.IcmpEcho, PortFilter: req.PortFilter}
	if h.ConfirmPush != nil {
		err = h.ConfirmPush(gen)
	}
	if w := h.withheldFrom(req.Vip); len(w) > 0 {
		err = errors.Join(err, fmt.Errorf("vip %q stored, but withheld from %d node(s): %s", req.Vip, len(w), strings.Join(w, "; ")))
	}
	return resp, err
}

func (h *Handlers) Get(ctx context.Context, req *pbaccess.ResourceVipActionGetArgsDTO) (*pbaccess.ResourceVipActionGetResponseDTO, error) {
	echo, pf := h.Store.flags(req.Vip)
	return &pbaccess.ResourceVipActionGetResponseDTO{Vip: req.Vip, IcmpEcho: echo, PortFilter: pf, AppliedOn: h.appliedOn(req.Vip), DnsWithheld: dnsWithheld(h.Store.standby(), req.Vip), WithheldFrom: h.withheldFrom(req.Vip)}, nil
}

func (h *Handlers) List(ctx context.Context, _ *pbaccess.ResourceVipActionListArgsDTO) (*pbaccess.ResourceVipActionListResponseDTO, error) {
	desired, standby := h.Store.Desired(), h.Store.standby()
	items := make([]*pbaccess.ResourceVipActionGetResponseDTO, 0, len(desired))
	for _, d := range desired {
		items = append(items, &pbaccess.ResourceVipActionGetResponseDTO{Vip: d.Vip, IcmpEcho: d.IcmpEcho, PortFilter: d.PortFilter, AppliedOn: h.appliedOn(d.Vip), DnsWithheld: dnsWithheld(standby, d.Vip), WithheldFrom: h.withheldFrom(d.Vip)})
	}
	return &pbaccess.ResourceVipActionListResponseDTO{Items: items}, nil
}

func (h *Handlers) Delete(ctx context.Context, req *pbaccess.ResourceVipActionDeleteArgsDTO) (*pbaccess.ResourceVipActionDeleteResponseDTO, error) {
	before := h.Store.standby()
	gen := h.Store.delete(req.Vip)
	resp := &pbaccess.ResourceVipActionDeleteResponseDTO{Vip: req.Vip}
	// If one on standby took over, the nodes were given it just now: say if one refused.
	after := h.Store.standby()
	var errs []error
	for _, v := range slices.Sorted(maps.Keys(before)) {
		if before[v] != req.Vip || after[v] != "" || v == req.Vip {
			continue
		}
		if h.ConfirmPush != nil {
			if err := h.ConfirmPush(gen); err != nil {
				errs = append(errs, fmt.Errorf("vip %q deleted, but %q, which takes over, is not in place everywhere: %w", req.Vip, v, err))
			}
		}
		if w := h.withheldFrom(v); len(w) > 0 {
			errs = append(errs, fmt.Errorf("vip %q deleted, but %q, which takes over, is withheld from %d node(s): %s", req.Vip, v, len(w), strings.Join(w, "; ")))
		}
	}
	return resp, errors.Join(errs...)
}
