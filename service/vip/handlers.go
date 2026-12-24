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

func (s *Store) delete(vip string) uint64 {
	s.mu.Lock()
	if _, ok := s.vips[vip]; ok {
		s.deleted[vip] = true
	}
	delete(s.vips, vip)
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
	// DnsWithheld returns why the dns nodes are told not to answer with a VIP, "" if
	// they are not (reconcile.VipHealth). Optional.
	DnsWithheld func(vip string) string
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

func (h *Handlers) dnsWithheld(vip string) string {
	if h.DnsWithheld == nil {
		return ""
	}
	return h.DnsWithheld(vip)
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
	return &pbaccess.ResourceVipActionGetResponseDTO{Vip: req.Vip, IcmpEcho: echo, PortFilter: pf, AppliedOn: h.appliedOn(req.Vip), DnsWithheld: h.dnsWithheld(req.Vip), WithheldFrom: h.withheldFrom(req.Vip)}, nil
}

func (h *Handlers) List(ctx context.Context, _ *pbaccess.ResourceVipActionListArgsDTO) (*pbaccess.ResourceVipActionListResponseDTO, error) {
	desired := h.Store.Desired()
	items := make([]*pbaccess.ResourceVipActionGetResponseDTO, 0, len(desired))
	for _, d := range desired {
		items = append(items, &pbaccess.ResourceVipActionGetResponseDTO{Vip: d.Vip, IcmpEcho: d.IcmpEcho, PortFilter: d.PortFilter, AppliedOn: h.appliedOn(d.Vip), DnsWithheld: h.dnsWithheld(d.Vip), WithheldFrom: h.withheldFrom(d.Vip)})
	}
	return &pbaccess.ResourceVipActionListResponseDTO{Items: items}, nil
}

func (h *Handlers) Delete(ctx context.Context, req *pbaccess.ResourceVipActionDeleteArgsDTO) (*pbaccess.ResourceVipActionDeleteResponseDTO, error) {
	h.Store.delete(req.Vip)
	return &pbaccess.ResourceVipActionDeleteResponseDTO{Vip: req.Vip}, nil
}
