package vip

import (
	"encoding/json"
	"maps"
	"slices"
	"sort"

	"github.com/on-keyday/kscale/desiredstate"
)

// Snapshot/Restore persist the desired VIP set (desiredstate.Store) as a
// map vip -> icmp_echo. Restore also accepts the legacy []string form (VIPs
// with no icmp_echo, defaulting false) so older snapshots still load.
func (s *Store) Snapshot() (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Copy under lock; json.Marshal of a map is key-sorted, so deterministic.
	out := make(map[string]bool, len(s.vips))
	for v, echo := range s.vips {
		out[v] = echo
	}
	return json.Marshal(out)
}

func (s *Store) Restore(raw json.RawMessage) error {
	m := map[string]bool{}
	if err := json.Unmarshal(raw, &m); err != nil {
		// Legacy format: a bare []string of VIPs (icmp_echo defaults false).
		var legacy []string
		if lerr := json.Unmarshal(raw, &legacy); lerr != nil {
			return err // report the map error, the expected current form
		}
		m = make(map[string]bool, len(legacy))
		for _, v := range legacy {
			m[v] = false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vips = m
	// Without an OrderPersist entry: an older control plane sent the nodes every VIP in
	// the order of their names, and they hold the last one.
	s.order = slices.Sorted(maps.Keys(m))
	slices.Reverse(s.order)
	s.gen = desiredstate.NextGeneration(s.gen)
	return nil
}

// PortFilterPersist persists the VIPs with port_filter on as their own
// desired-state entry (a sorted []string), so the "vip" entry keeps the form an
// older control plane restores. Register it after the Store: Restore keeps
// port_filter only for the VIPs the Store restored.
//
// An older control plane does not know the entry. One that keeps what it does not
// know (desiredstate) writes it back unchanged, so after the upgrade back
// port_filter is on again for the VIPs that are still there (a VIP deleted under
// the older control plane loses it; a VIP deleted and applied again under it gets
// it back). One built before that drops the entry on its first save: port_filter
// is off after the upgrade back. The l4lbs are a different matter: an older
// control plane never pushes SetPortFilter, so an l4lb keeps the last filter it
// was sent (ports opened later through the older control plane stay dropped
// there) until it restarts. Turn port_filter off before rolling the control plane
// back.
type PortFilterPersist struct{ Store *Store }

func (p PortFilterPersist) Snapshot() (json.RawMessage, error) {
	p.Store.mu.Lock()
	out := make([]string, 0, len(p.Store.portFilter))
	for v := range p.Store.portFilter {
		out = append(out, v)
	}
	p.Store.mu.Unlock()
	sort.Strings(out)
	return json.Marshal(out)
}

func (p PortFilterPersist) Restore(raw json.RawMessage) error {
	var vips []string
	if err := json.Unmarshal(raw, &vips); err != nil {
		return err
	}
	p.Store.mu.Lock()
	defer p.Store.mu.Unlock()
	m := make(map[string]bool, len(vips))
	for _, v := range vips {
		if _, ok := p.Store.vips[v]; ok {
			m[v] = true
		}
	}
	p.Store.portFilter = m
	p.Store.gen = desiredstate.NextGeneration(p.Store.gen)
	return nil
}

// DeletedPersist persists the deleted VIPs as their own desired-state entry (a sorted
// []string), so that a node that was away learns of a deletion also after the control
// plane restarted. Register it after the Store: Restore leaves out the VIPs the Store
// has, applied again by an older control plane that did not know this entry. Nothing
// says that every node has heard of a deletion, so an entry stays until its VIP is
// applied again.
type DeletedPersist struct{ Store *Store }

func (p DeletedPersist) Snapshot() (json.RawMessage, error) {
	p.Store.mu.Lock()
	out := slices.AppendSeq([]string{}, maps.Keys(p.Store.deleted))
	p.Store.mu.Unlock()
	slices.Sort(out)
	return json.Marshal(out)
}

func (p DeletedPersist) Restore(raw json.RawMessage) error {
	var vips []string
	if err := json.Unmarshal(raw, &vips); err != nil {
		return err
	}
	p.Store.mu.Lock()
	defer p.Store.mu.Unlock()
	m := make(map[string]bool, len(vips))
	for _, v := range vips {
		if _, ok := p.Store.vips[v]; !ok {
			m[v] = true
		}
	}
	p.Store.deleted = m
	p.Store.gen = desiredstate.NextGeneration(p.Store.gen)
	return nil
}

// OrderPersist persists the order in which the VIPs were declared as its own
// desired-state entry (a []string), so that the nodes keep the VIP they hold when the
// control plane restarts (standby). Register it after the Store: the VIPs that the entry
// does not name, applied by an older control plane, come after those that it does.
type OrderPersist struct{ Store *Store }

func (p OrderPersist) Snapshot() (json.RawMessage, error) {
	p.Store.mu.Lock()
	defer p.Store.mu.Unlock()
	return json.Marshal(append([]string{}, p.Store.order...))
}

func (p OrderPersist) Restore(raw json.RawMessage) error {
	var vips []string
	if err := json.Unmarshal(raw, &vips); err != nil {
		return err
	}
	p.Store.mu.Lock()
	defer p.Store.mu.Unlock()
	order := make([]string, 0, len(p.Store.order))
	for _, v := range slices.Concat(vips, p.Store.order) {
		if _, ok := p.Store.vips[v]; ok && !slices.Contains(order, v) {
			order = append(order, v)
		}
	}
	p.Store.order = order
	p.Store.gen = desiredstate.NextGeneration(p.Store.gen)
	return nil
}
