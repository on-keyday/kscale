package l4route

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"strings"

	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// MaxSources is the most allow_sources and deny_sources entries all routes may have
// together: the l4lb's l4lbdrv.MaxSourcePolicyPrefixes, past which it refuses the
// whole set.
const MaxSources = 2048

// Policy is who may send to a route's port: nobody in Deny, and only those in Allow
// unless it is empty.
type Policy struct {
	Allow, Deny []netip.Prefix
}

// Empty reports whether the policy lets every source in.
func (p Policy) Empty() bool { return len(p.Allow) == 0 && len(p.Deny) == 0 }

// ParsePolicy reads a declaration's allow_sources and deny_sources: addresses or
// CIDRs, IPv4 or IPv6. The prefixes are canonical: masked, and an IPv4-mapped IPv6
// prefix written as IPv4. (A declaration keeps what was written.) An empty entry is an
// error, not skipped like an empty node. That does not catch a blank cli argument
// (--allow_sources ""), which is an empty list to the cli and clears the field.
func ParsePolicy(allow, deny []string) (Policy, error) {
	a, err := parseSources("allow_sources", allow)
	if err != nil {
		return Policy{}, err
	}
	d, err := parseSources("deny_sources", deny)
	if err != nil {
		return Policy{}, err
	}
	return Policy{Allow: a, Deny: d}, nil
}

func parseSources(field string, in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, s := range in {
		p, err := parseSource(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s %q: %w", field, s, err)
		}
		if seen[p] {
			return nil, fmt.Errorf("%s %q: %s listed twice", field, s, p)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

func parseSource(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("want an address or a CIDR: %w", err)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("want an address or a CIDR")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// Strings is prefixes as the wire has them.
func Strings(prefixes []netip.Prefix) []string {
	var out []string
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

// CoveredNotes is the diff lines about allowed sources that never get in because a
// denied one covers them, each starting with prefix.
func (p Policy) CoveredNotes(prefix string) []string {
	var out []string
	for _, a := range p.Allow {
		for _, d := range p.Deny {
			if d.Bits() <= a.Bits() && d.Contains(a.Addr()) {
				out = append(out, fmt.Sprintf("%s: allowed source %s is denied by %s", prefix, a, d))
				break
			}
		}
	}
	return out
}

func filtered(it *pbaccess.ResourceL4RouteActionGetResponseDTO) bool {
	return len(it.AllowSources)+len(it.DenySources) > 0
}

// OpenPersist and FilteredPersist persist the store as two desired-state entries: the
// routes that every source may use, and those with allow_sources or deny_sources. A
// control plane from before the policies ignores the two fields: from one entry it
// would restore the routes and open them to everybody. The second entry it does not
// know, so it keeps it (desiredstate) without routing its ports, and the upgrade back
// finds it again. Register FilteredPersist after OpenPersist.
type OpenPersist struct{ *Handlers }

// Snapshot is the routes without a policy, in the generated store's form.
func (p OpenPersist) Snapshot() (json.RawMessage, error) { return p.snapshot(false) }

// FilteredPersist: see OpenPersist.
type FilteredPersist struct{ *Handlers }

// Snapshot is the routes with a policy, in the generated store's form.
func (p FilteredPersist) Snapshot() (json.RawMessage, error) { return p.snapshot(true) }

func (h *Handlers) snapshot(withPolicy bool) (json.RawMessage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]*pbaccess.ResourceL4RouteActionGetResponseDTO{}
	for name, it := range h.store {
		if filtered(it) == withPolicy {
			out[name] = it
		}
	}
	return json.Marshal(out)
}

var _ desiredstate.Pruner = FilteredPersist{}

// Prune returns raw without the routes whose name or port a route that OpenPersist
// restored has, and logs them: that one was declared later, under an older control plane
// that did not list these. They leave the file too (desiredstate.Pruner): kept there,
// they would be back once the later route is deleted.
func (p FilteredPersist) Prune(raw json.RawMessage) (json.RawMessage, error) {
	var add map[string]*pbaccess.ResourceL4RouteActionGetResponseDTO
	if err := json.Unmarshal(raw, &add); err != nil {
		return nil, err
	}
	var kept map[string]json.RawMessage // with the fields a newer control plane added
	if err := json.Unmarshal(raw, &kept); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ports := map[string]bool{}
	for _, it := range p.store {
		ports[portKey(it.Port)] = true
	}
	dropped := false
	for name, it := range add {
		if it != nil && (p.store[name] != nil || ports[portKey(it.Port)]) {
			slog.Warn("l4_route: a route with allow_sources or deny_sources is dropped: another one has taken its name or port since", "name", name, "port", it.Port)
			delete(kept, name)
			dropped = true
		}
	}
	if !dropped {
		return raw, nil
	}
	return json.Marshal(kept)
}

// Restore adds the routes that Prune keeps to those OpenPersist restored.
func (p FilteredPersist) Restore(raw json.RawMessage) error {
	raw, err := p.Prune(raw)
	if err != nil {
		return err
	}
	var all map[string]*pbaccess.ResourceL4RouteActionGetResponseDTO
	if err := json.Unmarshal(raw, &all); err != nil {
		return err
	}
	if all == nil {
		all = map[string]*pbaccess.ResourceL4RouteActionGetResponseDTO{}
	}
	maps.DeleteFunc(all, func(_ string, it *pbaccess.ResourceL4RouteActionGetResponseDTO) bool { return it == nil })
	p.mu.Lock()
	maps.Copy(all, p.store)
	p.mu.Unlock()
	merged, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return p.Handlers.Restore(merged)
}

// portKey is port as every spelling of it reads ("tcp:08443" is "tcp:8443").
func portKey(port string) string {
	proto, n, err := ParsePort(port)
	if err != nil {
		return port
	}
	return fmt.Sprintf("%s:%d", proto, n)
}
