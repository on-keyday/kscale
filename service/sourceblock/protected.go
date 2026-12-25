package sourceblock

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Protected is what a block may not cut off, besides the non-global ranges.
type Protected struct {
	// Ranges is --source-block-protect: no block may overlap one.
	Ranges []netip.Prefix
	// Admitted are the allow_sources of the l4_routes: apply refuses a block that covers a
	// whole one, and a wasm verdict on one is ignored. Whoever may use a port by declaration
	// is not to lose it to a wider block. A block inside a wider one is let through:
	// allow_sources may be a provider's range, or everything, and part of it may be what
	// attacks. A block stored before the source was admitted stays in force (Diff tells):
	// changing a route must not lift a block from every other port.
	Admitted []AdmittedSource
	// OpenRoutes are the VIP's port routes without allow_sources: who uses them is not
	// known, so nothing here protects them.
	OpenRoutes []string
}

// AdmittedSource is one allow_sources entry of an l4_route.
type AdmittedSource struct {
	Prefix netip.Prefix
	Route  string
}

// ProtectedFunc returns what is protected now: the routes change at runtime. nil is
// nothing.
type ProtectedFunc func() Protected

// Now calls f.
func (f ProtectedFunc) Now() Protected {
	if f == nil {
		return Protected{}
	}
	return f()
}

// Protect returns ranges (--source-block-protect) and the sources that routes admit,
// read at each call. routes (nil = none) are the VIP's port routes: the l4_routes and
// those of the net_services, which have no allow_sources.
func Protect(ranges []netip.Prefix, routes func() []*pbaccess.ResourceL4RouteActionGetResponseDTO) ProtectedFunc {
	return func() Protected {
		out := Protected{Ranges: ranges}
		if routes == nil {
			return out
		}
		for _, r := range routes() {
			if len(r.AllowSources) == 0 {
				out.OpenRoutes = append(out.OpenRoutes, r.Name)
				continue
			}
			var deny []netip.Prefix
			for _, s := range r.DenySources {
				if d, err := ParsePrefix(s); err == nil {
					deny = append(deny, d)
				}
			}
			for _, s := range r.AllowSources {
				// Unreadable: l4_route's to report. Denied: it does not get in anyway.
				if a, err := ParsePrefix(s); err == nil && !coveredByAny(a, deny) {
					out.Admitted = append(out.Admitted, AdmittedSource{Prefix: a, Route: r.Name})
				}
			}
		}
		return out
	}
}

// covers reports whether all of inner lies in outer.
func covers(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func coveredByAny(p netip.Prefix, by []netip.Prefix) bool {
	for _, o := range by {
		if covers(o, p) {
			return true
		}
	}
	return false
}

// checkRanges refuses a block of p that overlaps --source-block-protect.
func (pr Protected) checkRanges(p netip.Prefix) error {
	for _, n := range pr.Ranges {
		if p.Overlaps(n) {
			return fmt.Errorf("%s: overlaps the protected range %s (--source-block-protect)", p, n)
		}
	}
	return nil
}

// checkAdmitted refuses a block of p that covers a source an l4_route admits.
func (pr Protected) checkAdmitted(p netip.Prefix) error {
	for _, a := range pr.Admitted {
		if covers(p, a.Prefix) {
			return fmt.Errorf("%s: covers %s, which l4_route %q admits (allow_sources)", p, a.Prefix, a.Route)
		}
	}
	return nil
}

func (pr Protected) check(p netip.Prefix) error {
	if err := pr.checkRanges(p); err != nil {
		return err
	}
	return pr.checkAdmitted(p)
}

// maxNamedRoutes bounds the routes a warning names.
const maxNamedRoutes = 5

// warnings says what a block of p, which passed check, may cut off although it is let
// in: while --source-block-protect is empty, whoever uses a route that takes sources in p.
func (pr Protected) warnings(p netip.Prefix) []string {
	if len(pr.Ranges) > 0 {
		return nil
	}
	names := slices.Clone(pr.OpenRoutes)
	for _, a := range pr.Admitted {
		if covers(a.Prefix, p) {
			names = append(names, a.Route)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names) // a net_service is there once per port
	if len(names) == 0 {
		return nil
	}
	more := ""
	if n := len(names) - maxNamedRoutes; n > 0 {
		names, more = names[:maxNamedRoutes], fmt.Sprintf(" and %d more", n)
	}
	return []string{fmt.Sprintf("--source-block-protect is empty, and %s%s let in sources of %s: if you reach something of yours through the VIP from there, the block cuts that off too",
		strings.Join(names, ", "), more, p)}
}
