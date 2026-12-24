package logbuf

import (
	"log/slog"
	"slices"
	"strings"
)

// Tail returns the newest matching records from the retained rings, oldest first
// (at most n; n <= 0 means all of them). While n leaves some out, at most half of the
// result is what peers cause (FromPeers), unless there is nothing else to fill it with:
// a peer that floods the log must not hide the rest. minLevel filters to
// records at or above it when hasLevel is set; contains filters on the message and
// the rendered attrs. The returned slice is a copy — safe to use after unlock.
func (b *Buffer) Tail(minLevel slog.Level, hasLevel bool, contains string, n int) []*Record {
	var matched [numRings][]retained
	b.mu.Lock()
	for i, ring := range b.rings {
		matched[i] = slices.Clone(ring)
	}
	b.mu.Unlock()

	total := 0
	for i := range matched {
		matched[i] = slices.DeleteFunc(matched[i], func(r retained) bool {
			return hasLevel && r.rec.Level < minLevel || contains != "" && !recordContains(r.rec, contains)
		})
		total += len(matched[i])
	}
	if n > 0 && total > n {
		peers := matched[ringPeers]
		if drop := min(total-n, len(peers)-n/2); drop > 0 {
			matched[ringPeers] = peers[drop:]
		}
	}
	out := inOrder(matched)
	if n > 0 && len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

// recordContains reports whether the substring appears in the record's message or
// any attr key/value.
func recordContains(r *Record, sub string) bool {
	if strings.Contains(r.Message, sub) {
		return true
	}
	for _, a := range r.Attrs {
		if strings.Contains(a.Key, sub) || strings.Contains(a.Value, sub) {
			return true
		}
	}
	return false
}
