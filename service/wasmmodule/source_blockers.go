package wasmmodule

// SourceBlockers returns the ids of the declared modules that may have a client's
// address blocked (can_block_sources). Every declared module goes to every popcache
// node, so the set is the same for all of them.
func (h *Handlers) SourceBlockers() map[uint32]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[uint32]bool{}
	for id, m := range h.store {
		if m.CanBlockSources {
			out[id] = true
		}
	}
	return out
}
