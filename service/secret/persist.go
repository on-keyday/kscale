package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/on-keyday/kscale/desiredstate"
)

// persistedSecret is the on-disk form of an entry: the unexported value/length need
// exported fields to marshal. The desiredstate file is encrypted, so the generated
// secret value is safe to persist here (and MUST be — applying a name that was lost
// mints a new value rather than restore the one the dataplane already trusts).
//
// Value is []byte (base64 in JSON) because the secret is raw HKDF output, not UTF-8:
// persisting it as a JSON string let json.Marshal replace invalid sequences with
// U+FFFD, silently changing the key's length across a control-plane restart — the
// popcache "new shared key must be 16 bytes long" reconcile failure.
//
// ConfigID and Seq are absent in a snapshot written before config IDs (Restore
// assigns them); ConfigID is a pointer because 0 is a valid ID. It is null for a secret
// without one: left out, desiredstate would take the ID in the file it loaded for a field
// this binary does not know, and write it back.
type persistedSecret struct {
	Value    []byte  `json:"value"`
	Length   uint32  `json:"length"`
	ConfigID *uint32 `json:"config_id"`
	Seq      uint64  `json:"seq,omitempty"`
}

// UnmarshalJSON accepts both the base64 []byte form and the legacy raw-string form.
// A legacy value is kept verbatim so Restore never fails the whole desired-state
// load, but it is almost certainly already U+FFFD-mangled — the operator re-applies
// the secret to mint a clean one (Store.ensure does not keep a value of a wrong length).
func (p *persistedSecret) UnmarshalJSON(data []byte) error {
	var v struct {
		Value    json.RawMessage `json:"value"`
		Length   uint32          `json:"length"`
		ConfigID *uint32         `json:"config_id"`
		Seq      uint64          `json:"seq"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	p.Length, p.ConfigID, p.Seq = v.Length, v.ConfigID, v.Seq
	var b []byte
	if err := json.Unmarshal(v.Value, &b); err == nil {
		p.Value = b
		return nil
	}
	var s string
	if err := json.Unmarshal(v.Value, &s); err != nil {
		return err
	}
	p.Value = []byte(s)
	return nil
}

// Snapshot/Restore persist the generated secrets (desiredstate.Store).
func (s *Store) Snapshot() (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]persistedSecret, len(s.byName))
	for k, e := range s.byName {
		p := persistedSecret{Value: []byte(e.value), Length: e.length, Seq: e.seq}
		if e.configID != noConfigID {
			id := uint32(e.configID)
			p.ConfigID = &id
		}
		m[k] = p
	}
	return json.Marshal(m)
}

func (s *Store) Restore(raw json.RawMessage) error {
	var m map[string]persistedSecret
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	byName, seq, err := restoreEntries(m)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName = byName
	s.seq = seq
	// Until CursorPersist restores the cursor: after the active (last created) secret's ID.
	s.next = 0
	for _, e := range byName {
		if e.seq == seq && e.configID != noConfigID {
			s.next = (e.configID + 1) % (MaxConfigID + 1)
		}
	}
	s.gen = desiredstate.NextGeneration(s.gen)
	return nil
}

// restoreEntries rebuilds the entries and the highest seq.
//
// An entry from a snapshot written before config IDs gets a seq above every recorded
// one, in value order: the old reconcile pushed the values in that order and each node
// kept the last it could use, so the largest usable value is the one the nodes hold and
// stays the active one. Entries with the same seq (a damaged or hand-written snapshot)
// are ordered by name, so that every restore picks the same active one.
//
// The newest entries have the config IDs: the recorded one, or else the lowest that no
// other entry holds, in name order. If there are more entries than IDs, the oldest have
// none. That is not an error: it would keep the control plane from starting, and the
// file is encrypted, so the operator could not take the surplus out of it.
func restoreEntries(m map[string]persistedSecret) (map[string]entry, uint64, error) {
	names := make([]string, 0, len(m)) // from the oldest to the newest
	for n := range m {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := m[names[i]], m[names[j]]
		if (a.Seq == 0) != (b.Seq == 0) {
			return b.Seq == 0
		}
		if a.Seq != b.Seq {
			return a.Seq < b.Seq
		}
		if a.Seq == 0 {
			if ua, ub := len(a.Value) == quicLBSecretLen, len(b.Value) == quicLBSecretLen; ua != ub {
				return ub
			}
			if c := bytes.Compare(a.Value, b.Value); c != 0 {
				return c < 0
			}
		}
		return names[i] < names[j]
	})
	out := make(map[string]entry, len(m))
	var used [MaxConfigID + 1]bool
	var seq uint64
	var noID []string
	for i, n := range names {
		p := m[n]
		seq = max(seq+1, p.Seq)
		e := entry{value: string(p.Value), length: p.Length, configID: noConfigID, seq: seq}
		if i >= len(names)-(MaxConfigID+1) {
			if p.ConfigID == nil {
				noID = append(noID, n)
			} else {
				if *p.ConfigID > MaxConfigID || used[*p.ConfigID] {
					return nil, 0, fmt.Errorf("secret %q: config_id %d is out of range 0..%d or held by another secret", n, *p.ConfigID, MaxConfigID)
				}
				used[*p.ConfigID] = true
				e.configID = uint8(*p.ConfigID)
			}
		}
		out[n] = e
	}
	sort.Strings(noID)
	for _, n := range noID {
		e := out[n]
		for id := range used {
			if !used[id] {
				used[id] = true
				e.configID = uint8(id)
				break
			}
		}
		out[n] = e
	}
	return out, seq, nil
}

// CursorPersist persists where the search for a free config ID goes on, as its own
// desired-state entry, so that the ID of a secret deleted before a restart is not the
// next one handed out after it either. Its own, because the members of the "secret" entry
// are secrets to an older control plane. Register it after the Store.
//
// An older control plane writes the entry back unread. If it made secrets meanwhile, the
// entry is out of date; Seq, the highest seq at the time, tells in most cases, and the
// cursor is then the one Store.Restore derived. A wrong cursor only reuses an ID earlier,
// so one that cannot be read is ignored rather than keep the control plane from starting.
type CursorPersist struct{ Store *Store }

type persistedCursor struct {
	Next uint8  `json:"next"`
	Seq  uint64 `json:"seq"`
}

func (p CursorPersist) Snapshot() (json.RawMessage, error) {
	p.Store.mu.Lock()
	defer p.Store.mu.Unlock()
	return json.Marshal(persistedCursor{Next: p.Store.next, Seq: p.Store.seq})
}

func (p CursorPersist) Restore(raw json.RawMessage) error {
	var c persistedCursor
	err := json.Unmarshal(raw, &c)
	p.Store.mu.Lock()
	defer p.Store.mu.Unlock()
	if err != nil || c.Next > MaxConfigID || c.Seq < p.Store.seq {
		return nil
	}
	p.Store.next, p.Store.seq = c.Next, c.Seq
	return nil
}
