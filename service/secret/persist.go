package secret

import (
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
// assigns them); ConfigID is a pointer because 0 is a valid ID.
type persistedSecret struct {
	Value    []byte  `json:"value"`
	Length   uint32  `json:"length"`
	ConfigID *uint32 `json:"config_id,omitempty"`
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
		id := uint32(e.configID)
		m[k] = persistedSecret{Value: []byte(e.value), Length: e.length, ConfigID: &id, Seq: e.seq}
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
	// The cursor is not persisted: resume after the active (last created) secret's ID.
	s.next = 0
	for _, e := range byName {
		if e.seq == seq {
			s.next = (e.configID + 1) % (MaxConfigID + 1)
		}
	}
	s.gen = desiredstate.NextGeneration(s.gen)
	return nil
}

// restoreEntries rebuilds the entries and the highest seq. An entry from a snapshot
// written before config IDs gets the lowest ID no other entry holds, in name order,
// and a seq above every recorded one in value order: the old reconcile pushed the
// values in that order and each node kept the last, so the largest value is the one
// the nodes hold and stays the active one.
func restoreEntries(m map[string]persistedSecret) (map[string]entry, uint64, error) {
	if len(m) > MaxConfigID+1 {
		return nil, 0, fmt.Errorf("%d secrets, but there are only %d QUIC-LB config IDs: delete secrets from the desired-state file", len(m), MaxConfigID+1)
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make(map[string]entry, len(m))
	var used [MaxConfigID + 1]bool
	var seq uint64
	var noID, noSeq []string
	for _, n := range names {
		p := m[n]
		e := entry{value: string(p.Value), length: p.Length, seq: p.Seq}
		if p.ConfigID == nil {
			noID = append(noID, n)
		} else {
			if *p.ConfigID > MaxConfigID || used[*p.ConfigID] {
				return nil, 0, fmt.Errorf("secret %q: config_id %d is out of range 0..%d or held by another secret", n, *p.ConfigID, MaxConfigID)
			}
			used[*p.ConfigID] = true
			e.configID = uint8(*p.ConfigID)
		}
		if p.Seq == 0 {
			noSeq = append(noSeq, n)
		}
		seq = max(seq, p.Seq)
		out[n] = e
	}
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
	sort.SliceStable(noSeq, func(i, j int) bool { return out[noSeq[i]].value < out[noSeq[j]].value })
	for _, n := range noSeq {
		seq++
		e := out[n]
		e.seq = seq
		out[n] = e
	}
	return out, seq, nil
}
