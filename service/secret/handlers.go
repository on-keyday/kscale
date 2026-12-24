// Package secret holds the hand-written business behind SecretService — the dataplane
// QUIC-LB shared secret. The operator does NOT supply the value (it must be
// cryptographic): apply names a new secret + gives a length, and the control plane
// GENERATES a random, HKDF-derived value (ported from ksdk's sync-secret), holds it
// internally keyed by name, and the reconcile loop pushes the value to every dataplane
// via DataplaneService.SyncSecret. The value is never a schema field, so it is never
// apply-able, returned, or logged.
//
// An apply of a name that exists keeps its value, its config ID and which secret is
// active, so a dump or a config file can be applied again. To rotate, apply a new
// name, and delete the old one once no connection uses it: until then the nodes get
// both, the old one accept-only (which does not help on the l4lb yet, see below).
//
// Each new secret also gets a QUIC-LB config ID: the codepoint (0..6) in the
// first 3 bits of every connection ID issued with it (draft-ietf-quic-load-balancers
// §3.1), which lets a load balancer pick the key a CID was made with. The control
// plane assigns it, not the nodes, so every node and every restart agrees on it. The
// last created secret is the active config the servers issue with; the others are
// accept-only, for load balancers to keep routing the CIDs issued with them (the
// l4lb holds one key and does not read the codepoint yet).
package secret

import (
	"context"
	"crypto/rand"
	"fmt"
	"sort"
	"sync"

	"github.com/on-keyday/kscale/desiredstate"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/objtrsf/objproto"
)

// quicLBSecretLen is the only valid QUIC-LB shared-secret length: both dataplane
// consumers are AES-128 (popcache's conn-id generator checks against the AES block
// size; the l4lb XDP crypto is hard-wired to 16-byte keys). The old default of 32
// generated values every dataplane rejected.
const quicLBSecretLen = 16

// MaxConfigID is the highest QUIC-LB config ID; 7 (0b111) is reserved for CIDs
// issued without a config, so there are 7 IDs and at most 7 secrets.
const MaxConfigID = 6

type entry struct {
	value    string
	length   uint32
	configID uint8
	// seq orders the entries by when their value was made: the one with the highest is the active config.
	seq uint64
}

// Config is one secret as the reconcile loop sends it: the key, its config ID, and
// whether it is accept-only (every secret but the last created).
type Config struct {
	ConfigID   uint8
	Key        []byte
	AcceptOnly bool
}

// Store holds the GENERATED shared secrets keyed by name; Desired() exposes only the
// values for the reconcile loop (the operator never sees or sets them).
type Store struct {
	mu     sync.Mutex
	byName map[string]entry
	seq    uint64 // the highest entry.seq handed out
	// next is where the search for a free config ID starts: one past the last ID
	// handed out. Restore derives it from the active secret.
	next   uint8
	notify func()
	gen    uint64 // desired-state generation, bumped under mu with every change
}

func NewStore() *Store { return &Store{byName: map[string]entry{}} }

func (s *Store) OnChange(f func()) { s.notify = f }

func (s *Store) changed() {
	if s.notify != nil {
		s.notify()
	}
}

// Generation returns the desired-state generation. A reconcile push reads it BEFORE
// Desired(), so the set it sends includes every change up to it.
func (s *Store) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// Desired returns every secret with its config ID, ordered by config ID. Exactly
// one, the last created, is active (AcceptOnly false); none when there is none.
func (s *Store) Desired() []Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	var active string
	var top uint64
	found := false
	for n, e := range s.byName {
		if !found || e.seq > top {
			active, top, found = n, e.seq, true
		}
	}
	out := make([]Config, 0, len(s.byName))
	for n, e := range s.byName {
		out = append(out, Config{ConfigID: e.configID, Key: []byte(e.value), AcceptOnly: n != active})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ConfigID < out[j].ConfigID })
	return out
}

// ensure makes name exist and returns the generation that has it. A name that holds a
// usable value keeps it, with its config ID and its place in the order; otherwise value
// is stored under a newly assigned config ID and is the active (last created) secret.
// Either way the nodes are pushed to, so that a re-apply retries a failed push.
func (s *Store) ensure(name, value string) (uint64, error) {
	s.mu.Lock()
	// Restore can bring back a value of another length (persistedSecret), which every
	// node refuses: there is nothing to keep then.
	if e, ok := s.byName[name]; ok && len(e.value) == quicLBSecretLen {
		gen := s.gen
		s.mu.Unlock()
		s.changed()
		return gen, nil
	}
	id, err := s.allocLocked(name)
	if err != nil {
		s.mu.Unlock()
		return 0, err
	}
	s.seq++
	s.byName[name] = entry{value: value, length: uint32(len(value)), configID: id, seq: s.seq}
	s.gen = desiredstate.NextGeneration(s.gen)
	gen := s.gen
	s.mu.Unlock()
	s.changed()
	return gen, nil
}

// allocLocked picks the config ID for a new value of name: one no secret holds, name's
// own current value included (ensure replaces an unusable one), so a codepoint never
// names two keys at once. Among the free IDs it
// takes the first after the last one handed out, deleted or not, so a freed ID is
// reused as late as possible (draft-ietf-quic-load-balancers §3.1: a codepoint
// SHOULD NOT be reused while connections that use it remain).
func (s *Store) allocLocked(name string) (uint8, error) {
	var used [MaxConfigID + 1]bool
	for _, e := range s.byName {
		used[e.configID] = true // name's own current ID included
	}
	for i := uint8(0); i <= MaxConfigID; i++ {
		id := (s.next + i) % (MaxConfigID + 1)
		if !used[id] {
			s.next = (id + 1) % (MaxConfigID + 1)
			return id, nil
		}
	}
	if _, ok := s.byName[name]; ok {
		return 0, fmt.Errorf("no free QUIC-LB config ID for a new value of secret %q: the %d IDs are held by the other secrets and this one's current value; delete a secret first", name, MaxConfigID+1)
	}
	return 0, fmt.Errorf("no free QUIC-LB config ID for secret %q: all %d are in use; delete a secret first", name, MaxConfigID+1)
}

func (s *Store) del(name string) uint64 {
	s.mu.Lock()
	delete(s.byName, name)
	s.gen = desiredstate.NextGeneration(s.gen)
	gen := s.gen
	s.mu.Unlock()
	s.changed()
	return gen
}

func (s *Store) snapshot() map[string]entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]entry, len(s.byName))
	for k, v := range s.byName {
		out[k] = v
	}
	return out
}

type Handlers struct {
	pb.UnimplementedSecretServiceServer
	Store *Store
	// ConfirmPush, set by the control plane, returns the per-node reconcile push
	// errors of generation gen or later (nil if all good). Called right after the
	// change with its generation, so apply reports its failed push synchronously
	// instead of a silent OK. Optional.
	ConfirmPush func(gen uint64) error
}

var _ pb.SecretServiceServer = (*Handlers)(nil)

// generateSecret makes a fresh random QUIC-LB shared secret, HKDF-derived from 32
// random bytes (the "quic-lb-conn-id" context, ported from ksdk's sync-secret). The
// length is fixed at 16 (0 defaults to it): the dataplane consumers are AES-128 and
// reject anything else, so accepting other lengths only manufactures reconcile
// failures.
func generateSecret(length uint32) (string, error) {
	if length == 0 {
		length = quicLBSecretLen
	}
	if length != quicLBSecretLen {
		return "", fmt.Errorf("QUIC-LB shared secret must be %d bytes (AES-128), got length=%d", quicLBSecretLen, length)
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	key, err := objproto.DeriveKey(seed, "quic-lb-conn-id", int(length))
	if err != nil {
		return "", fmt.Errorf("derive secret: %w", err)
	}
	return string(key), nil
}

func (h *Handlers) Apply(ctx context.Context, req *pbaccess.ResourceSecretActionApplyArgsDTO) (*pbaccess.ResourceSecretActionApplyResponseDTO, error) {
	// Made before it is known whether the name is new, and dropped if it is not: ensure
	// decides that and stores the value in one step.
	val, err := generateSecret(req.Length)
	if err != nil {
		return nil, err
	}
	gen, err := h.Store.ensure(req.Name, val)
	if err != nil {
		return nil, err
	}
	// Write-only: the generated value is never returned.
	resp := &pbaccess.ResourceSecretActionApplyResponseDTO{Name: req.Name, Length: uint32(len(val))}
	if h.ConfirmPush != nil {
		return resp, h.ConfirmPush(gen)
	}
	return resp, nil
}

func (h *Handlers) List(ctx context.Context, _ *pbaccess.ResourceSecretActionListArgsDTO) (*pbaccess.ResourceSecretActionListResponseDTO, error) {
	all := h.Store.snapshot()
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names)
	items := make([]*pbaccess.ResourceSecretActionGetResponseDTO, 0, len(names))
	for _, n := range names {
		items = append(items, &pbaccess.ResourceSecretActionGetResponseDTO{Name: n, Length: all[n].length})
	}
	return &pbaccess.ResourceSecretActionListResponseDTO{Items: items}, nil
}

func (h *Handlers) Delete(ctx context.Context, req *pbaccess.ResourceSecretActionDeleteArgsDTO) (*pbaccess.ResourceSecretActionDeleteResponseDTO, error) {
	h.Store.del(req.Name)
	return &pbaccess.ResourceSecretActionDeleteResponseDTO{Name: req.Name}, nil
}
