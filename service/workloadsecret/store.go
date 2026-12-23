// Package workloadsecret holds the workload_secret resource: secret values a
// container receives by name (container secret_env "KEY=<name>" or secret_files
// "/path=<name>"), or its node pulls the image with (image_pull_secret). The value is
// write-only northbound — apply sets it; get and list return the name, the
// version and when the value last changed. The container reconcile reads the
// values through Lookup and sends a node only the ones its own containers
// reference.
//
// Lookup also returns a tag: HMAC-SHA256 over (name, value) under a random key
// this store generates and persists with the desired state (encrypted). The tag
// enters each referencing container's spec hash on the node, so a changed value
// recreates the container (not that of an image_pull_secret). It is keyed so that the hash label on the node is no
// oracle for a short value (a bare SHA-256 of "hunter2" falls to a dictionary),
// and it covers the name so two secrets with the same value do not show it.
// A tag, unlike a version counter, cannot repeat for a different value after a
// delete and re-apply or a lost desired-state file (a new key changes every tag:
// the containers are recreated once, never left on a stale value).
package workloadsecret

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/workload"
)

const tagKeyLen = 32

type entry struct {
	value     string
	version   uint64
	updatedAt time.Time
}

// Store is the workload_secret desired state and its northbound service.
type Store struct {
	pb.UnimplementedWorkloadSecretServiceServer

	mu       sync.Mutex
	byName   map[string]entry
	tagKey   []byte
	onChange []func()
	now      func() time.Time
	// gen is bumped (desiredstate.NextGeneration) with every change of a value
	// or of the set of names. The container reconcile pushes at the larger of
	// the container store's generation and this one, so a push that carries a
	// secret change is told apart from the pushes before it. Not persisted.
	gen uint64

	// ConfirmPush, set by the control plane, returns the container reconcile's
	// push errors of generation gen or later: applying a secret re-pushes every
	// workload node, and a node refusing (a container whose create now fails) or
	// a push not confirmed in time is reported to the caller.
	ConfirmPush func(gen uint64) error
	// InUse, set by the control plane, names the declared containers that
	// reference a secret; Delete refuses while there are any. Optional.
	InUse func(name string) []string
}

var _ pb.WorkloadSecretServiceServer = (*Store)(nil)

// New returns an empty store with a fresh tag key (replaced by Restore when a
// persisted state exists).
func New() *Store {
	key := make([]byte, tagKeyLen)
	if _, err := rand.Read(key); err != nil {
		panic(fmt.Sprintf("workloadsecret: tag key: %v", err)) // crypto/rand does not fail on Linux
	}
	return &Store{byName: map[string]entry{}, tagKey: key, now: time.Now}
}

// OnChange registers a callback fired after every mutation (the container
// reconcile re-pushes the workload nodes).
func (s *Store) OnChange(f func()) {
	s.mu.Lock()
	s.onChange = append(s.onChange, f)
	s.mu.Unlock()
}

// Generation is the generation of the latest change (0 before any).
func (s *Store) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

func (s *Store) notify() {
	s.mu.Lock()
	cbs := append([]func(){}, s.onChange...)
	s.mu.Unlock()
	for _, f := range cbs {
		f()
	}
}

// tag is the keyed digest of (name, value); 128 bits, hex.
func (s *Store) tag(name, value string) string {
	m := hmac.New(sha256.New, s.tagKey)
	m.Write([]byte(name))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// Lookup returns a secret's value and tag for the container reconcile.
func (s *Store) Lookup(name string) (value, tag string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byName[name]
	if !ok {
		return "", "", false
	}
	return e.value, s.tag(name, e.value), true
}

func info(name string, e entry) *pbaccess.ResourceWorkloadSecretActionGetResponseDTO {
	return &pbaccess.ResourceWorkloadSecretActionGetResponseDTO{
		Name: name, Version: e.version, UpdatedAt: e.updatedAt.UTC().Format(time.RFC3339),
	}
}

// Apply sets a secret's value. The version goes up only when the value changes,
// so re-applying the same declaration is a no-op for the containers. An apply
// without a value keeps the stored one: list never returns values, so a
// `--dump` holds the names only, and re-applying it must not fail (or blank
// them). Without a stored value there is nothing to keep, and it is refused.
func (s *Store) Apply(ctx context.Context, req *pbaccess.ResourceWorkloadSecretActionApplyArgsDTO) (*pbaccess.ResourceWorkloadSecretActionApplyResponseDTO, error) {
	s.mu.Lock()
	e, ok := s.byName[req.Name]
	value := req.Value
	if value == "" && ok {
		value = e.value
	}
	if err := workload.ValidateSecret(req.Name, value); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if !ok || e.value != value {
		e = entry{value: value, version: e.version + 1, updatedAt: s.now()}
		s.byName[req.Name] = e
		s.gen = desiredstate.NextGeneration(s.gen)
	}
	gen := s.gen
	i := info(req.Name, e)
	s.mu.Unlock()
	s.notify()
	resp := &pbaccess.ResourceWorkloadSecretActionApplyResponseDTO{Name: i.Name, Version: i.Version, UpdatedAt: i.UpdatedAt}
	if s.ConfirmPush != nil {
		return resp, s.ConfirmPush(gen)
	}
	return resp, nil
}

func (s *Store) Get(ctx context.Context, req *pbaccess.ResourceWorkloadSecretActionGetArgsDTO) (*pbaccess.ResourceWorkloadSecretActionGetResponseDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byName[req.Name]
	if !ok {
		return nil, fmt.Errorf("workload_secret %q not found", req.Name)
	}
	return info(req.Name, e), nil
}

func (s *Store) List(ctx context.Context, _ *pbaccess.ResourceWorkloadSecretActionListArgsDTO) (*pbaccess.ResourceWorkloadSecretActionListResponseDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.byName))
	for n := range s.byName {
		names = append(names, n)
	}
	sort.Strings(names)
	items := make([]*pbaccess.ResourceWorkloadSecretActionGetResponseDTO, 0, len(names))
	for _, n := range names {
		items = append(items, info(n, s.byName[n]))
	}
	return &pbaccess.ResourceWorkloadSecretActionListResponseDTO{Items: items}, nil
}

// Delete removes a secret, unless a declared container still references it: a
// missing secret would fail that container's every converge (its spec hash
// changes, its create cannot resolve the value), holding a push error on the
// node until the reference or the secret comes back. Remove the reference
// first. A secret missing anyway (a container declared before it) is handled
// on the node: the create fails, a running container is kept.
func (s *Store) Delete(ctx context.Context, req *pbaccess.ResourceWorkloadSecretActionDeleteArgsDTO) (*pbaccess.ResourceWorkloadSecretActionDeleteResponseDTO, error) {
	if s.InUse != nil {
		if users := s.InUse(req.Name); len(users) > 0 {
			return nil, fmt.Errorf("workload_secret %q is referenced by container %s: remove it from their secret_env, secret_files and image_pull_secret first", req.Name, strings.Join(users, ", "))
		}
	}
	s.mu.Lock()
	if _, ok := s.byName[req.Name]; ok {
		delete(s.byName, req.Name)
		s.gen = desiredstate.NextGeneration(s.gen)
	}
	s.mu.Unlock()
	s.notify()
	return &pbaccess.ResourceWorkloadSecretActionDeleteResponseDTO{Name: req.Name}, nil
}

type persistedSecret struct {
	Value     string    `json:"value"`
	Version   uint64    `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

type persisted struct {
	TagKey  []byte                     `json:"tag_key"`
	Secrets map[string]persistedSecret `json:"secrets"`
}

// Snapshot/Restore persist the values and the tag key (desiredstate.Store; the
// desired-state file is encrypted). The key must survive a restart: a new one
// would change every tag and recreate every container that uses a secret.
func (s *Store) Snapshot() (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := persisted{TagKey: s.tagKey, Secrets: make(map[string]persistedSecret, len(s.byName))}
	for n, e := range s.byName {
		p.Secrets[n] = persistedSecret{Value: e.value, Version: e.version, UpdatedAt: e.updatedAt}
	}
	return json.Marshal(p)
}

func (s *Store) Restore(raw json.RawMessage) error {
	var p persisted
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if len(p.TagKey) != tagKeyLen {
		return fmt.Errorf("workload_secret: persisted tag key is %d bytes, want %d", len(p.TagKey), tagKeyLen)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tagKey = p.TagKey
	s.byName = make(map[string]entry, len(p.Secrets))
	for n, ps := range p.Secrets {
		s.byName[n] = entry{value: ps.Value, version: ps.Version, updatedAt: ps.UpdatedAt}
	}
	return nil
}
