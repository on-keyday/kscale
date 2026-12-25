package reconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/workload"
)

// The identity of a container (container.identity_dir) is a client certificate for the
// control plane, issued per container and node, named
//
//	<container>.<the node's name without the domain>.container.<domain>
//	web.w1.workload.dp.system.container.kscale.local
//
// with the app (and so the role) ContainerIdentityApp. What it may do is in the policies
// (access/defs/policy/container_self.json). See docs/container-identity.md.
//
// The control plane drives all of it. Each push to a node first gives every container in it
// that needs one a new certificate: the node makes the key, the control plane signs it, the
// node installs it. Between pushes, what is due is delivered without one (run). A node never asks for a certificate, so there is no request in which it
// could name a container it does not run. A certificate is replaced every
// identityRenewEvery, on every new connection of the node (it may have lost the files), and
// not by its holder (ca.NoSelfRenewal).
//
// The declarations decide what exists: Reap revokes every certificate under
// container.<domain> that no declared container on an enrolled node accounts for. It
// starts from the CA's index, so it also finds one whose declaration went away while the
// control plane was down.

const (
	// ContainerIdentityApp is the app of a container's certificate.
	ContainerIdentityApp = "container"

	// identityTTL is a certificate's lifetime: how long a stolen copy works at most, and
	// how long the control plane can be away before containers must wait for it.
	identityTTL = time.Hour
	// identityRenewEvery is below a third of identityTTL, where a kscale client starts
	// trying to renew the certificate itself (client.Enroll), in vain.
	identityRenewEvery = 15 * time.Minute
	// identityTick is how often what is due, or failed, is looked for.
	identityTick = time.Minute
)

const identityZone = "container"

func identitySuffix(domain string) string { return "." + identityZone + "." + domain }

// IsContainerIdentity reports whether cn is the name of a container's identity.
func IsContainerIdentity(cn, domain string) bool {
	return strings.HasSuffix(strings.ToLower(cn), strings.ToLower(identitySuffix(domain)))
}

// ContainerIdentityName is the CommonName of container's identity on the node nodeCN, in
// lower case: names compare without case, and the CA's index has a node's as it enrolled.
func ContainerIdentityName(container, nodeCN, domain string) (string, error) {
	nodeCN, domain = strings.ToLower(nodeCN), strings.ToLower(domain)
	node, ok := strings.CutSuffix(nodeCN, "."+domain)
	if !ok || node == "" || container == "" || strings.Contains(container, ".") {
		return "", fmt.Errorf("no identity name for container %q on node %q", container, nodeCN)
	}
	return container + "." + node + identitySuffix(domain), nil
}

// parseContainerIdentity is the inverse of ContainerIdentityName; nodeCN is in lower case.
func parseContainerIdentity(cn, domain string) (container, nodeCN string, ok bool) {
	cn, domain = strings.ToLower(cn), strings.ToLower(domain)
	rest, ok := strings.CutSuffix(cn, identitySuffix(domain))
	if !ok {
		return "", "", false
	}
	container, node, ok := strings.Cut(rest, ".")
	return container, node + "." + domain, ok
}

// IdentityCA is the part of *ca.CA the containers' identities use.
type IdentityCA interface {
	ReplaceCertificate(commonName string, pubKey any, appName string, expires time.Duration, keep []byte) ([]byte, error)
	RevokeCertificate(commonName string) error
	ListCommonNames() ([]string, error)
	CACertificate() []byte
}

// ContainerIdentities issues and revokes the containers' identities.
type ContainerIdentities struct {
	CA      IdentityCA
	Root    access.RootAuthority // a caller must have its authority there
	Domain  string
	Desired func() []*pbaccess.ResourceContainerActionGetResponseDTO
	Logger  *slog.Logger
	Now     func() time.Time  // nil = time.Now
	Changes audit.ChangeAudit // records what is issued and revoked; nil = not recorded

	// mu makes "is it declared" and what follows from it one step, for issuing and for
	// revoking: a certificate is never issued for a declaration Reap has seen gone.
	// Not held during an RPC.
	mu         sync.Mutex
	entries    map[string]*identityEntry          // by CommonName
	renewing   map[*peer.Peer]bool                // run's deliveries in flight
	delivering map[identityDelivery]chan struct{} // closed when the delivery ends
}

// identityDelivery is the delivery of one identity on one connection.
type identityDelivery struct {
	peer *peer.Peer
	cn   string
}

type identityEntry struct {
	peer *peer.Peer // the connection it was delivered on
	next time.Time  // when it is due again
	// installed is the certificate the node is known to have.
	installed []byte
	// ended: the node said that its container ran to its end as decl (the digest of the
	// key request).
	ended bool
	decl  [32]byte
}

func (c *ContainerIdentities) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// declaredIdentity reports whether container has an identity on the node nodeCN.
func declaredIdentity(desired []*pbaccess.ResourceContainerActionGetResponseDTO, container, nodeCN string) bool {
	for _, item := range desired {
		if item.Name == container {
			return item.IdentityDir != "" && dpbroker.MatchSelector(item.Node, "workload", nodeCN) > 0
		}
	}
	return false
}

// enrolledNames is the set of names, the CA's common names, in lower case.
func enrolledNames(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, cn := range names {
		set[strings.ToLower(cn)] = true
	}
	return set
}

// Reap revokes every container identity that no declared container on an enrolled node
// accounts for, which also closes its connections. What it could not do is tried again by
// the next call (run's).
func (c *ContainerIdentities) Reap() {
	c.mu.Lock()
	defer c.mu.Unlock()
	names, err := c.CA.ListCommonNames()
	if err != nil { // the storage is being migrated
		c.Logger.Warn("container identities: cannot list certificates", "error", err)
		return
	}
	enrolled := enrolledNames(names)
	desired := c.Desired()
	accounted := func(cn string) bool {
		container, node, ok := parseContainerIdentity(cn, c.Domain)
		return ok && enrolled[node] && declaredIdentity(desired, container, node)
	}
	for _, cn := range names {
		if IsContainerIdentity(cn, c.Domain) && !accounted(cn) {
			if err := c.revokeLocked(cn, "no declared container has this identity"); err != nil {
				c.Logger.Error("container identities: revoke", "common_name", cn, "error", err)
			}
		}
	}
	for cn := range c.entries {
		if !accounted(cn) {
			delete(c.entries, cn)
		}
	}
}

func (c *ContainerIdentities) revokeLocked(cn, cause string) error {
	err := c.CA.RevokeCertificate(cn)
	audit.RecordUngated(c.Changes, audit.ChangeRecord{Resource: "certificate", Action: "revoke", Key: cn, Cause: cause, Err: err})
	if err != nil {
		return err
	}
	// After the certificate: without one the authority admits nobody.
	_ = c.Root.RemoveDescendant(access.ParseCommonNameToFullName(cn, c.Domain))
	return nil
}

// identityAgent is the agent side of delivering an identity.
type identityAgent interface {
	newIdentityKey(context.Context, *peer.Peer, *pb.WorkloadServiceNewIdentityKeyRequest) (*pb.WorkloadServiceNewIdentityKeyResponse, error)
	installIdentity(context.Context, *peer.Peer, *pb.WorkloadServiceInstallIdentityRequest) error
}

func (w workloadRPC) newIdentityKey(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceNewIdentityKeyRequest) (*pb.WorkloadServiceNewIdentityKeyResponse, error) {
	return w.client(p).NewIdentityKey(ctx, req)
}

func (w workloadRPC) installIdentity(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceInstallIdentityRequest) error {
	_, err := w.client(p).InstallIdentity(ctx, req)
	return err
}

// identityNode is a containerNode whose push first delivers the identities the pushed
// containers need.
type identityNode struct {
	containerNode
	agent  identityAgent
	ids    *ContainerIdentities
	status *Status
}

// IdentityResource is the reconcile status resource of the identities' delivery. It is not
// "container": a certificate that could not be replaced under a running container does not
// fail the apply of another one. A container that cannot be created without one does, by
// the agent's own error.
const IdentityResource = "container_identity"

// prepare delivers them, and reports whether the node has a certificate more. They are
// delivered side by side: the node may not answer for one (a runtime that hangs), and that
// must not use up the time (prepareLimit) of the others, at every try. Whatever fails here: the other containers do not wait for it, and
// the agent keeps what runs and does not create a container whose identity it lacks.
func (n identityNode) prepare(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) (delivered bool) {
	errs := make([]error, len(req.Containers)) // in the order of the containers
	names := make([]string, len(req.Containers))
	var got atomic.Bool
	var wg sync.WaitGroup
	wanted := false
	for i, spec := range req.Containers {
		if spec.IdentityDir == "" {
			continue
		}
		wanted = true
		cn, err := ContainerIdentityName(spec.Name, p.CommonName(), n.ids.Domain)
		if err != nil {
			errs[i] = err
			continue
		}
		names[i] = cn
		wg.Add(1)
		safe.Go(n.ids.Logger, "container-identity-delivery", func() {
			defer wg.Done()
			installed, err := n.ids.deliver(ctx, p, n.agent, cn, identityKeyRequest(spec, req.Secrets))
			if err != nil {
				n.ids.Logger.Error("container identity not delivered", "common_name", cn, "error", err)
				errs[i] = fmt.Errorf("container %q: %w", spec.Name, err)
			}
			if installed {
				got.Store(true)
			}
		})
	}
	wg.Wait()
	// With the lock that Reap takes: when a container is deleted, either this is recorded
	// before, and the push that follows Reap clears it, or its error is no longer one.
	n.ids.mu.Lock()
	defer n.ids.mu.Unlock()
	for i, cn := range names {
		if e := n.ids.entries[cn]; cn != "" && (e == nil || n.ids.now().Before(e.next)) {
			errs[i] = nil // gone, or delivered meanwhile by another call
		}
	}
	if wanted || n.status.NodeError(IdentityResource, p.CommonName()) != nil {
		n.status.Record(IdentityResource, p.CommonName(), req.Generation, time.Now(), errors.Join(errs...))
	}
	return got.Load()
}

// identityKeyRequest names what the node would make the container from: its spec and the
// tags of the secrets that are part of that (not image_pull_secret), not their values.
func identityKeyRequest(spec *pb.WorkloadServiceContainerSpec, secrets []*pb.WorkloadServiceSecret) *pb.WorkloadServiceNewIdentityKeyRequest {
	req := &pb.WorkloadServiceNewIdentityKeyRequest{Spec: spec}
	used := workload.SecretNames(spec.SecretEnv, spec.SecretFiles, "")
	for _, s := range secrets {
		if slices.Contains(used, s.Name) {
			req.Secrets = append(req.Secrets, &pb.WorkloadServiceSecret{Name: s.Name, Tag: s.Tag})
		}
	}
	return req
}

// deliver gives the container a new certificate on p's node unless it has a recent one, and
// reports whether it did. One at a time for each connection (a push and run may both want
// to): the node installs a certificate only for the last key it made, and the CA accepts the
// one it issued last.
func (c *ContainerIdentities) deliver(ctx context.Context, p *peer.Peer, agent identityAgent, cn string, req *pb.WorkloadServiceNewIdentityKeyRequest) (installed bool, _ error) {
	b, err := req.Append(nil)
	if err != nil {
		return false, err
	}
	decl := sha256.Sum256(b)
	key := identityDelivery{p, cn}
	c.mu.Lock()
	for c.delivering[key] != nil {
		other := c.delivering[key]
		c.mu.Unlock()
		select {
		case <-other:
		case <-ctx.Done():
			return false, fmt.Errorf("an earlier delivery has not ended: %w", ctx.Err())
		}
		c.mu.Lock()
	}
	if c.entries == nil {
		c.entries = map[string]*identityEntry{}
	}
	e := c.entries[cn]
	if e == nil {
		e = &identityEntry{}
		c.entries[cn] = e
	}
	if e.peer == p && c.now().Before(e.next) && (!e.ended || e.decl == decl) {
		c.mu.Unlock()
		return false, nil
	}
	// Due until it is done: run then tries again.
	e.peer, e.next = p, c.now()
	keep := e.installed
	if c.delivering == nil {
		c.delivering = map[identityDelivery]chan struct{}{}
	}
	done := make(chan struct{})
	c.delivering[key] = done
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.delivering, key)
		c.mu.Unlock()
		close(done)
	}()

	made, err := agent.newIdentityKey(ctx, p, req)
	if err != nil {
		return false, fmt.Errorf("NewIdentityKey: %w", err)
	}
	if made.Ended {
		return false, c.end(e, p, cn, decl)
	}
	if len(made.PublicKey) != ed25519.PublicKeySize {
		return false, fmt.Errorf("NewIdentityKey: a public key of %d bytes", len(made.PublicKey))
	}
	cert, err := c.issue(e, p, cn, req.Spec.Name, ed25519.PublicKey(made.PublicKey), keep)
	if err != nil {
		return false, err
	}
	if err := agent.installIdentity(ctx, p, &pb.WorkloadServiceInstallIdentityRequest{Container: req.Spec.Name, Certificate: cert, CaCertificate: c.CA.CACertificate()}); err != nil {
		return false, fmt.Errorf("InstallIdentity: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.peer != p {
		return false, errReplaced
	}
	e.installed, e.ended, e.next = cert, false, c.now().Add(identityRenewEvery)
	return true, nil
}

// errReplaced: the node has a newer connection, whose push delivers instead.
var errReplaced = errors.New("the node has connected again")

// issue signs pub for cn if the container is still declared, its node still enrolled (a
// retired one may still be connected), and p still the connection that delivers its identity. A late one would replace the certificate that the newer
// connection has just installed.
func (c *ContainerIdentities) issue(e *identityEntry, p *peer.Peer, cn, container string, pub ed25519.PublicKey, keep []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.peer != p {
		return nil, errReplaced
	}
	if !declaredIdentity(c.Desired(), container, p.CommonName()) {
		return nil, errors.New("no longer declared")
	}
	names, err := c.CA.ListCommonNames()
	if err != nil {
		return nil, err
	}
	if !enrolledNames(names)[strings.ToLower(p.CommonName())] {
		return nil, errors.New("the node's own certificate is revoked")
	}
	if _, err := c.Root.CreateLeafDescendant(access.ParseCommonNameToFullName(cn, c.Domain), true); err != nil {
		return nil, fmt.Errorf("authority: %w", err)
	}
	cert, err := c.CA.ReplaceCertificate(cn, pub, ContainerIdentityApp, identityTTL, keep)
	audit.RecordUngated(c.Changes, audit.ChangeRecord{Resource: "certificate", Action: "issue", Key: cn, Cause: "identity of a declared container", Err: err})
	if err != nil {
		return nil, err
	}
	return cert, nil
}

// end revokes the identity of a container that has exited for good. The node is asked
// again at the usual interval, in case it runs once more.
func (c *ContainerIdentities) end(e *identityEntry, p *peer.Peer, cn string, decl [32]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.peer != p {
		return errReplaced
	}
	names, err := c.CA.ListCommonNames()
	if err != nil {
		return err
	}
	for _, have := range names {
		if have == cn {
			if err := c.revokeLocked(cn, "the container ran to its end"); err != nil {
				return err
			}
		}
	}
	e.installed, e.ended, e.decl, e.next = nil, true, decl, c.now().Add(identityRenewEvery)
	return nil
}

// run reaps, and has redeliver deliver what is due, until ctx ends. Each node has its own
// goroutine: one that does not answer must not hold up the others, or Reap.
func (c *ContainerIdentities) run(ctx context.Context, nodes containerNodes, redeliver func(*peer.Peer)) {
	t := time.NewTicker(identityTick)
	defer t.Stop()
	for {
		c.Reap()
		for _, p := range c.takeDue(nodes) {
			safe.Go(c.Logger, "container-identity-renewal", func() { c.redeliverTo(p, redeliver) })
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// takeDue returns the connected nodes that have an identity due, without those it returned
// before whose redeliverTo has not ended.
func (c *ContainerIdentities) takeDue(nodes containerNodes) (take []*peer.Peer) {
	var connected []*peer.Peer
	nodes.ForEachNode(func(dpType string, p *peer.Peer) {
		if dpType == "workload" {
			connected = append(connected, p)
		}
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	due := map[*peer.Peer]bool{}
	for _, e := range c.entries {
		if !c.now().Before(e.next) {
			due[e.peer] = true
		}
	}
	for _, p := range connected {
		if !due[p] || c.renewing[p] {
			continue
		}
		if c.renewing == nil {
			c.renewing = map[*peer.Peer]bool{}
		}
		c.renewing[p] = true
		take = append(take, p)
	}
	return take
}

// redeliverTo runs redeliver for a node that takeDue returned.
func (c *ContainerIdentities) redeliverTo(p *peer.Peer, redeliver func(*peer.Peer)) {
	defer func() {
		c.mu.Lock()
		delete(c.renewing, p)
		c.mu.Unlock()
	}()
	redeliver(p)
}
