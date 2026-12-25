package reconcile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

const (
	idDomain = "kscale.test"
	idNode   = "w1.workload.dp.system." + idDomain
	webOnW1  = "web.w1.workload.dp.system.container." + idDomain
)

// identityEnv is the container loop with identities over a real CA, one node (idNode,
// enrolled) and a clock of its own for what is due.
type identityEnv struct {
	t     *testing.T
	ca    *ca.CA
	root  access.RootAuthority
	store *fakeContainerStore
	ids   *ContainerIdentities
	nodes *fakeWorkloadNodes
	push  func(*peer.Peer)
	stat  *Status
	now   time.Time

	redeliver func(*peer.Peer)

	// The node: what it was asked and what it holds. mu: the deliveries run side by side.
	mu         sync.Mutex
	hang       string // the container whose key request gets no answer
	pushes     int
	keys       int
	installed  map[string][]byte // by container
	applied    []string          // the containers of the last push
	ended      bool
	installErr error
	applyErr   error
	onKey      func()
	pub        ed25519.PublicKey
}

func (e *identityEnv) newIdentityKey(ctx context.Context, _ *peer.Peer, req *pb.WorkloadServiceNewIdentityKeyRequest) (*pb.WorkloadServiceNewIdentityKeyResponse, error) {
	if req.Spec.Name == e.hang {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.keys++
	onKey := e.onKey
	e.mu.Unlock()
	if onKey != nil {
		onKey()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended && req.Spec.Image == "img" {
		return &pb.WorkloadServiceNewIdentityKeyResponse{Ended: true}, nil
	}
	pub, _, err := ed25519.GenerateKey(nil)
	e.pub = pub
	return &pb.WorkloadServiceNewIdentityKeyResponse{PublicKey: pub}, err
}

func (e *identityEnv) installIdentity(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceInstallIdentityRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.installErr != nil {
		return e.installErr
	}
	if !bytes.Equal(req.CaCertificate, e.ca.CACertificate()) {
		e.t.Error("another CA certificate")
	}
	e.installed[req.Container] = req.Certificate
	return nil
}

func peerNamed(t *testing.T, cn string) *peer.Peer {
	t.Helper()
	root := access.NewRootAuthority(idDomain)
	leaf, err := root.CreateLeafDescendant(access.ParseCommonNameToFullName(cn, idDomain), true)
	if err != nil {
		t.Fatal(err)
	}
	p := peer.NewPeer(nil, access.NewContextCollector().CollectUser(access.NewUserContext(leaf, nil)))
	if p.CommonName() != cn {
		t.Fatalf("peer is %q", p.CommonName())
	}
	return p
}

func newIdentityEnv(t *testing.T) *identityEnv {
	t.Helper()
	secret := bytes.Repeat([]byte{7}, 32)
	st, err := storage.NewDirStorage(t.TempDir(), time.Now, slices.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, t.TempDir()+"/state", slices.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.IssueCertificate(idNode, pub, "workload", time.Hour); err != nil {
		t.Fatal(err)
	}
	e := &identityEnv{t: t, ca: c, root: access.NewRootAuthority(idDomain), now: time.Now(), installed: map[string][]byte{},
		store: &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}},
		nodes: &fakeWorkloadNodes{p: peerNamed(t, idNode)}}
	e.ids = &ContainerIdentities{CA: c, Root: e.root, Domain: idDomain, Desired: e.store.Desired, Logger: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return e.now }}
	e.stat = NewStatus()
	e.store.OnChange(e.ids.Reap)
	send := func(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		e.applied = nil
		e.pushes++
		for _, c := range req.Containers {
			e.applied = append(e.applied, c.Name)
		}
		return e.applyErr
	}
	e.push, e.redeliver, _ = containerLoopTicked(context.Background(), e.store, nil, e.nodes, e.stat, e.ids.Logger,
		identityNode{containerNode: fakeAgent{send: send}, agent: e, ids: e.ids, status: e.stat},
		containerTiming{nil, pushWaitLimit, 500 * time.Millisecond})
	return e
}

// declare changes the desired set as an apply or a delete (item nil) does.
func (e *identityEnv) declare(name string, item *pbaccess.ResourceContainerActionGetResponseDTO) {
	e.store.mu.Lock()
	if item == nil {
		delete(e.store.items, name)
	} else {
		e.store.items[name] = item
	}
	e.store.gen++
	e.store.mu.Unlock()
	for _, cb := range e.store.cbs {
		cb()
	}
}

func webWithIdentity(node string) *pbaccess.ResourceContainerActionGetResponseDTO {
	return &pbaccess.ResourceContainerActionGetResponseDTO{Name: "web", Node: node, Image: "img", IdentityDir: "/run/kscale"}
}

func (e *identityEnv) issued() bool {
	e.t.Helper()
	names, err := e.ca.ListCommonNames()
	if err != nil {
		e.t.Fatal(err)
	}
	return slices.Contains(names, webOnW1)
}

func TestContainerIdentityLifecycle(t *testing.T) {
	e := newIdentityEnv(t)
	e.declare("plain", &pbaccess.ResourceContainerActionGetResponseDTO{Name: "plain", Node: "*", Image: "img"})
	if e.keys != 0 || len(e.applied) != 1 {
		t.Fatalf("a container without an identity: %d keys, applied %v", e.keys, e.applied)
	}

	var changes changeRecorder
	e.ids.Changes = &changes
	e.declare("web", webWithIdentity("*"))
	first, err := x509.ParseCertificate(e.installed["web"])
	if err != nil {
		t.Fatalf("no certificate delivered: %v", err)
	}
	if first.Subject.CommonName != webOnW1 || !slices.Equal(first.Subject.OrganizationalUnit, []string{"container"}) || !e.pub.Equal(first.PublicKey) {
		t.Fatalf("certificate = %v", first.Subject)
	}
	if left := time.Until(first.NotAfter); left > identityTTL || left < identityTTL-time.Minute {
		t.Fatalf("valid for %s", left)
	}
	if len(e.applied) != 2 {
		t.Fatalf("applied %v", e.applied)
	}

	// Not on every push; again when it is due, long before it expires.
	e.push(e.nodes.p)
	if e.keys != 1 {
		t.Fatalf("%d keys after another push", e.keys)
	}
	e.now = e.now.Add(identityRenewEvery)
	e.push(e.nodes.p)
	second, err := x509.ParseCertificate(e.installed["web"])
	if err != nil || e.keys != 2 || second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatalf("not renewed: %d keys, %v", e.keys, err)
	}

	// A new connection of the node: it may have lost the files.
	e.nodes.p = peerNamed(t, idNode)
	e.push(e.nodes.p)
	if e.keys != 3 {
		t.Fatalf("%d keys after the reconnect", e.keys)
	}

	e.declare("web", nil)
	if e.issued() {
		t.Fatal("the certificate outlives the declaration")
	}
	issue := "issue " + webOnW1 + " allowed"
	if got := changes.lines(); !slices.Equal(got, []string{issue, issue, issue, "revoke " + webOnW1 + " allowed"}) {
		t.Errorf("recorded %q", got)
	}
	if _, ok := e.root.GetDescendant(access.ParseCommonNameToFullName(webOnW1, idDomain)); ok {
		t.Fatal("the authority outlives the declaration")
	}
}

func TestContainerIdentityRevoked(t *testing.T) {
	without := webWithIdentity("*")
	without.IdentityDir = ""
	for name, change := range map[string]func(*identityEnv){
		"identity taken away": func(e *identityEnv) { e.declare("web", without) },
		"moved":               func(e *identityEnv) { e.declare("web", webWithIdentity("workload/w2")) },
		"node retired": func(e *identityEnv) {
			if err := e.ca.RevokeCertificate(idNode); err != nil {
				t.Fatal(err)
			}
			e.ids.Reap()
		},
		// A control plane that starts with a certificate in its index and no declaration.
		"declaration gone while away": func(e *identityEnv) {
			fresh := &ContainerIdentities{CA: e.ca, Root: e.root, Domain: idDomain, Logger: e.ids.Logger,
				Desired: func() []*pbaccess.ResourceContainerActionGetResponseDTO { return nil }}
			fresh.Reap()
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newIdentityEnv(t)
			e.declare("web", webWithIdentity("*"))
			if !e.issued() {
				t.Fatal("not issued")
			}
			change(e)
			if e.issued() {
				t.Fatal("still issued")
			}
			if names, _ := e.ca.ListCommonNames(); name != "node retired" && !slices.Contains(names, idNode) {
				t.Fatal("the node's own certificate is gone")
			}
		})
	}
}

// Deleted while its key is being made: no certificate is issued after the revocation.
func TestContainerIdentityDeletedDuringDelivery(t *testing.T) {
	e := newIdentityEnv(t)
	e.onKey = func() {
		e.store.mu.Lock()
		delete(e.store.items, "web")
		e.store.mu.Unlock()
		e.ids.Reap()
	}
	e.declare("web", webWithIdentity("*"))
	if e.issued() || e.installed["web"] != nil {
		t.Fatal("issued for a container that is gone")
	}
}

// A failed delivery holds back nothing else and is tried again by the periodic pass.
func TestContainerIdentityFailedDeliveryIsRetried(t *testing.T) {
	e := newIdentityEnv(t)
	e.installErr = errors.New("no tmpfs")
	e.declare("web", webWithIdentity("*"))
	if !slices.Equal(e.applied, []string{"web"}) {
		t.Fatalf("applied %v", e.applied)
	}
	if e.stat.NodeError("container", idNode) != nil || e.stat.NodeError(IdentityResource, idNode) == nil {
		t.Fatal("a failed delivery belongs to the identities' status, not to every container's")
	}
	// While it goes on failing, the declarations and their secrets are not sent again.
	pushes, keys := e.pushes, e.keys
	e.renew()
	if e.keys != keys+1 || e.pushes != pushes {
		t.Fatalf("a failed retry: %d key requests and %d pushes more, want 1 and 0", e.keys-keys, e.pushes-pushes)
	}
	e.installErr = nil
	e.renew()
	if e.pushes != pushes {
		t.Fatal("the declarations were sent again to a node that has them")
	}
	if e.installed["web"] == nil {
		t.Fatal("not delivered by the retry")
	}
	if err := e.stat.NodeError(IdentityResource, idNode); err != nil {
		t.Fatalf("status after the retry: %v", err)
	}
	if due := e.ids.takeDue(e.nodes); len(due) != 0 {
		t.Fatalf("%d nodes are due after the retry", len(due))
	}
}

// renew is one pass of run: it delivers what is due, and returns when that is done.
func (e *identityEnv) renew() {
	e.t.Helper()
	due := e.ids.takeDue(e.nodes)
	if len(due) != 1 {
		e.t.Fatalf("%d nodes are due, want 1", len(due))
	}
	if again := e.ids.takeDue(e.nodes); len(again) != 0 {
		e.t.Fatal("a second pass takes a node whose delivery is under way")
	}
	e.ids.redeliverTo(due[0], e.redeliver)
}

// A node that could not create its containers without the certificate gets them again once
// it has it, so that its status is that of a push which had it.
func TestContainerIdentityRetryPushesToNodeThatFailed(t *testing.T) {
	e := newIdentityEnv(t)
	e.installErr, e.applyErr = errors.New("no tmpfs"), errors.New("no certificate for web")
	e.declare("web", webWithIdentity("*"))
	pushes := e.pushes
	e.renew()
	if e.pushes != pushes {
		t.Fatal("sent again although the node still has no certificate")
	}
	e.installErr, e.applyErr = nil, nil
	e.renew()
	if e.pushes != pushes+1 || e.installed["web"] == nil {
		t.Fatalf("%d pushes after the delivery, want 1", e.pushes-pushes)
	}
	if err := e.stat.NodeError("container", idNode); err != nil {
		t.Fatalf("status after the retry: %v", err)
	}
}

// A node that does not answer for one container holds up neither the certificates nor the
// removal of the others.
func TestContainerIdentityUnansweredKeyRequest(t *testing.T) {
	e := newIdentityEnv(t)
	e.hang = "aaa" // the first of the push
	stuck := webWithIdentity("*")
	stuck.Name = "aaa"
	e.declare("aaa", stuck)
	e.declare("web", webWithIdentity("*"))
	first := e.installed["web"]
	if first == nil {
		t.Fatal("no certificate for the other container")
	}
	e.now = e.now.Add(identityRenewEvery)
	e.renew()
	if bytes.Equal(e.installed["web"], first) {
		t.Fatal("the other container's certificate was not replaced")
	}
	e.declare("web", nil)
	if e.issued() || !slices.Equal(e.applied, []string{"aaa"}) {
		t.Fatalf("the other container was not removed: applied %v", e.applied)
	}
}

// A push and a retry on one connection do not both make a key: the node installs a
// certificate only for its last one, and the CA accepts only its last certificate.
func TestContainerIdentityDeliveredOnceAtATime(t *testing.T) {
	e := newIdentityEnv(t)
	req := &pb.WorkloadServiceNewIdentityKeyRequest{Spec: &pb.WorkloadServiceContainerSpec{Name: "web", Image: "img"}}
	e.store.items["web"] = webWithIdentity("*")
	synctest.Test(t, func(t *testing.T) {
		release, errs := make(chan struct{}), make(chan error, 2)
		e.onKey = func() { <-release }
		for range 2 {
			go func() {
				_, err := e.ids.deliver(context.Background(), e.nodes.p, e, webOnW1, req)
				errs <- err
			}()
		}
		synctest.Wait() // both wait: one for the node, the other for it
		close(release)
		for range 2 {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
	if e.keys != 1 {
		t.Errorf("%d key requests, want 1", e.keys)
	}
}

// A container whose first push is still to come gets its identity with that push. Before it,
// the agent may still be at the push before, and removes at its end what is not in that.
func TestContainerIdentityRetryLeavesNewContainerToItsPush(t *testing.T) {
	e := newIdentityEnv(t)
	e.installErr = errors.New("no tmpfs")
	e.declare("web", webWithIdentity("*"))
	e.installErr = nil
	next := webWithIdentity("*")
	next.Name = "new"
	e.store.mu.Lock()
	e.store.items["new"] = next // its push waits in the queue
	e.store.gen++
	e.store.mu.Unlock()
	e.renew()
	if e.installed["web"] == nil || e.installed["new"] != nil {
		t.Fatalf("installed: web %v, new %v; want only web", e.installed["web"] != nil, e.installed["new"] != nil)
	}
	e.push(e.nodes.p)
	if e.installed["new"] == nil {
		t.Fatal("not delivered with its push")
	}
}

// A container that is deleted during a retry leaves no error in the node's status: nothing
// would clear it.
func TestContainerIdentityNoErrorOfDeletedContainer(t *testing.T) {
	e := newIdentityEnv(t)
	e.declare("web", webWithIdentity("*"))
	e.now = e.now.Add(identityRenewEvery)
	e.onKey = func() { e.declare("web", nil) }
	e.renew()
	if err := e.stat.NodeError(IdentityResource, idNode); err != nil || e.issued() {
		t.Fatalf("issued %v, status: %v", e.issued(), err)
	}
}

// The index has a node's name as it was enrolled; the control plane knows its connection by
// the name in lower case.
func TestContainerIdentityNodeNameWithCapitals(t *testing.T) {
	e := newIdentityEnv(t)
	if err := e.ca.RevokeCertificate(idNode); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ca.IssueCertificate("W1.Workload.dp.system."+idDomain, pub, "workload", time.Hour); err != nil {
		t.Fatal(err)
	}
	var changes changeRecorder
	e.ids.Changes = &changes
	e.declare("web", webWithIdentity("workload/w1"))
	e.ids.Reap()
	if got := changes.lines(); !e.issued() || !slices.Equal(got, []string{"issue " + webOnW1 + " allowed"}) {
		t.Fatalf("issued %v, recorded %q", e.issued(), got)
	}
}

// Nothing is issued on a node that is being retired: its certificate is revoked, but its
// connection may still be there.
func TestContainerIdentityNotOnRetiredNode(t *testing.T) {
	e := newIdentityEnv(t)
	if err := e.ca.RevokeCertificate(idNode); err != nil {
		t.Fatal(err)
	}
	var changes changeRecorder
	e.ids.Changes = &changes
	e.declare("web", webWithIdentity("*"))
	if got := changes.lines(); len(got) != 0 || e.installed["web"] != nil {
		t.Fatalf("recorded %q", got)
	}
	if e.stat.NodeError(IdentityResource, idNode) == nil {
		t.Fatal("no reason in the node's status")
	}
}

func TestContainerIdentityOfEndedContainer(t *testing.T) {
	e := newIdentityEnv(t)
	e.applyErr = errors.New("another container of the node cannot be created") // changes nothing here
	e.declare("web", webWithIdentity("*"))
	e.ended = true
	e.now = e.now.Add(identityRenewEvery)
	e.push(e.nodes.p)
	if e.issued() {
		t.Fatal("an ended container keeps its certificate")
	}
	keys := e.keys
	e.push(e.nodes.p)
	if e.keys != keys || e.issued() {
		t.Fatal("asked again at once")
	}
	next := webWithIdentity("*")
	next.Image = "img:2" // runs again
	e.declare("web", next)
	if !e.issued() {
		t.Fatal("no certificate for the new declaration")
	}
}

// The node connects again while the old connection's delivery is under way: the late one
// must not replace the certificate the new one installed.
func TestContainerIdentityLateDeliveryOnOldConnection(t *testing.T) {
	e := newIdentityEnv(t)
	old := e.nodes.p
	var current []byte
	e.onKey = func() {
		e.onKey = nil
		e.nodes.p = peerNamed(t, idNode)
		e.push(e.nodes.p)
		current = e.installed["web"]
	}
	e.declare("web", webWithIdentity("*"))
	if old == e.nodes.p || current == nil || !bytes.Equal(e.installed["web"], current) {
		t.Fatal("the old connection's delivery went through")
	}
}

func TestContainerIdentityName(t *testing.T) {
	cn, err := ContainerIdentityName("web", idNode, idDomain)
	if err != nil || cn != webOnW1 {
		t.Fatalf("%q, %v", cn, err)
	}
	if c, n, ok := parseContainerIdentity(cn, idDomain); !ok || c != "web" || n != idNode {
		t.Fatalf("parsed %q %q %v", c, n, ok)
	}
	for _, bad := range [][2]string{{"web.x", idNode}, {"", idNode}, {"web", "w1.example.com"}, {"web", "." + idDomain}} {
		if cn, err := ContainerIdentityName(bad[0], bad[1], idDomain); err == nil {
			t.Errorf("%v -> %q", bad, cn)
		}
	}
	if cn, err := ContainerIdentityName("web", "W1.workload.dp.system.Kscale.Test", "Kscale.test"); err != nil || cn != webOnW1 {
		t.Errorf("with capitals: %q, %v", cn, err)
	}
	if IsContainerIdentity(idNode, idDomain) || !IsContainerIdentity(webOnW1, idDomain) {
		t.Error("IsContainerIdentity")
	}
}
