package reconcile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"log/slog"
	"slices"
	"testing"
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

	// The node: what it was asked and what it holds.
	keys       int
	installed  map[string][]byte // by container
	applied    []string          // the containers of the last push
	ended      bool
	installErr error
	applyErr   error
	onKey      func()
	pub        ed25519.PublicKey
}

func (e *identityEnv) newIdentityKey(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceNewIdentityKeyRequest) (*pb.WorkloadServiceNewIdentityKeyResponse, error) {
	e.keys++
	if e.onKey != nil {
		e.onKey()
	}
	if e.ended && req.Spec.Image == "img" {
		return &pb.WorkloadServiceNewIdentityKeyResponse{Ended: true}, nil
	}
	pub, _, err := ed25519.GenerateKey(nil)
	e.pub = pub
	return &pb.WorkloadServiceNewIdentityKeyResponse{PublicKey: pub}, err
}

func (e *identityEnv) installIdentity(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceInstallIdentityRequest) error {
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
		for _, c := range req.Containers {
			e.applied = append(e.applied, c.Name)
		}
		return e.applyErr
	}
	e.push = containerLoop(context.Background(), e.store, nil, e.nodes, e.stat, e.ids.Logger,
		identityNode{containerNode: fakeAgent{send: send}, agent: e, ids: e.ids, status: e.stat})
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
	e.installErr = nil
	done := make(chan struct{})
	e.ids.renew(e.nodes, func(p *peer.Peer) { e.push(p); close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("no push for what is due")
	}
	if e.installed["web"] == nil {
		t.Fatal("not delivered by the retry")
	}
	if err := e.stat.NodeError(IdentityResource, idNode); err != nil {
		t.Fatalf("status after the retry: %v", err)
	}
	e.ids.renew(e.nodes, func(*peer.Peer) { t.Error("a push with nothing due") })
	time.Sleep(20 * time.Millisecond)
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
	if IsContainerIdentity(idNode, idDomain) || !IsContainerIdentity(webOnW1, idDomain) {
		t.Error("IsContainerIdentity")
	}
}
