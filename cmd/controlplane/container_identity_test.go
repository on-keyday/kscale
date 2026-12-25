package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	wire "github.com/on-keyday/kscale/protobuf/wire"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/workload"
)

// identityNodeStub answers the control plane as a workload agent does and keeps the
// identities it is given in memory.
type identityNodeStub struct {
	pb.UnimplementedWorkloadServiceServer
	mu    sync.Mutex
	keys  map[string]ed25519.PrivateKey
	boots map[string]*ca.BootstrapInfo
	older bool // answers as an agent from before DNS names in egress
}

func (s *identityNodeStub) Features(context.Context, *wkt.Empty) (*pb.WorkloadServiceFeaturesResponse, error) {
	fields, err := pb.KnownFields[pb.WorkloadServiceContainerSpec]()
	resp := &pb.WorkloadServiceFeaturesResponse{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range fields {
		if s.older && f.Name == "identity_dir" { // what tells the two apart (ReadsEgressNames)
			continue
		}
		resp.ContainerSpecFields = append(resp.ContainerSpecFields, uint32(f.Number))
	}
	return resp, err
}

func (s *identityNodeStub) ApplyContainers(context.Context, *pb.WorkloadServiceApplyContainersRequest) (*wkt.Empty, error) {
	return &wkt.Empty{}, nil
}

func (s *identityNodeStub) ListContainers(context.Context, *wkt.Empty) (*pb.WorkloadServiceListContainersResponse, error) {
	return &pb.WorkloadServiceListContainersResponse{Containers: []*pb.WorkloadServiceContainerStatus{
		{Name: "plain", ContainerId: "c", Image: "img:1", State: "RUNNING", ImageDigest: "r/img@sha256:a", ImageId: "sha256:1"},
	}}, nil
}

func (s *identityNodeStub) NewIdentityKey(_ context.Context, req *pb.WorkloadServiceNewIdentityKeyRequest) (*pb.WorkloadServiceNewIdentityKeyResponse, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[req.Spec.Name] = priv
	return &pb.WorkloadServiceNewIdentityKeyResponse{PublicKey: pub}, err
}

func (s *identityNodeStub) InstallIdentity(_ context.Context, req *pb.WorkloadServiceInstallIdentityRequest) (*wkt.Empty, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.boots[req.Container] = &ca.BootstrapInfo{CACert: req.CaCertificate, PeerCert: req.CaCertificate, SelfCert: req.Certificate, PrivateKey: s.keys[req.Container]}
	return &wkt.Empty{}, nil
}

func (s *identityNodeStub) boot(container string) *ca.BootstrapInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boots[container]
}

// hostSpecStub reports what the node has, as an agent's stat stream does.
type hostSpecStub struct {
	pb.UnimplementedDataplaneServiceServer
}

func (*hostSpecStub) StreamStats(ctx context.Context, _ *wkt.Empty, stream *pb.DataplaneServiceStreamStatsServerStream) error {
	spec := &pbstat.HostSpecStat{CpuCount: 2, MemoryTotal: 1 << 30}
	if err := stream.Send(&pbstat.StatBatch{Stats: []*pbstat.Stats{{HostSpec: spec}}}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// checkImages: list and get ask the node which image it runs, and an apply does not
// answer with what they found, as it was not stored.
func checkImages(ctx context.Context, t *testing.T, containers pb.ContainerServiceClient, nodeCN string) {
	t.Helper()
	want := []string{nodeCN + ": r/img@sha256:a"}
	list, err := containers.List(ctx, &pbaccess.ResourceContainerActionListArgsDTO{})
	if err != nil || len(list.Items) != 3 {
		t.Fatalf("container list: %+v, %v", list, err)
	}
	for _, item := range list.Items {
		if (item.Name == "plain") != slices.Equal(item.Images, want) || item.Name != "plain" && len(item.Images) != 0 {
			t.Fatalf("container list: %s has images %q", item.Name, item.Images)
		}
	}
	got, err := containers.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "plain"})
	if err != nil || !slices.Equal(got.Images, want) || len(got.Drift) != 0 {
		t.Fatalf("container get: %+v, %v", got, err)
	}
	applied, err := containers.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "plain", Node: nodeCN, Image: "img:1"})
	if err != nil || len(applied.Images) != 0 {
		t.Fatalf("container apply: %+v, %v", applied, err)
	}
}

// checkImagePolicy: an image_policy decides what container apply accepts, names what is
// declared outside of it, and is no limit any more once it is deleted.
func checkImagePolicy(ctx context.Context, t *testing.T, policies pb.ImagePolicyServiceClient, containers pb.ContainerServiceClient, nodeCN string) {
	t.Helper()
	apply := func() error {
		_, err := containers.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "plain", Node: nodeCN, Image: "img:1"})
		return err
	}
	resp, err := policies.Apply(ctx, &pbaccess.ResourceImagePolicyActionApplyArgsDTO{Name: "p", Allow: []string{"registry.example/*"}})
	if err != nil || !slices.Equal(resp.Outside, []string{"api", "plain", "web"}) {
		t.Fatalf("image policy apply: %+v, %v", resp, err)
	}
	if err := apply(); err == nil || !strings.Contains(err.Error(), "not allowed by any image_policy") {
		t.Fatalf("container apply outside the image policy: %v", err)
	}
	if deleted, err := policies.Delete(ctx, &pbaccess.ResourceImagePolicyActionDeleteArgsDTO{Name: "p"}); err != nil || deleted.Note == "" {
		t.Fatalf("image policy delete: %+v, %v", deleted, err)
	}
	if err := apply(); err != nil {
		t.Fatalf("container apply without an image policy: %v", err)
	}
}

func (s *identityNodeStub) serve(p *peer.Peer, logger *slog.Logger) {
	mgr := rpc.NewRPCManager()
	pb.RegisterWorkloadServiceServer(mgr, s)
	pb.RegisterDataplaneServiceServer(mgr, &hostSpecStub{})
	for {
		stream, err := p.Streams().AcceptBidirectionalStream(p.Context())
		if err != nil {
			return
		}
		go func() {
			if magic, err := rpc.DecodeMagic(p.Context(), stream); err != nil || magic != rpc.StreamMagicRPCS {
				stream.CloseBoth()
				return
			}
			mgr.HandleService(p.Context(), logger, stream)
		}()
	}
}

// A whole control plane, an admin, a workload node and the containers' own connections
// over loopback: a declared container gets a certificate of its own, may read itself with
// it and do nothing else, and loses it, and its connection, with the declaration.
func TestContainerIdentityOverRealConnections(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	domain := demo.Domain // read before run, which sets it
	ctx, dir, port := startDemoControlPlane(t)
	var err error
	waitUntil := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out: %s", what)
			}
		}
	}

	dial := func(app string, boot func(context.Context) (*ca.BootstrapInfo, error)) (*peer.Peer, *wire.StreamSource, error) {
		tctx, tcancel := context.WithTimeout(ctx, 5*time.Second)
		defer tcancel()
		b, err := boot(tctx)
		if err != nil {
			return nil, nil, err
		}
		cid, ep, err := client.Endpoint(logger, fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return nil, nil, err
		}
		p, src, err := client.Connect(ctx, ep, cid, app, b, demo.PingInterval, logger)
		if err == nil {
			t.Cleanup(func() { p.Close() })
		}
		return p, src, err
	}
	enrolled := func(role, cn string) (p *peer.Peer, src *wire.StreamSource) {
		t.Helper()
		waitUntil("connect as "+role, func() bool {
			p, src, err = dial(role, func(tctx context.Context) (*ca.BootstrapInfo, error) {
				cid, ep, err := client.Endpoint(logger, fmt.Sprintf("127.0.0.1:%d", port))
				if err != nil {
					return nil, err
				}
				return client.EnrollFromDataDir(tctx, ep, cid, dir, role, cn, false, nil)
			})
			return err == nil
		})
		return p, src
	}
	with := func(b *ca.BootstrapInfo) func(context.Context) (*ca.BootstrapInfo, error) {
		return func(context.Context) (*ca.BootstrapInfo, error) { return b, nil }
	}

	_, admin := enrolled("admin", "admin.manager.ca.admin."+domain)
	nodeCN := "node1.workload.dp.system." + domain
	stub := &identityNodeStub{keys: map[string]ed25519.PrivateKey{}, boots: map[string]*ca.BootstrapInfo{}}
	nodePeer, _ := enrolled("workload", nodeCN)
	go stub.serve(nodePeer, logger)

	containers := pb.NewContainerServiceClient(admin)
	apply := func(name, identityDir string) {
		t.Helper()
		waitUntil("apply "+name, func() bool { // reaches no node until this one has joined
			resp, err := containers.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: nodeCN, Image: "img:1", IdentityDir: identityDir})
			return err == nil && slices.Equal(resp.PushedTo, []string{nodeCN})
		})
	}
	apply("web", "/run/kscale")
	apply("api", "/run/kscale")
	apply("plain", "")
	if stub.boot("web") == nil || stub.boot("api") == nil || stub.boot("plain") != nil {
		t.Fatal("identities were not delivered to exactly the containers that declare one")
	}

	checkNodeCapacity(ctx, t, admin, nodeCN, waitUntil)
	checkImages(ctx, t, containers, nodeCN)
	checkDelivery(ctx, t, admin, nodeCN, "node2.workload.dp.system."+domain)
	checkImagePolicy(ctx, t, pb.NewImagePolicyServiceClient(admin), containers, nodeCN)

	web := stub.boot("web")
	leaf, err := x509.ParseCertificate(web.SelfCert)
	if err != nil {
		t.Fatal(err)
	}
	cn := "web.node1.workload.dp.system.container." + domain
	if leaf.Subject.CommonName != cn || time.Until(leaf.NotAfter) > time.Hour {
		t.Fatalf("certificate %s, not after %s", leaf.Subject.CommonName, leaf.NotAfter)
	}
	// As a kscale client in the container finds it: the file the agent writes, in --data.
	inContainer := t.TempDir()
	if got := client.ClientCertPath(inContainer, "container"); filepath.Base(got) != workload.IdentityFile {
		t.Fatalf("a client looks for %s, the agent writes %s", got, workload.IdentityFile)
	}
	bundle, err := web.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inContainer, workload.IdentityFile), bundle, 0o444); err != nil {
		t.Fatal(err)
	}
	webPeer, src, err := dial("container", func(tctx context.Context) (*ca.BootstrapInfo, error) {
		cid, ep, err := client.Endpoint(logger, fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return nil, err
		}
		return client.EnrollFromDataDir(tctx, ep, cid, inContainer, "container", "unused.while.cached."+domain, true, nil)
	})
	if err != nil {
		t.Fatalf("connect with the container's certificate: %v", err)
	}

	// What it may do.
	self := pb.NewContainerServiceClient(src)
	got, err := self.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "web"})
	if err != nil || got.Name != "web" || got.Image != "img:1" {
		t.Fatalf("its own declaration: %+v, %v", got, err)
	}
	// What it may not.
	for what, call := range map[string]func() error{
		"get another container": func() error {
			_, err := self.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "api"})
			return err
		},
		"list containers": func() error {
			_, err := self.List(ctx, &pbaccess.ResourceContainerActionListArgsDTO{})
			return err
		},
		"apply itself": func() error {
			_, err := self.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "web", Node: nodeCN, Image: "evil"})
			return err
		},
		"delete itself": func() error {
			_, err := self.Delete(ctx, &pbaccess.ResourceContainerActionDeleteArgsDTO{Name: "web"})
			return err
		},
		"write a workload_secret": func() error {
			_, err := pb.NewWorkloadSecretServiceClient(src).Apply(ctx, &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "s", Value: "v"})
			return err
		},
		"list workload_secrets": func() error {
			_, err := pb.NewWorkloadSecretServiceClient(src).List(ctx, &pbaccess.ResourceWorkloadSecretActionListArgsDTO{})
			return err
		},
		"issue a bootstrap token": func() error {
			_, err := pb.NewBootstrapTokenServiceClient(src).Issue(ctx, &pbaccess.ResourceBootstrapTokenActionIssueArgsDTO{AppName: "admin", Domain: "manager.ca.admin." + domain, Duration: time.Minute, ExpiresPeriod: time.Hour})
			return err
		},
		"bind a role": func() error {
			_, err := pb.NewRoleBindingServiceClient(src).Apply(ctx, &pbaccess.ResourceRoleBindingActionApplyArgsDTO{Name: "x", CommonName: cn, GrantRole: "viewer", ExpiresAt: "1h", Reason: "x"})
			return err
		},
		"list nodes": func() error {
			_, err := pb.NewDataplaneNodeServiceClient(src).List(ctx, &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
			return err
		},
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", what, err)
		}
	}
	// Another app with the same certificate, and a renewal of itself.
	if _, _, err := dial("admin", with(web)); err == nil {
		t.Error("connected as admin with a container's certificate")
	}
	cid, ep, err := client.Endpoint(logger, fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
	_, err = ca.UpdateCertProtocol(rctx, ep, cid, cn, "container", web)
	rcancel()
	var refused *ca.HandshakeRejectedError
	if !errors.As(err, &refused) || refused.Code != pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED {
		t.Errorf("renewal of itself: %v", err)
	}

	// A node that comes back gets a new certificate; the connection made with the old one
	// goes on.
	nodePeer.Close()
	nodePeer, _ = enrolled("workload", nodeCN)
	go stub.serve(nodePeer, logger)
	waitUntil("a new certificate", func() bool { return !slices.Equal(stub.boot("web").SelfCert, web.SelfCert) })
	if _, _, err := dial("container", with(stub.boot("web"))); err != nil {
		t.Fatalf("connect with the new certificate: %v", err)
	}
	if _, err := self.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "web"}); err != nil {
		t.Fatalf("the earlier connection: %v", err)
	}

	certificates := func() (names []string) {
		t.Helper()
		list, err := pb.NewCertificateServiceClient(admin).List(ctx, &pbaccess.ResourceCertificateActionListArgsDTO{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range list.Items {
			names = append(names, c.CommonName)
		}
		return names
	}
	if !slices.Contains(certificates(), cn) {
		t.Fatal("certificate list does not have the container")
	}
	authorities, err := pb.NewUserHierarchyAuthorityServiceClient(admin).List(ctx, &pbaccess.ResourceUserHierarchyAuthorityActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range authorities.Items {
		if a.AuthorityName == cn {
			t.Error("authority list, and so a dump, has the container")
		}
	}

	if _, err := containers.Delete(ctx, &pbaccess.ResourceContainerActionDeleteArgsDTO{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(certificates(), cn) {
		t.Fatal("the certificate outlives the container")
	}
	select {
	case <-webPeer.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the deleted container's connection is still up")
	}
	if _, _, err := dial("container", with(stub.boot("web"))); err == nil {
		t.Fatal("connected with a deleted container's certificate")
	}
	checkNamesLeftOut(ctx, t, containers, stub, nodeCN)
}

// checkNamesLeftOut: the apply of a container with a DNS name in its egress succeeds, and
// warns while the node's agent is from before names. The agent is left an older one.
func checkNamesLeftOut(ctx context.Context, t *testing.T, containers pb.ContainerServiceClient, stub *identityNodeStub, nodeCN string) {
	t.Helper()
	for _, older := range []bool{false, true} {
		stub.mu.Lock()
		stub.older = older
		stub.mu.Unlock()
		resp, err := containers.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "named", Node: nodeCN, Image: "img:1",
			Network: workload.NetworkPod, Egress: []string{"dns:198.51.100.53", "tcp:api.example.com:443"}})
		if err != nil {
			t.Fatalf("older agent %v: %v", older, err)
		}
		if w := strings.Join(resp.ApplyWarnings, "\n"); strings.Contains(w, nodeCN+": "+reconcile.NoEgressNames) != older || !older && w != "" {
			t.Errorf("older agent %v: warnings %q", older, w)
		}
	}
}

// What the node reports, what is declared as reserved, and the containers' limits meet in
// node get and in the answer of container apply.
func checkNodeCapacity(ctx context.Context, t *testing.T, admin *wire.StreamSource, nodeCN string, waitUntil func(string, func() bool)) {
	t.Helper()
	if _, err := pb.NewExpectedNodeServiceClient(admin).Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: nodeCN, DpType: "workload", MemoryReservedBytes: 1 << 29, CpuReservedMillicores: 500}); err != nil {
		t.Fatal(err)
	}
	var row *pbaccess.ResourceDataplaneNodeActionGetResponseDTO
	waitUntil("the node's capacity", func() bool {
		var err error
		row, err = pb.NewDataplaneNodeServiceClient(admin).Get(ctx, &pbaccess.ResourceDataplaneNodeActionGetArgsDTO{CommonName: nodeCN})
		return err == nil && row.MemoryCapacityBytes != 0
	})
	if row.MemoryCapacityBytes != 1<<30 || row.CpuCapacityMillicores != 2000 || row.MemoryReservedBytes != 1<<29 || row.CpuReservedMillicores != 500 || row.ContainersWithoutMemoryLimit != 3 {
		t.Fatalf("node get: %+v", row)
	}
	containers := pb.NewContainerServiceClient(admin)
	resp, err := containers.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "big", Node: nodeCN, Image: "img:1", MemoryLimitBytes: 1<<29 + 1})
	if err != nil || len(resp.CapacityNotes) != 1 || !strings.HasPrefix(resp.CapacityNotes[0], nodeCN+": memory: ") {
		t.Fatalf("apply over the capacity: %+v, %v", resp, err)
	}
	if _, err := containers.Delete(ctx, &pbaccess.ResourceContainerActionDeleteArgsDTO{Name: "big"}); err != nil {
		t.Fatal(err)
	}
}

// checkDelivery: container apply names the node that is away and warns of a name no node
// has, and node get shows what a node does not hold, also after a delete.
func checkDelivery(ctx context.Context, t *testing.T, admin *wire.StreamSource, nodeCN, away string) {
	t.Helper()
	containers, declared := pb.NewContainerServiceClient(admin), pb.NewExpectedNodeServiceClient(admin)
	apply := func(node string) *pbaccess.ResourceContainerActionApplyResponseDTO {
		t.Helper()
		resp, err := containers.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "delivery", Node: node, Image: "img:1"})
		if err != nil {
			t.Fatalf("apply to %s: %v", node, err)
		}
		return resp
	}
	pending := func(cn string, want ...string) {
		t.Helper()
		row, err := pb.NewDataplaneNodeServiceClient(admin).Get(ctx, &pbaccess.ResourceDataplaneNodeActionGetArgsDTO{CommonName: cn})
		if err != nil || !slices.Equal(row.ReconcilePending, want) {
			t.Fatalf("node get %s: %+v, %v, want reconcile_pending %v", cn, row, err, want)
		}
	}
	if resp := apply(away); len(resp.ApplyWarnings) != 1 || len(resp.PushedTo)+len(resp.PendingOn) != 0 {
		t.Fatalf("apply to a node nobody declared: %+v", resp)
	}
	// The next apply of a set does not repeat an unchanged entry, nor its warning: diff has it.
	if diff, err := containers.Diff(ctx, &pbaccess.ResourceContainerActionDiffArgsDTO{}); err != nil || !slices.ContainsFunc(diff.Entries, func(e string) bool { return strings.HasPrefix(e, "delivery node: ") }) {
		t.Fatalf("diff with a container for a node nobody declared: %+v, %v", diff, err)
	}
	if _, err := declared.Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: away, DpType: "workload"}); err != nil {
		t.Fatal(err)
	}
	if resp := apply("workload/*"); len(resp.ApplyWarnings) != 0 || !slices.Equal(resp.PushedTo, []string{nodeCN}) || !slices.Equal(resp.PendingOn, []string{away}) {
		t.Fatalf("apply to a node that is away: %+v", resp)
	}
	pending(nodeCN)
	pending(away, "container")
	if _, err := containers.Delete(ctx, &pbaccess.ResourceContainerActionDeleteArgsDTO{Name: "delivery"}); err != nil {
		t.Fatal(err)
	}
	pending(nodeCN)
	pending(away, "container")
	if _, err := declared.Delete(ctx, &pbaccess.ResourceExpectedNodeActionDeleteArgsDTO{CommonName: away}); err != nil {
		t.Fatal(err)
	}
}
