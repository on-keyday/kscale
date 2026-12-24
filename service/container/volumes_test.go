package container

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

func TestVolumeLines(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "web", Node: "n1", Volumes: []string{"data:/data"}},
		{Name: "api", Node: "*", EnvFiles: []string{"KEY=data/key"}},
		{Name: "moved", Node: "workload/n2", Volumes: []string{"db:/db"}},
	}
	onNode := func(selector string) bool { return selector == "n1" || selector == "*" }
	resp := &pb.WorkloadServiceListVolumesResponse{Volumes: []*pb.WorkloadServiceVolume{
		{Name: "data", UsedBy: []string{"web"}, LastContainer: "web", LastGivenUnixMs: 61000, CreatedUnixMs: 1000, UsedBytes: 5, MeasuredAtUnixMs: 1},
		{Name: "db", LastContainer: "moved", LastGivenUnixMs: 1000},
		{Name: "gone", Leftover: "/v/.deleted-gone.1", DeleteError: "not permitted", UsedBytes: 5, MeasuredAtUnixMs: 1, UseError: "E"},
		{Name: "gone", Leftover: "/v/.deleted-gone.2", Deleting: true},
		{Name: "link", Problem: "/v/link is not a plain directory (symlink or file)"},
		{Name: "old", UsedBy: []string{"web (its last healthy declaration)"}},
	}}
	want := []string{
		"n1 data: declared by api, web given to web at 1970-01-01T00:01:01Z created 1970-01-01T00:00:01Z uses 5 bytes",
		"n1 db: orphaned given to moved at 1970-01-01T00:00:01Z (moved, declared on workload/n2, uses a volume of this name there; this data did not move)",
		"n1 gone: deleted, but files are left in /v/.deleted-gone.1: not permitted uses at least 5 (E) bytes",
		"n1 gone: deleted, its files are being removed from /v/.deleted-gone.2",
		"n1 link: orphaned (/v/link is not a plain directory (symlink or file))",
		"n1 old: not declared, but in use on the node by web (its last healthy declaration)",
	}
	if got := volumeLines("n1", "", desired, onNode, resp, nil); !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := volumeLines("n1", "db", desired, onNode, resp, nil); !slices.Equal(got, want[1:2]) {
		t.Errorf("db: %q", got)
	}
	if got := volumeLines("n1", "", desired, onNode, nil, errors.New("no answer")); !slices.Equal(got, []string{"n1: ERROR no answer"}) {
		t.Errorf("error: %q", got)
	}
}

func TestDeleteVolumeNeedsOneNode(t *testing.T) {
	s := &Service{Handlers: New(), Broker: dpbroker.New()}
	for _, req := range []*pbaccess.ResourceContainerActionDeleteVolumeArgsDTO{{Volume: "v"}, {Node: "n1"}, {Volume: "v", Node: "n1"}} {
		if _, err := s.DeleteVolume(context.Background(), req); err == nil {
			t.Errorf("%+v accepted", req)
		}
	}
}

// fakeNode is a connected node. Without a mux nothing may be sent to it: Streams fails
// the test.
type fakeNode struct {
	t    *testing.T
	conn fakeConn
	mux  trsf.Multiplexer
}

func (n *fakeNode) Connection() objproto.Connection { return n.conn }
func (n *fakeNode) Streams() trsf.Multiplexer {
	if n.mux == nil {
		n.t.Error("the node was asked to delete a volume")
		panic("no streams")
	}
	return n.mux
}

// fakeConn is what the broker needs of a connection.
type fakeConn struct {
	objproto.Connection
	done chan struct{}
}

func (c fakeConn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (c fakeConn) Done() <-chan struct{} { return c.done }

// connect adds a workload node to the broker of s.
func connect(t *testing.T, s *Service, commonName string, mux trsf.Multiplexer) {
	t.Helper()
	n := &fakeNode{t: t, conn: fakeConn{done: make(chan struct{})}, mux: mux}
	t.Cleanup(func() { close(n.conn.done) })
	s.Broker.Add(workloadDpType, peer.NewPeer(n, access.NewContextCollector().CollectUser(
		access.NewUserContext(access.NewRootAuthority(commonName), nil))))
}

// deleteStub is an agent that answers DeleteVolume only.
type deleteStub struct {
	pb.UnimplementedWorkloadServiceServer
	answer func(ctx context.Context, volume string) (*pb.WorkloadServiceDeleteVolumeResponse, error)
}

func (d *deleteStub) DeleteVolume(ctx context.Context, req *pb.WorkloadServiceDeleteVolumeRequest) (*pb.WorkloadServiceDeleteVolumeResponse, error) {
	return d.answer(ctx, req.Name)
}

// connectAgent is connect with an agent that serves stub.
func connectAgent(t *testing.T, s *Service, commonName string, stub deleteStub) {
	t.Helper()
	near, far := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, near, far)
	mgr := rpc.NewRPCManager()
	pb.RegisterWorkloadServiceServer(mgr, &stub)
	go func() {
		for {
			stream, err := far.AcceptBidirectionalStream(t.Context())
			if err != nil {
				return
			}
			go func() {
				if magic, err := rpc.DecodeMagic(t.Context(), stream); err != nil || magic != rpc.StreamMagicRPCS {
					stream.CloseBoth()
					return
				}
				mgr.HandleService(t.Context(), slog.New(slog.DiscardHandler), stream)
			}()
		}
	}()
	connect(t, s, commonName, near)
}

// Only a selector that names the node is taken: the one that "*" picks may be the only
// one of several that is connected now.
func TestDeleteVolumeOnlyOnANamedNode(t *testing.T) {
	s := &Service{Handlers: New(), Broker: dpbroker.New()}
	refused := func(selector string) {
		t.Helper()
		_, err := s.DeleteVolume(context.Background(), &pbaccess.ResourceContainerActionDeleteVolumeArgsDTO{Volume: "v", Node: selector})
		if err == nil || !strings.Contains(err.Error(), "want one") {
			t.Errorf("node %q: %v", selector, err)
		}
	}
	connect(t, s, "n2.workload.dp.a.example", nil)
	for _, selector := range []string{"*", "workload/*", "n1", "workload/n1"} {
		refused(selector)
	}
	connect(t, s, "n2.workload.dp.b.example", nil)
	for _, selector := range []string{"*", "workload/*", "n2", "workload/n2"} {
		refused(selector)
	}
}

// How the node's answer reaches the caller, and through it the change records: an error
// only if the volume is there still, or may be. However it ends, the volume can be used
// again after it.
func TestDeleteVolumeAnswers(t *testing.T) {
	const node = "n1.workload.dp.system.example"
	type response = pb.WorkloadServiceDeleteVolumeResponse
	for name, c := range map[string]struct {
		answer    func(context.Context) (*response, error)
		note, err string
	}{
		"gone":  {func(context.Context) (*response, error) { return &response{}, nil }, "volume data deleted", ""},
		"going": {func(context.Context) (*response, error) { return &response{Unfinished: true}, nil }, "still being removed", ""},
		"left": {func(context.Context) (*response, error) {
			return &response{Unfinished: true, Left: "the rest is in /v/x"}, nil
		}, "volume data deleted, but the rest is in /v/x", ""},
		"refused": {func(context.Context) (*response, error) { return nil, errors.New("in use by x") }, "", "in use by x"},
		"silent":  {func(ctx context.Context) (*response, error) { <-ctx.Done(); return nil, ctx.Err() }, "", "may have been deleted"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &Service{Handlers: New(), Broker: dpbroker.New(), Logger: slog.New(slog.DiscardHandler)}
			web := &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "web", Node: "*", Image: "i", Volumes: []string{"data:/data"}}
			during := make(chan error, 1)
			connectAgent(t, s, node, deleteStub{answer: func(ctx context.Context, volume string) (*response, error) {
				if volume != "data" {
					t.Errorf("the node was asked for %q", volume)
				}
				_, err := s.beginApply(web)
				during <- err
				return c.answer(ctx)
			}})
			if name == "silent" {
				defer func(d time.Duration) { deleteVolumeTimeout = d }(deleteVolumeTimeout)
				deleteVolumeTimeout = 300 * time.Millisecond
			}
			resp, err := s.DeleteVolume(context.Background(), &pbaccess.ResourceContainerActionDeleteVolumeArgsDTO{Volume: "data", Node: "n1"})
			if c.err == "" {
				if err != nil || !strings.Contains(resp.Note, c.note) {
					t.Fatalf("%+v, %v, want a note with %q", resp, err, c.note)
				}
			} else if err == nil || !strings.Contains(err.Error(), c.err) || name == "refused" && strings.Contains(err.Error(), "may have") {
				t.Fatalf("%+v, %v, want an error with %q", resp, err, c.err)
			}
			if err := <-during; err == nil {
				t.Error("a container with the volume was taken during the deletion")
			}
			done, err := s.beginApply(web)
			if err != nil {
				t.Fatalf("after the deletion: %v", err)
			}
			done()
		})
	}
}

// A caller that leaves does not end the deletion, which the agent goes on with: a
// container with the volume is refused until the agent has answered.
func TestDeleteVolumeCallerLeaves(t *testing.T) {
	s := &Service{Handlers: New(), Broker: dpbroker.New(), Logger: slog.New(slog.DiscardHandler)}
	asked, answer := make(chan struct{}), make(chan struct{})
	connectAgent(t, s, "n1.workload.dp.system.example", deleteStub{answer: func(context.Context, string) (*pb.WorkloadServiceDeleteVolumeResponse, error) {
		close(asked)
		<-answer
		return &pb.WorkloadServiceDeleteVolumeResponse{}, nil
	}})
	ctx, leave := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		_, err := s.DeleteVolume(ctx, &pbaccess.ResourceContainerActionDeleteVolumeArgsDTO{Volume: "data", Node: "n1"})
		ended <- err
	}()
	<-asked
	leave()
	select {
	case err := <-ended:
		t.Fatalf("ended with the caller: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := s.beginApply(&pbaccess.ResourceContainerActionApplyArgsDTO{Name: "web", Node: "*", Volumes: []string{"data:/data"}}); err == nil {
		t.Error("a container with the volume was taken while the agent may still delete it")
	}
	close(answer)
	if err := <-ended; err != nil {
		t.Errorf("the agent deleted it: %v", err)
	}
}

// An apply that is refused by the store does not keep the volume.
func TestDeleteVolumeAfterAFailedApply(t *testing.T) {
	s := &Service{Handlers: New(), Broker: dpbroker.New()}
	if _, err := s.Apply(context.Background(), &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "web", Node: "*", Image: "i", Volumes: []string{"data:/data"}, ExpectRevision: 7}); err == nil {
		t.Fatal("applied over a revision that is not there")
	}
	done, err := s.beginDelete(volumeOnNode{"n1.workload.dp.system.example", "data"})
	if err != nil {
		t.Fatal(err)
	}
	done()
}

// The control plane refuses by its own declarations, before it asks the node: the node
// may not have been sent the container.
func TestDeleteVolumeOfADeclaredContainer(t *testing.T) {
	s := &Service{Handlers: New(), Broker: dpbroker.New()}
	connect(t, s, "n1.workload.dp.system.example", nil)
	for _, c := range []*pbaccess.ResourceContainerActionApplyArgsDTO{
		{Name: "exact", Node: "workload/n1", Image: "i", Volumes: []string{"a:/a:ro"}},
		{Name: "every", Node: "*", Image: "i", EnvFiles: []string{"KEY=b/key"}},
	} {
		if _, err := s.Handlers.Apply(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	for volume, by := range map[string]string{"a": "exact", "b": "every"} {
		_, err := s.DeleteVolume(context.Background(), &pbaccess.ResourceContainerActionDeleteVolumeArgsDTO{Volume: volume, Node: "n1"})
		if err == nil || !strings.Contains(err.Error(), "by the declared container(s) "+by) {
			t.Errorf("volume %s: %v", volume, err)
		}
	}
}

// An apply and a deletion that are under way refuse each other if they share a volume on
// a node, and nothing else waits for either.
func TestApplyAndDeleteVolumeExcludeEachOther(t *testing.T) {
	s := &Service{Handlers: New(), Broker: dpbroker.New()}
	const node = "n1.workload.dp.system.example"
	req := func(name, node, volume string) *pbaccess.ResourceContainerActionApplyArgsDTO {
		return &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: node, Image: "i", Volumes: []string{volume + ":/v"}}
	}

	deleted, err := s.beginDelete(volumeOnNode{node, "data"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(context.Background(), req("web", "*", "data")); err == nil || !strings.Contains(err.Error(), "being deleted") {
		t.Errorf("apply during the deletion: %v", err)
	}
	if d := s.Handlers.Desired(); len(d) != 0 {
		t.Errorf("the refused apply was stored: %+v", d)
	}
	if _, err := s.beginDelete(volumeOnNode{node, "data"}); err == nil {
		t.Error("the same deletion twice at a time")
	}
	for _, other := range []*pbaccess.ResourceContainerActionApplyArgsDTO{req("a", "*", "other"), req("b", "n2", "data")} {
		done, err := s.beginApply(other)
		if err != nil {
			t.Fatalf("%s: %v", other.Name, err)
		}
		done()
	}
	deleted()

	applied, err := s.beginApply(req("web", "workload/n1", "data"))
	if err != nil {
		t.Fatalf("after the deletion: %v", err)
	}
	if _, err := s.beginDelete(volumeOnNode{node, "data"}); err == nil || !strings.Contains(err.Error(), "being applied") {
		t.Errorf("deletion during the apply: %v", err)
	}
	applied()
	if deleted, err = s.beginDelete(volumeOnNode{node, "data"}); err != nil {
		t.Fatalf("after the apply: %v", err)
	}
	deleted()
}
