package reconcile

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/dataplane"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

// objectSlot keeps what it was last told to load.
type objectSlot struct {
	runs  map[string]string // role -> content
	loads int
}

func (s *objectSlot) Load(files map[string]string) error {
	runs := map[string]string{}
	for role, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		runs[role] = string(b)
	}
	s.runs = runs
	s.loads++
	return nil
}

func (s *objectSlot) Unload() error { s.runs = nil; return nil }

type objectHooks struct {
	dataplane.Hooks
	slots map[string]dataplane.ObjectSlot
}

func (h *objectHooks) ObjectSlots() map[string]dataplane.ObjectSlot { return h.slots }

// objectAgent is a real agent's service that notes the names of the files whose content
// it is sent. old: built before SyncObjectsByDigest. between runs before each push by
// digest.
type objectAgent struct {
	pb.DataplaneServiceServer
	old     bool
	got     []string
	between func(push int)
	pushes  int
}

func (a *objectAgent) note(objects []*pb.DesiredObject) {
	for _, d := range objects {
		for _, f := range d.Files {
			if len(f.Content) > 0 {
				a.got = append(a.got, f.Name)
			}
		}
	}
}

func (a *objectAgent) SyncObjects(ctx context.Context, req *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error) {
	a.note(req.Objects)
	return a.DataplaneServiceServer.SyncObjects(ctx, req)
}

func (a *objectAgent) SyncObjectsByDigest(ctx context.Context, req *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error) {
	if a.old {
		return nil, &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}
	}
	a.note(req.Objects)
	a.pushes++
	if a.between != nil {
		a.between(a.pushes)
	}
	return a.DataplaneServiceServer.SyncObjectsByDigest(ctx, req)
}

func (a *objectAgent) take() []string {
	got := a.got
	a.got, a.pushes = nil, 0
	slices.Sort(got)
	return got
}

type objectFixture struct {
	t     *testing.T
	files *fakeCPFiles
	slot  *objectSlot
	agent *objectAgent
	dir   string // where the agent keeps object files
}

func newObjectFixture(t *testing.T) *objectFixture {
	cfg := dataplane.Config{DataDir: t.TempDir(), App: "l4lb"}
	f := &objectFixture{t: t, files: &fakeCPFiles{files: map[string]string{"lb.o": "LB", "lb2.o": "LB2", "c.o": "C"}}, slot: &objectSlot{}, dir: dataplane.ObjectDir(cfg)}
	cfg.Hooks = &objectHooks{slots: map[string]dataplane.ObjectSlot{"balancer": f.slot}}
	f.agent = &objectAgent{DataplaneServiceServer: dataplane.NewDetached(t.Context(), cfg, slog.New(slog.DiscardHandler))}
	return f
}

func (f *objectFixture) push(sent []string, files ...string) {
	f.t.Helper()
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{dpObj("lb", "*", "balancer", files...)}
	if err := pushDpObjects(f.t.Context(), items, "l4lb", "s1.l4lb.dp.system.kscale.local", NewDpObjectTrials(), f.files, localNode{f.agent}); err != nil {
		f.t.Fatal(err)
	}
	if got := f.agent.take(); !slices.Equal(got, sent) {
		f.t.Fatalf("contents sent: %v, want %v", got, sent)
	}
	for _, spec := range files {
		role, name, _ := strings.Cut(spec, "=")
		if f.slot.runs[role] != f.files.files[name] {
			f.t.Fatalf("the slot runs %q as %s, want %q", f.slot.runs[role], role, f.files.files[name])
		}
	}
}

func (f *objectFixture) remove(suffix string) {
	f.t.Helper()
	found, err := filepath.Glob(filepath.Join(f.dir, "*-"+suffix))
	if err != nil || len(found) != 1 {
		f.t.Fatalf("files of %s on the node: %v, %v", suffix, found, err)
	}
	if err := os.Remove(found[0]); err != nil {
		f.t.Fatal(err)
	}
}

// Only the contents the node lacks cross the wire.
func TestDpObjectSendsOnlyWhatTheNodeLacks(t *testing.T) {
	f := newObjectFixture(t)
	f.push([]string{"c.o", "lb.o"}, "main=lb.o", "crypto=c.o")
	f.push(nil, "main=lb.o", "crypto=c.o")
	f.push([]string{"lb2.o"}, "main=lb2.o", "crypto=c.o")
	if f.slot.loads != 2 {
		t.Fatalf("%d loads, want 2", f.slot.loads)
	}

	// A file lost on the node comes back, although the slot runs the set already.
	f.remove("c.o")
	f.push([]string{"c.o"}, "main=lb2.o", "crypto=c.o")
	f.push(nil, "main=lb2.o", "crypto=c.o")
	if f.slot.loads != 2 {
		t.Fatalf("%d loads, want 2: the set did not change", f.slot.loads)
	}
}

// A file the node had when it answered, and lost before the contents came, is sent too.
func TestDpObjectFileGoneBetweenAnswerAndContents(t *testing.T) {
	f := newObjectFixture(t)
	f.push([]string{"c.o", "lb.o"}, "main=lb.o", "crypto=c.o")
	f.agent.between = func(push int) {
		if push == 2 {
			f.remove("c.o")
		}
	}
	// The second request has lb2.o, the third both.
	f.push([]string{"c.o", "lb2.o", "lb2.o"}, "main=lb2.o", "crypto=c.o")
}

// An agent that predates SyncObjectsByDigest gets every content, never a set without.
func TestDpObjectOldAgentGetsEveryContent(t *testing.T) {
	f := newObjectFixture(t)
	f.agent.old = true
	for range 2 {
		f.push([]string{"c.o", "lb.o"}, "main=lb.o", "crypto=c.o")
	}
}

// A node that keeps asking for what it was sent ends the push with an error.
func TestDpObjectNodeThatNeverHasEnough(t *testing.T) {
	f := newObjectFixture(t)
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{dpObj("lb", "*", "balancer", "main=lb.o", "crypto=e.o")}
	f.files.files["e.o"] = ""
	d, _ := f.files.Current("lb.o")
	err := pushDpObjects(t.Context(), items, "l4lb", "s1.l4lb.dp.system.kscale.local", NewDpObjectTrials(), f.files, insatiable{digest: d.Digest})
	if err == nil || !strings.Contains(err.Error(), d.Digest) {
		t.Fatalf("err = %v, want one that names the content", err)
	}
}

type insatiable struct {
	fakeObjectNode
	digest string
}

func (n insatiable) SyncObjects(context.Context, *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error) {
	panic("not an old agent")
}

func (n insatiable) ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error) {
	return &pb.DataplaneServiceObjectTrialsResponse{}, nil
}

func (n insatiable) SyncObjectsByDigest(context.Context, *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error) {
	return &pb.DataplaneServiceSyncObjectsByDigestResponse{Missing: []string{n.digest, emptyContent}}, nil
}
