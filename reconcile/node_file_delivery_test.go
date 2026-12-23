package reconcile

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/nodefile"
)

// arrivals is an agent's Hooks that only notes OnFileReceived; NodeFile calls no other.
type arrivals struct {
	dataplane.Hooks
	mu    sync.Mutex
	names []string
}

func (a *arrivals) OnFileReceived(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.names = append(a.names, name)
}

func (a *arrivals) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.names
	a.names = nil
	return out
}

// sentFiles counts the content that crosses the wire to a real agent.
type sentFiles struct {
	pb.DataplaneServiceServer
	mu    sync.Mutex
	names []string
}

func (s *sentFiles) SendFile(ctx context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	s.mu.Lock()
	s.names = append(s.names, req.SaveAs)
	s.mu.Unlock()
	return s.DataplaneServiceServer.SendFile(ctx, req)
}

func (s *sentFiles) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.names
	s.names = nil
	return out
}

// withoutHasFile registers a DataplaneService as an agent built before HasFile does:
// the dispatcher answers the method Unimplemented.
type withoutHasFile struct{ *rpc.RPCManager }

func (r withoutHasFile) RegisterMethod(service, method string, h rpc.MethodHandler) {
	if method != "HasFile" {
		r.RPCManager.RegisterMethod(service, method, h)
	}
}

// deliveryFixture is the real control plane file store and node_file loop, and one real
// agent file store, connected by the real transport. reconnect connects the node anew.
type deliveryFixture struct {
	files     *cplanefile.Store
	entries   *nodefile.Handlers
	status    *Status
	dir       string // the node's file store
	sent      *sentFiles
	arrived   *arrivals
	reconnect func()
	check     time.Duration // NodeFile's, and its logger; set before reconnect
	logger    *slog.Logger
}

const deliveryNode = "s1.l4lb.dp.system.kscale.local"

func newDeliveryFixture(t *testing.T, oldAgent bool) *deliveryFixture {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	files, err := cplanefile.NewStore(t.TempDir(), cplanefile.Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	f := &deliveryFixture{files: files, entries: nodefile.New(), status: NewStatus(), dir: t.TempDir(), arrived: &arrivals{}, check: time.Hour, logger: logger}
	f.sent = &sentFiles{DataplaneServiceServer: dataplane.NewDetached(t.Context(), dataplane.Config{DataDir: t.TempDir(), FileDir: f.dir, App: "l4lb", Hooks: f.arrived}, logger)}
	f.reconnect = func() {
		t.Helper()
		// A broker and loop of its own: what a restarted control plane has.
		b := dpbroker.New()
		NodeFile(t.Context(), f.entries, b, files, f.status, f.logger, f.check)
		servePeer(t, b, "l4lb", deliveryNode, func(mgr *rpc.RPCManager) {
			if oldAgent {
				pb.RegisterDataplaneServiceServer(withoutHasFile{mgr}, f.sent)
			} else {
				pb.RegisterDataplaneServiceServer(mgr, f.sent)
			}
		})
	}
	return f
}

func (f *deliveryFixture) upload(t *testing.T, name, content string) {
	t.Helper()
	if _, err := f.files.Put(name, []byte(content), "test", cplanefile.PutCondition{}, nil); err != nil {
		t.Fatal(err)
	}
}

// expect checks what crossed the wire and what the agent was told since the last call,
// the node's files, and that the node has no error.
func (f *deliveryFixture) expect(t *testing.T, when string, sent []string, files map[string]string) {
	t.Helper()
	got, arrived := f.sent.take(), f.arrived.take()
	slices.Sort(got)
	slices.Sort(arrived)
	if !slices.Equal(got, sent) || !slices.Equal(arrived, sent) {
		t.Fatalf("%s: sent %v, OnFileReceived %v; want %v for both", when, got, arrived, sent)
	}
	for name, want := range files {
		if b, err := os.ReadFile(filepath.Join(f.dir, name)); err != nil || string(b) != want {
			t.Fatalf("%s: %s on the node = %q, %v; want %q", when, name, b, err, want)
		}
	}
	if errs := f.status.ErrorsForNode(deliveryNode); len(errs) != 0 {
		t.Fatalf("%s: %v", when, errs)
	}
}

// Only content the node does not hold crosses the wire.
func TestNodeFileSendsOnlyWhatTheNodeLacks(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.upload(t, "a", "a1")
	f.upload(t, "b", "b1")
	f.upload(t, "empty", "")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	applyNodeFile(t, f.entries, "b", deliveryNode, "b.bin", "./b") // by its last path element, as Read has it
	applyNodeFile(t, f.entries, "e", deliveryNode, "empty.bin", "empty")

	f.reconnect()
	f.expect(t, "first connect", []string{"a.bin", "b.bin", "empty.bin"}, map[string]string{"a.bin": "a1", "b.bin": "b1", "empty.bin": ""})
	f.reconnect()
	f.expect(t, "reconnect", nil, nil)

	f = newDeliveryFixture(t, false)
	f.reconnect()
	f.upload(t, "a", "a1")
	f.upload(t, "b", "b1")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	applyNodeFile(t, f.entries, "b", deliveryNode, "b.bin", "b")
	f.expect(t, "two applies", []string{"a.bin", "b.bin"}, nil)
	f.upload(t, "a", "a2")
	f.expect(t, "a new version of a", []string{"a.bin"}, map[string]string{"a.bin": "a2", "b.bin": "b1"})
	f.upload(t, "a", "a2")
	f.expect(t, "the same version again", nil, nil)

	// What happened to the files on the node is seen by the next push.
	if err := os.Remove(filepath.Join(f.dir, "a.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "b.bin"), []byte("xx"), 0o644); err != nil { // the size of b1
		t.Fatal(err)
	}
	f.upload(t, "a", "a2")
	f.expect(t, "a removed and b edited on the node", []string{"a.bin", "b.bin"}, map[string]string{"a.bin": "a2", "b.bin": "b1"})
}

// A file that reached the node's store another way (an agent of another app sharing the
// store, a copy by hand) is not sent, but the agent acts on it, once per process.
func TestNodeFileAlreadyInTheStoreIsAnnounced(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.upload(t, "a", "a1")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	put := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(f.dir, "a.bin"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want ...string) {
		t.Helper()
		if sent, arrived := f.sent.take(), f.arrived.take(); len(sent) != 0 || !slices.Equal(arrived, want) {
			t.Fatalf("%s: sent %v, OnFileReceived %v; want nothing sent and %v", when, sent, arrived, want)
		}
	}
	put("a1")
	f.reconnect()
	check("first connect", "a.bin")
	f.reconnect()
	check("reconnect")
	put("a2")
	f.upload(t, "a", "a2")
	check("a new version", "a.bin")
}

// An agent that predates HasFile gets every file on every push, as it always did.
func TestNodeFileOldAgentGetsEveryFile(t *testing.T) {
	f := newDeliveryFixture(t, true)
	f.upload(t, "a", "a1")
	f.upload(t, "b", "b1")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	applyNodeFile(t, f.entries, "b", deliveryNode, "b.bin", "b")
	for range 2 {
		f.reconnect()
		f.expect(t, "connect", []string{"a.bin", "b.bin"}, map[string]string{"a.bin": "a1", "b.bin": "b1"})
	}
}

// syncBuffer collects a log.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Files removed or edited on a connected node come back without any change or
// reconnect, and the log says that it happened.
func TestNodeFileCheckRepairsTheNode(t *testing.T) {
	f := newDeliveryFixture(t, false)
	log := &syncBuffer{}
	f.check, f.logger = 20*time.Millisecond, slog.New(slog.NewTextHandler(log, nil))
	f.upload(t, "a", "a1")
	f.upload(t, "b", "b1")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	applyNodeFile(t, f.entries, "b", deliveryNode, "b.bin", "b")
	f.reconnect()
	f.expect(t, "connect", []string{"a.bin", "b.bin"}, nil)
	time.Sleep(100 * time.Millisecond)
	f.expect(t, "checks of an intact node", nil, nil)
	if strings.Contains(log.String(), "level=WARN") {
		t.Fatalf("a warning about an intact node: %s", log)
	}

	if err := os.Remove(filepath.Join(f.dir, "a.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "b.bin"), []byte("xx"), 0o644); err != nil {
		t.Fatal(err)
	}
	eventually(t, "both files are back", func() bool {
		a, _ := os.ReadFile(filepath.Join(f.dir, "a.bin"))
		b, _ := os.ReadFile(filepath.Join(f.dir, "b.bin"))
		return string(a) == "a1" && string(b) == "b1"
	})
	for _, name := range []string{"a.bin", "b.bin"} {
		if !strings.Contains(log.String(), "save_as="+name) {
			t.Errorf("the log does not name %s: %s", name, log)
		}
	}
}

// The check leaves out a node it would send files to every time.
func TestNodeFileCheckDoesNotResend(t *testing.T) {
	old := newDeliveryFixture(t, true)
	old.upload(t, "a", "a1")
	applyNodeFile(t, old.entries, "a", deliveryNode, "a.bin", "a")
	twice := newDeliveryFixture(t, false)
	twice.upload(t, "a", "a1")
	twice.upload(t, "b", "b1")
	applyNodeFile(t, twice.entries, "a", deliveryNode, "x", "a")
	applyNodeFile(t, twice.entries, "b", deliveryNode, "./x", "b")
	for name, f := range map[string]*deliveryFixture{"an agent without HasFile": old, "two entries for a save_as": twice} {
		f.check = 10 * time.Millisecond
		f.reconnect()
		f.sent.take()
		time.Sleep(100 * time.Millisecond)
		if got := f.sent.take(); len(got) != 0 {
			t.Errorf("%s: the check sent %v", name, got)
		}
	}
}

// Two entries with one save_as: the later one's content stays, also when the node
// already held it before the push.
func TestNodeFileDeliverTwoEntriesOneName(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.upload(t, "a", "a1")
	f.upload(t, "b", "b1")
	c := &nodeFileClient{DataplaneServiceClient: localNode{f.sent}, conn: &fileConn{}, logger: slog.New(slog.DiscardHandler)}
	for range 2 {
		for _, src := range []string{"a", "b"} {
			if err := c.deliver(t.Context(), &pbaccess.ResourceNodeFileActionGetResponseDTO{SaveAs: "x", CplaneFile: src}, f.files); err != nil {
				t.Fatal(err)
			}
		}
		if b, err := os.ReadFile(filepath.Join(f.dir, "x")); err != nil || string(b) != "b1" {
			t.Fatalf("x = %q, %v; want the last entry's b1", b, err)
		}
	}
}

// localNode calls an agent's service without a transport.
type localNode struct{ pb.DataplaneServiceServer }

func (localNode) StreamLogs(context.Context, *wkt.Empty) (*pb.DataplaneServiceStreamLogsClientStream, error) {
	return nil, errors.New("not used")
}

func (localNode) StreamStats(context.Context, *wkt.Empty) (*pb.DataplaneServiceStreamStatsClientStream, error) {
	return nil, errors.New("not used")
}

// replacedFiles is a store whose content is replaced between Current and ReadCurrent.
type replacedFiles struct{ *cplanefile.Store }

func (r replacedFiles) Current(name string) (cplanefile.Descriptor, error) {
	d, err := r.Store.Current(name)
	if err == nil {
		_, err = r.Put(name, []byte("newer"), "test", cplanefile.PutCondition{}, nil)
	}
	return d, err
}

func TestNodeFileUploadBetweenAskingAndSending(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.upload(t, "a", "a1")
	c := &nodeFileClient{DataplaneServiceClient: localNode{f.sent}, conn: &fileConn{}, logger: slog.New(slog.DiscardHandler)}
	if err := c.deliver(t.Context(), &pbaccess.ResourceNodeFileActionGetResponseDTO{SaveAs: "x", CplaneFile: "a"}, replacedFiles{f.files}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(f.dir, "x")); !bytes.Equal(b, []byte("newer")) {
		t.Fatalf("x = %q, want the content uploaded meanwhile", b)
	}
}

// corrupting changes the content on its way to the agent.
type corrupting struct{ pb.DataplaneServiceServer }

func (c corrupting) SendFile(ctx context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	req.Content = append([]byte("?"), req.Content...)
	return c.DataplaneServiceServer.SendFile(ctx, req)
}

// Content that is not what its digest says is refused by the node, the file there
// stays, and the node's status names the entry.
func TestNodeFileDamagedContentIsAnError(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.reconnect()
	f.upload(t, "a", "a1")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	f.expect(t, "apply", []string{"a.bin"}, map[string]string{"a.bin": "a1"})

	f.sent.DataplaneServiceServer = corrupting{f.sent.DataplaneServiceServer}
	f.upload(t, "a", "a2")
	if errs := f.status.ErrorsForNode(deliveryNode); len(errs) != 1 || !strings.Contains(errs[0], "a.bin") {
		t.Fatalf("ErrorsForNode = %v, want one that names a.bin", errs)
	}
	if b, _ := os.ReadFile(filepath.Join(f.dir, "a.bin")); string(b) != "a1" {
		t.Fatalf("a.bin = %q, want a1 left alone", b)
	}
	if got := f.arrived.take(); len(got) != 0 {
		t.Fatalf("OnFileReceived for refused content: %v", got)
	}
}
