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
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/edgecertificate"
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
	// Set before reconnect.
	times        NodeFileTimes
	logger       *slog.Logger
	dpType, node string
	certs        *edgecertificate.Handlers
	broker       *dpbroker.Broker // the last reconnect's
}

// fileTimes checks every check; waiting for an answer is not cut short.
func fileTimes(check time.Duration) NodeFileTimes {
	return NodeFileTimes{Check: check, Retry: check, Answer: time.Minute}
}

const deliveryNode = "s1.l4lb.dp.system.kscale.local"

func newDeliveryFixture(t *testing.T, oldAgent bool) *deliveryFixture {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	files, err := cplanefile.NewStore(t.TempDir(), cplanefile.Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	f := &deliveryFixture{files: files, entries: nodefile.New(), status: NewStatus(), dir: t.TempDir(), arrived: &arrivals{}, times: fileTimes(time.Hour), logger: logger, dpType: "l4lb", node: deliveryNode, certs: edgecertificate.New()}
	f.sent = &sentFiles{DataplaneServiceServer: dataplane.NewDetached(t.Context(), dataplane.Config{DataDir: t.TempDir(), FileDir: f.dir, App: "l4lb", Hooks: f.arrived}, logger)}
	f.reconnect = func() {
		t.Helper()
		// A broker and loop of its own: what a restarted control plane has.
		b := dpbroker.New()
		NodeFile(t.Context(), f.entries, f.certs, b, files, f.status, f.logger, f.times)
		f.broker = b
		servePeer(t, b, f.dpType, f.node, func(mgr *rpc.RPCManager) {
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
	f.times, f.logger = fileTimes(20*time.Millisecond), slog.New(slog.NewTextHandler(log, nil))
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
	f := newDeliveryFixture(t, true)
	f.upload(t, "a", "a1")
	applyNodeFile(t, f.entries, "a", deliveryNode, "a.bin", "a")
	f.times = fileTimes(10 * time.Millisecond)
	f.reconnect()
	f.sent.take()
	time.Sleep(100 * time.Millisecond)
	if got := f.sent.take(); len(got) != 0 {
		t.Errorf("the check sent %v to an agent without HasFile", got)
	}
}

// Two entries for one file, equally specific: that file is left alone and reported, and
// the check goes on for the others.
func TestNodeFileTwoEntriesForAFile(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.times = fileTimes(20 * time.Millisecond)
	for _, name := range []string{"a", "b", "c"} {
		f.upload(t, name, name+"1")
	}
	applyNodeFile(t, f.entries, "a", deliveryNode, "x", "a")
	applyNodeFile(t, f.entries, "b", deliveryNode, "./x", "b") // the agent stores it as x too
	applyNodeFile(t, f.entries, "c", deliveryNode, "c.bin", "c")
	f.reconnect()
	if got := f.sent.take(); !slices.Equal(got, []string{"c.bin"}) {
		t.Fatalf("sent %v, want c.bin alone", got)
	}
	if errs := f.status.ErrorsForNode(deliveryNode); len(errs) != 1 || !strings.Contains(errs[0], `x: node_file entries ["a" "b"]`) || strings.Contains(errs[0], "c.bin") {
		t.Fatalf("ErrorsForNode = %v, want one that names x, a and b only", errs)
	}
	if !f.status.ItemFailed("node_file", deliveryNode, "x") || f.status.ItemFailed("node_file", deliveryNode, "c.bin") {
		t.Fatal("want x failed, and c.bin not")
	}
	if err := os.Remove(filepath.Join(f.dir, "c.bin")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the check repairs c.bin", func() bool {
		b, _ := os.ReadFile(filepath.Join(f.dir, "c.bin"))
		return string(b) == "c1"
	})
	if _, err := f.entries.Delete(t.Context(), &pbaccess.ResourceNodeFileActionDeleteArgsDTO{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	f.sent.take()
	f.arrived.take()
	f.expect(t, "one of the two deleted", nil, map[string]string{"x": "a1"})
}

func TestNodeFilesFor(t *testing.T) {
	entry := func(name, node, saveAs, file string) *pbaccess.ResourceNodeFileActionGetResponseDTO {
		return &pbaccess.ResourceNodeFileActionGetResponseDTO{Name: name, Node: node, SaveAs: saveAs, CplaneFile: file}
	}
	certs := []*pbaccess.ResourceEdgeCertificateActionGetResponseDTO{{Name: "site"}}
	const cn = "s1.popcache.example"
	for name, c := range map[string]struct {
		items    []*pbaccess.ResourceNodeFileActionGetResponseDTO
		dpType   string
		want     string // the entry that applies
		conflict string
	}{
		"every node < type":    {items: []*pbaccess.ResourceNodeFileActionGetResponseDTO{entry("a", "*/*", "x", "1"), entry("b", "popcache/*", "x", "2")}, want: "b"},
		"type < node":          {items: []*pbaccess.ResourceNodeFileActionGetResponseDTO{entry("b", cn, "x", "2"), entry("a", "popcache/*", "x", "1")}, want: "b"},
		"* and */* tie":        {items: []*pbaccess.ResourceNodeFileActionGetResponseDTO{entry("b", "*", "x", "2"), entry("a", "*/*", "x", "1")}, want: "a", conflict: `["a" "b"]`},
		"a tie, the same file": {items: []*pbaccess.ResourceNodeFileActionGetResponseDTO{entry("b", "*", "x", "1"), entry("a", "*", "d/x", "./1")}, want: "a"},
		"a certificate's":      {items: []*pbaccess.ResourceNodeFileActionGetResponseDTO{entry("a", "*", "edge-cert-site.pem", "1")}, want: "a", conflict: "edge_certificate site"},
		"no certificate there": {items: []*pbaccess.ResourceNodeFileActionGetResponseDTO{entry("a", "*", "edge-cert-site.pem", "1")}, dpType: "l4lb", want: "a"},
	} {
		dpType := c.dpType
		if dpType == "" {
			dpType = "popcache"
		}
		got := nodeFilesFor(c.items, certs, dpType, cn)
		if len(got) != 1 {
			t.Errorf("%s: %d files, want 1", name, len(got))
		}
		for _, f := range got {
			if f.item.Name != c.want || (f.conflict != nil) != (c.conflict != "") || f.conflict != nil && !strings.Contains(f.conflict.Error(), c.conflict) {
				t.Errorf("%s: entry %s, conflict %v; want %s, %q", name, f.item.Name, f.conflict, c.want, c.conflict)
			}
		}
	}
}

// A node_file entry for the file of an edge_certificate does not touch it, is reported as
// soon as the certificate is declared, and applies once the certificate is gone.
func TestNodeFileLeavesAnEdgeCertificateAlone(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.dpType, f.node = "popcache", "p1.popcache.example"
	f.upload(t, "a", "a1")
	f.reconnect()
	applyNodeFile(t, f.entries, "a", f.node, "edge-cert-site.pem", "a")
	if got := f.sent.take(); len(got) != 1 {
		t.Fatalf("sent %v, want the file once", got)
	}
	if _, err := f.certs.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the conflict is reported", func() bool {
		errs := f.status.ErrorsForNode(f.node)
		return len(errs) == 1 && strings.Contains(errs[0], "edge_certificate site")
	})
	path := filepath.Join(f.dir, "edge-cert-site.pem")
	if err := os.WriteFile(path, []byte("cert and key"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.upload(t, "a", "a2") // pushes the node
	if b, _ := os.ReadFile(path); string(b) != "cert and key" {
		t.Fatalf("node_file wrote %q over the certificate", b)
	}
	if _, err := f.certs.Delete(t.Context(), &pbaccess.ResourceEdgeCertificateActionDeleteArgsDTO{Name: "site"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "node_file applies again", func() bool {
		b, _ := os.ReadFile(path)
		return string(b) == "a2" && len(f.status.ErrorsForNode(f.node)) == 0
	})
}

// hanging does not go on with SendFile, or HasFile, until the channel set for it closes.
type hanging struct {
	pb.DataplaneServiceServer
	send, ask atomic.Pointer[chan struct{}]
	calls     atomic.Int32
}

func (h *hanging) wait(on *atomic.Pointer[chan struct{}]) {
	h.calls.Add(1)
	if ch := on.Load(); ch != nil {
		<-*ch
	}
}

func (h *hanging) SendFile(ctx context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	h.wait(&h.send)
	return h.DataplaneServiceServer.SendFile(ctx, req)
}

func (h *hanging) HasFile(ctx context.Context, req *pb.DataplaneServiceHasFileRequest) (*pb.DataplaneServiceHasFileResponse, error) {
	h.wait(&h.ask)
	return h.DataplaneServiceServer.HasFile(ctx, req)
}

// A request the node does not answer ends in the node's status, for every file after one
// wait. No other is made until it is answered, so that a file it writes late does not
// replace a newer one; then the push is tried again soon, not at the next check.
func TestNodeFilePushThatHangs(t *testing.T) {
	for _, what := range []string{"SendFile", "HasFile"} {
		t.Run(what, func(t *testing.T) {
			f := newDeliveryFixture(t, false)
			h := &hanging{DataplaneServiceServer: f.sent.DataplaneServiceServer}
			f.sent.DataplaneServiceServer = h
			const answer = 300 * time.Millisecond
			f.times = NodeFileTimes{Check: time.Hour, Retry: 20 * time.Millisecond, Answer: answer}
			names := []string{"a", "b", "c", "d", "e"}
			for _, name := range names {
				f.upload(t, name, name+"1")
				applyNodeFile(t, f.entries, name, deliveryNode, name+".bin", name)
			}
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			defer free()
			if what == "SendFile" {
				h.send.Store(&release)
			} else {
				h.ask.Store(&release)
			}
			start := time.Now()
			f.reconnect() // returns after the push
			if took := time.Since(start); took > 3*answer {
				t.Errorf("the push took %s, want one wait of %s", took, answer)
			}
			errs := f.status.ErrorsForNode(deliveryNode)
			if len(errs) != 1 || !strings.Contains(errs[0], "the node did not answer within 300ms") || !strings.Contains(errs[0], "e.bin: ") {
				t.Fatalf("ErrorsForNode = %v, want one with every file", errs)
			}
			calls := h.calls.Load()
			f.upload(t, "a", "a2")
			time.Sleep(100 * time.Millisecond) // several retries
			if got := h.calls.Load(); got != calls {
				t.Fatalf("%d more requests while one is not answered", got-calls)
			}
			free()
			eventually(t, "tried again", func() bool { return len(f.status.ErrorsForNode(deliveryNode)) == 0 })
			for _, name := range names {
				want := name + "1"
				if name == "a" {
					want = "a2"
				}
				if b, _ := os.ReadFile(filepath.Join(f.dir, name+".bin")); string(b) != want {
					t.Errorf("%s.bin = %q, want %q", name, b, want)
				}
			}
		})
	}
}

// An agent without HasFile, which no check reaches, learns too that the certificate a
// node_file stood behind is gone.
func TestNodeFileOldAgentConflictClears(t *testing.T) {
	f := newDeliveryFixture(t, true)
	f.dpType, f.node = "popcache", "p1.popcache.example"
	f.upload(t, "a", "a1")
	f.upload(t, "b", "b1")
	applyNodeFile(t, f.entries, "a", f.node, "edge-cert-site.pem", "a")
	applyNodeFile(t, f.entries, "b", f.node, "b.bin", "b") // makes the agent known as an old one
	if _, err := f.certs.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site"}); err != nil {
		t.Fatal(err)
	}
	f.reconnect()
	if errs := f.status.ErrorsForNode(f.node); len(errs) != 1 {
		t.Fatalf("ErrorsForNode = %v, want the conflict", errs)
	}
	if _, err := f.certs.Delete(t.Context(), &pbaccess.ResourceEdgeCertificateActionDeleteArgsDTO{Name: "site"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the conflict is gone", func() bool { return len(f.status.ErrorsForNode(f.node)) == 0 })
}

// FileOwner names what would undo a write to a file, by any spelling of its name.
func TestFileOwner(t *testing.T) {
	f := newDeliveryFixture(t, false)
	f.dpType, f.node = "popcache", "p1.popcache.example"
	f.reconnect()
	f.upload(t, "a", "a1")
	applyNodeFile(t, f.entries, "a", "popcache/*", "a.bin", "a")
	if _, err := f.certs.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site"}); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"a.bin": "node_file a", "x/a.bin": "node_file a", "edge-cert-site.pem": "edge_certificate site", "b.bin": ""} {
		if got := FileOwner(f.broker, f.entries, f.certs, f.node, file); got != want {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
	if got := FileOwner(f.broker, f.entries, f.certs, "p2.popcache.example", "a.bin"); got != "" {
		t.Errorf("a node that is not connected: %q", got)
	}
}

// The digest of a file with a key is not logged: it tells which nodes share the key.
func TestPrivateDigestIsNotLogged(t *testing.T) {
	f := newDeliveryFixture(t, false)
	log := &syncBuffer{}
	c := &nodeFileClient{DataplaneServiceClient: localNode{f.sent}, conn: &fileConn{}, logger: slog.New(slog.NewTextHandler(log, nil))}
	content := []byte("key")
	d := cplanefile.Descriptor{Digest: cplanefile.Digest(content), Size: int64(len(content))}
	for range 2 {
		if err := c.put(t.Context(), "k.pem", d, true, func() ([]byte, cplanefile.Descriptor, error) { return content, d, nil }); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(f.dir, "k.pem")); err != nil {
			t.Fatal(err)
		}
	}
	if got := log.String(); !strings.Contains(got, "k.pem") || strings.Contains(got, "sha256") {
		t.Fatalf("log = %q, want k.pem named without its digest", got)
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
