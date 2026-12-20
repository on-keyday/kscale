package reconcile

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/service/nodefile"
)

// fakeFileNode is a dataplane node whose DataplaneService counts every SendFile
// landing, so a test can tell which entries reached the node.
type fakeFileNode struct {
	pb.UnimplementedDataplaneServiceServer
	mu   sync.Mutex
	sent map[string]int // save_as -> times received
}

func (f *fakeFileNode) SendFile(_ context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent[req.SaveAs]++
	return &wkt.Empty{}, nil
}

func (f *fakeFileNode) count(saveAs string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[saveAs]
}

// fakeCPFiles is the CP file store behind readCPFile and onCPFileUpload: upload
// stages the content and fires the callback NodeFile registered, like a real
// cplane_file upload.
type fakeCPFiles struct {
	mu    sync.Mutex
	files map[string]string
	cb    func(string)
}

func (f *fakeCPFiles) read(name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	content, ok := f.files[name]
	if !ok {
		return nil, fmt.Errorf("cplane file %q: not found", name)
	}
	return []byte(content), nil
}

func (f *fakeCPFiles) register(cb func(string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cb = cb
}

func (f *fakeCPFiles) upload(name, content string) {
	f.mu.Lock()
	f.files[name] = content
	cb := f.cb
	f.mu.Unlock()
	if cb != nil {
		cb(name)
	}
}

// nodeFileHarness wires NodeFile over a real in-process transport: a real
// nodefile desired store, a fake CP file store, and one connected l4lb node
// serving SendFile. It returns the node's CommonName (the status key).
func nodeFileHarness(t *testing.T) (*nodefile.Handlers, *fakeCPFiles, *fakeFileNode, *Status, string) {
	t.Helper()
	b := dpbroker.New()
	status := NewStatus()
	store := nodefile.New()
	cp := &fakeCPFiles{files: map[string]string{}}
	node := &fakeFileNode{sent: map[string]int{}}
	var nodeCN string
	b.OnConnect(func(_ string, p *peer.Peer) { nodeCN = p.CommonName() })
	NodeFile(t.Context(), store, b, cp.read, cp.register, status, slog.New(slog.NewTextHandler(io.Discard, nil)))
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", node)
	if nodeCN == "" {
		t.Fatal("the node never connected")
	}
	return store, cp, node, status, nodeCN
}

func applyNodeFile(t *testing.T, store *nodefile.Handlers, name, node, saveAs, cplaneFile string) {
	t.Helper()
	if _, err := store.Apply(t.Context(), &pbaccess.ResourceNodeFileActionApplyArgsDTO{
		Name: name, Node: node, SaveAs: saveAs, CplaneFile: cplaneFile,
	}); err != nil {
		t.Fatalf("apply node_file %s: %v", name, err)
	}
}

// TestNodeFileStatusNamesEveryFailedEntry: a push sends a node every entry that
// targets it, so a healthy entry landing must not hide a failed one — the node's
// status is the composition of ALL its entries' outcomes, and the message says
// which save_as failed. Before, a push kept only the LAST failure (pushErr = err
// overwrote the earlier one) and the message was the raw error, naming no entry.
func TestNodeFileStatusNamesEveryFailedEntry(t *testing.T) {
	store, cp, node, status, nodeCN := nodeFileHarness(t)
	cp.upload("good-file", "v1")
	applyNodeFile(t, store, "a", nodeCN, "a.bin", "missing-a")
	applyNodeFile(t, store, "b", nodeCN, "b.bin", "good-file")
	applyNodeFile(t, store, "c", nodeCN, "c.bin", "missing-c")

	if node.count("b.bin") == 0 {
		t.Fatal("the healthy entry never reached the node")
	}
	errs := status.ErrorsForNode(nodeCN)
	if len(errs) != 1 || !strings.HasPrefix(errs[0], "node_file: ") {
		t.Fatalf("ErrorsForNode = %v, want one node_file error", errs)
	}
	for _, want := range []string{"a.bin", "c.bin"} {
		if !strings.Contains(errs[0], want) {
			t.Fatalf("the error %q does not name the failed entry %s", errs[0], want)
		}
	}
}

// TestNodeFileReuploadOfOneEntryKeepsOtherErrors: re-uploading one entry's
// cplane_file re-pushes the node and its success must not clear a different
// entry's unresolved failure — the status stays the composition of every entry's
// last send.
func TestNodeFileReuploadOfOneEntryKeepsOtherErrors(t *testing.T) {
	store, cp, node, status, nodeCN := nodeFileHarness(t)
	cp.upload("good-file", "v1")
	applyNodeFile(t, store, "a", nodeCN, "a.bin", "missing-a")
	applyNodeFile(t, store, "b", nodeCN, "b.bin", "good-file")
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 || !strings.Contains(errs[0], "a.bin") {
		t.Fatalf("after the applies: ErrorsForNode = %v, want a node_file error naming a.bin", errs)
	}

	cp.upload("good-file", "v2") // the onCPFileUpload path: re-push for entry b only
	if node.count("b.bin") < 2 {
		t.Fatalf("b.bin reached the node %d times, want the re-upload to land it again", node.count("b.bin"))
	}
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 || !strings.Contains(errs[0], "a.bin") {
		t.Fatalf("after the re-upload: ErrorsForNode = %v, want the a.bin failure kept", errs)
	}
}

// TestNodeFileStatusClearedWhenEntryRepairedOrRemoved: the composed error goes
// away when the failed entry is repaired (its cplane_file re-uploaded) or removed
// from desired. Removal exposed the last gap: with nothing left targeting the
// node the push recorded NOTHING, so the removed entry's error stayed in
// ErrorsForNode (and in the node start gate) forever.
func TestNodeFileStatusClearedWhenEntryRepairedOrRemoved(t *testing.T) {
	store, cp, node, status, nodeCN := nodeFileHarness(t)
	applyNodeFile(t, store, "a", nodeCN, "a.bin", "missing-a")
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 || !strings.Contains(errs[0], "a.bin") {
		t.Fatalf("after the apply: ErrorsForNode = %v, want a node_file error naming a.bin", errs)
	}

	cp.upload("missing-a", "content") // repaired: the re-push lands a.bin and clears the error
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 0 {
		t.Fatalf("after the repair: ErrorsForNode = %v, want empty", errs)
	}
	if node.count("a.bin") == 0 {
		t.Fatal("the repaired entry never reached the node")
	}

	applyNodeFile(t, store, "d", nodeCN, "d.bin", "missing-d")
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 {
		t.Fatalf("after applying a broken entry: ErrorsForNode = %v, want one error", errs)
	}
	if _, err := store.Delete(t.Context(), &pbaccess.ResourceNodeFileActionDeleteArgsDTO{Name: "d"}); err != nil {
		t.Fatalf("delete node_file d: %v", err)
	}
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 0 {
		t.Fatalf("after removing the entry from desired: ErrorsForNode = %v, want empty (the removed entry's old error must not linger)", errs)
	}
}
