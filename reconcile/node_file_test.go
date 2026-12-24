package reconcile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/edgecertificate"
	"github.com/on-keyday/kscale/service/nodefile"
)

// fakeFileNode is a dataplane node whose DataplaneService counts every SendFile
// landing, so a test can tell which entries reached the node, and holds the content.
type fakeFileNode struct {
	pb.UnimplementedDataplaneServiceServer
	mu   sync.Mutex
	sent map[string]int    // save_as -> times received
	held map[string]string // save_as -> digest
}

func (f *fakeFileNode) HasFile(_ context.Context, req *pb.DataplaneServiceHasFileRequest) (*pb.DataplaneServiceHasFileResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.DataplaneServiceHasFileResponse{Present: f.held[req.SaveAs] == req.Digest}, nil
}

func (f *fakeFileNode) SendFile(_ context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent[req.SaveAs]++
	f.held[req.SaveAs] = cplanefile.Digest(req.Content)
	return &wkt.Empty{}, nil
}

func (f *fakeFileNode) count(saveAs string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[saveAs]
}

// fakeCPFiles is the CP file store (NodeFileContent): upload
// stages the content and fires the callback NodeFile registered, like a real
// cplane_file upload. failRead stages a file whose read always fails with a chosen
// error, so a test can watch what one failing entry does to the node's status.
type fakeCPFiles struct {
	mu       sync.Mutex
	files    map[string]string
	readErrs map[string]error
	cb       func(string)
}

func (f *fakeCPFiles) ReadCurrent(name string) ([]byte, cplanefile.Descriptor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.readErrs[name]; ok {
		return nil, cplanefile.Descriptor{}, err
	}
	content, ok := f.files[name]
	if !ok {
		return nil, cplanefile.Descriptor{}, fmt.Errorf("cplane file %q: not found", name)
	}
	return []byte(content), cplanefile.Descriptor{Digest: cplanefile.Digest([]byte(content)), Size: int64(len(content))}, nil
}

func (f *fakeCPFiles) Current(name string) (cplanefile.Descriptor, error) {
	_, d, err := f.ReadCurrent(name)
	return d, err
}

func (f *fakeCPFiles) failRead(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErrs == nil {
		f.readErrs = map[string]error{}
	}
	f.readErrs[name] = err
}

func (f *fakeCPFiles) OnUpload(cb func(string)) {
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
	node := &fakeFileNode{sent: map[string]int{}, held: map[string]string{}}
	var nodeCN string
	b.OnConnect(func(_ string, p *peer.Peer) { nodeCN = p.CommonName() })
	NodeFile(t.Context(), store, edgecertificate.New(), b, cp, status, slog.New(slog.NewTextHandler(io.Discard, nil)), fileTimes(time.Hour))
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

// unconnectedNode is a node no node_file test here ever connects: an entry targeting it
// still makes the control plane push to the connected node (pushes run per connection, not
// per entry), but that push finds nothing to send the connected node.
const unconnectedNode = "s2.l4lb.dp.system.kscale.local"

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

// TestNodeFilePushErrorNamesFiveFailuresAndCountsTheRest: a push's failures reach the
// node's status as ONE line naming at most nodeFileErrEntries save_as values, the rest
// counted. Before, errors.Join put every failure on its own line, each line carrying the
// whole SendFile error, and nothing bounded either the number of lines or their length.
func TestNodeFilePushErrorNamesFiveFailuresAndCountsTheRest(t *testing.T) {
	store, _, _, status, nodeCN := nodeFileHarness(t)
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		applyNodeFile(t, store, n, nodeCN, n+".bin", "missing-"+n)
	}
	errs := status.ErrorsForNode(nodeCN)
	if len(errs) != 1 {
		t.Fatalf("ErrorsForNode = %v, want one node_file error for the seven failed entries", errs)
	}
	want := "node_file: "
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		want += fmt.Sprintf("%s.bin: cplane file %q: not found; ", n, "missing-"+n)
	}
	want += "and 2 more"
	if errs[0] != want {
		t.Fatalf("the composed error is %q, want %q", errs[0], want)
	}
}

// TestNodeFilePushErrorFlattensAndCutsEachFailure: each failure contributes one line
// holding at most nodeFileErrBytes of error text. A long or multi-line SendFile error no
// longer reaches `node list`, the node start gate or the apply feedback whole; the push
// logs it in full.
func TestNodeFilePushErrorFlattensAndCutsEachFailure(t *testing.T) {
	store, cp, _, status, nodeCN := nodeFileHarness(t)
	cp.failRead("broken-deep", errors.New("dataplane refused the file: "+strings.Repeat("x", 400)+
		"\ncaused by: the node closed the stream\nand a third line"))
	cp.failRead("broken-short", errors.New("bad\npath\nhere"))
	applyNodeFile(t, store, "a", nodeCN, "a.bin", "broken-deep")
	applyNodeFile(t, store, "b", nodeCN, "b.bin", "broken-short")

	errs := status.ErrorsForNode(nodeCN)
	if len(errs) != 1 {
		t.Fatalf("ErrorsForNode = %v, want one node_file error", errs)
	}
	msg := errs[0]
	if strings.Contains(msg, "\n") {
		t.Fatalf("the composed error is still multi-line: %q", msg)
	}
	if !strings.Contains(msg, "b.bin: bad path here") {
		t.Fatalf("%q: the short multi-line failure was not flattened onto one line", msg)
	}
	const head = "node_file: a.bin: "
	first := strings.SplitN(msg, "; ", 2)[0]
	if !strings.HasPrefix(first, head) {
		t.Fatalf("the first failure reads %q, want it to start with %q", first, head)
	}
	text := first[len(head):]
	if len(text) != nodeFileErrBytes || !strings.HasSuffix(text, nodeFileErrCutMark) {
		t.Fatalf("the long failure carries %d bytes (%q), want %d of text ending with %q",
			len(text), text, nodeFileErrBytes, nodeFileErrCutMark)
	}
	for _, dropped := range []string{"caused by", "third line"} {
		if strings.Contains(text, dropped) {
			t.Fatalf("the cut kept %q of the error capped at %d bytes: %q", dropped, nodeFileErrBytes, text)
		}
	}
}

// TestNodeFileFailureCutKeepsWholeRunes: the byte cap cuts on a rune boundary, so cutting
// inside a multi-byte character does not leave half of it in the operator's error.
func TestNodeFileFailureCutKeepsWholeRunes(t *testing.T) {
	text := strings.TrimPrefix(nodeFileFailure("a.bin", errors.New(strings.Repeat("あ", 100))), "a.bin: ")
	if len(text) > nodeFileErrBytes || !strings.HasSuffix(text, nodeFileErrCutMark) {
		t.Fatalf("cut text: %d bytes (%q), want at most %d ending with %q",
			len(text), text, nodeFileErrBytes, nodeFileErrCutMark)
	}
	if !utf8.ValidString(text) {
		t.Fatalf("the cut left invalid UTF-8: %q", text)
	}
}

// TestNodeFilePendingMarkClearedWhenNothingTargetsTheNode: an apply marked the node pending
// for a change whose push had not finished (Status.Delivery's Pending mark, not an error).
// The next change targets only another node, so this node's push sends it nothing — and the
// mark must go with it, because the node has no change left to receive. It is not an error
// and no other path drops it: without the clear, PendingForNode reports it forever.
func TestNodeFilePendingMarkClearedWhenNothingTargetsTheNode(t *testing.T) {
	store, _, node, status, nodeCN := nodeFileHarness(t)
	if _, ok := status.Get("node_file", nodeCN); ok {
		t.Fatal("the harness node has a recorded outcome before any entry exists")
	}
	gen := uint64(time.Now().UnixNano()) // the generation of the apply whose push had not finished
	if pushed, pending := status.Delivery("node_file", gen, []string{nodeCN}); len(pushed) != 0 || len(pending) != 1 {
		t.Fatalf("Delivery: pushed %v pending %v, want the node pending at generation %d", pushed, pending, gen)
	}

	applyNodeFile(t, store, "a", unconnectedNode, "a.bin", "missing-a") // this node's push finds no entry
	if got := status.PendingForNode(nodeCN); len(got) != 0 {
		t.Fatalf("PendingForNode = %v after a push that found no entry for the node: the pending mark lingered", got)
	}
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 0 {
		t.Fatalf("ErrorsForNode = %v, want empty", errs)
	}
	if node.count("a.bin") != 0 {
		t.Fatal("a.bin reached a node no entry targets")
	}
}

// TestNodeFileUnconfirmedMarkClearedWhenNothingTargetsTheNode: a "push not confirmed" mark
// (the queue gave up waiting behind a slower push to the node) reads as an error. A later
// push that finds no entry targeting the node leaves the node clean instead of keeping the
// unresolved attempt of an older generation.
func TestNodeFileUnconfirmedMarkClearedWhenNothingTargetsTheNode(t *testing.T) {
	store, _, _, status, nodeCN := nodeFileHarness(t)
	applyNodeFile(t, store, "a", unconnectedNode, "a.bin", "missing-a") // this node's push sends it nothing
	gen := store.Generation()
	status.recordUnconfirmed("node_file", nodeCN, gen,
		fmt.Errorf("push not confirmed within %s: an earlier push to this node is still running", pushWaitLimit))
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 {
		t.Fatalf("ErrorsForNode = %v, want the unconfirmed mark to read as an error", errs)
	}

	applyNodeFile(t, store, "b", unconnectedNode, "b.bin", "missing-b") // a later push finds no entry for this node
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 0 {
		t.Fatalf("ErrorsForNode = %v after a push that found no entry for the node: the unconfirmed mark lingered", errs)
	}
	if got := status.PendingForNode(nodeCN); len(got) != 0 {
		t.Fatalf("PendingForNode = %v, want empty", got)
	}
}

// TestNodeFileNodeTargetedAgainAfterAClear: a node whose stale error was cleared (its entry
// removed from desired) is a target again and must converge normally — the new entry lands,
// the node reads clean, and a new failure replaces the cleared outcome naming only itself.
func TestNodeFileNodeTargetedAgainAfterAClear(t *testing.T) {
	store, cp, node, status, nodeCN := nodeFileHarness(t)
	cp.upload("good", "v1")
	applyNodeFile(t, store, "a", nodeCN, "a.bin", "missing-a")
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 || !strings.Contains(errs[0], "a.bin") {
		t.Fatalf("after the apply: ErrorsForNode = %v, want one error naming a.bin", errs)
	}
	if _, err := store.Delete(t.Context(), &pbaccess.ResourceNodeFileActionDeleteArgsDTO{Name: "a"}); err != nil {
		t.Fatalf("delete node_file a: %v", err)
	}
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 0 {
		t.Fatalf("after removing the entry: ErrorsForNode = %v, want the node cleared", errs)
	}

	applyNodeFile(t, store, "b", nodeCN, "b.bin", "good")
	if node.count("b.bin") == 0 {
		t.Fatal("a node that had been cleared once never received the new entry")
	}
	if e, ok := status.Get("node_file", nodeCN); !ok || !e.OK {
		t.Fatalf("the re-targeted node's outcome = %+v (present: %v), want an OK push", e, ok)
	}
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 0 {
		t.Fatalf("ErrorsForNode = %v after the good entry landed, want empty", errs)
	}

	applyNodeFile(t, store, "c", nodeCN, "c.bin", "missing-c")
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 || !strings.Contains(errs[0], "c.bin") || strings.Contains(errs[0], "a.bin") {
		t.Fatalf("ErrorsForNode = %v, want one error naming c.bin only (the cleared a.bin must not come back)", errs)
	}
}

// TestNodeFileStaleClearKeepsANewerOutcome: the clear a push makes when it finds no entry
// for the node is a Record, and Record drops an outcome older than the one already stored.
// The outcome of a NEWER generation — a push that read a newer desired state and finished
// later — must survive an older push's clear, not be replaced by its OK.
func TestNodeFileStaleClearKeepsANewerOutcome(t *testing.T) {
	store, _, _, status, nodeCN := nodeFileHarness(t)
	// An outcome 18 minutes ahead of the wall clock, hence of a generation newer than any
	// push this test can trigger (generations are nanosecond timestamps): what a push that
	// read a newer desired state and finished later would record.
	newer := uint64(time.Now().UnixNano()) + uint64(18*time.Minute)
	status.Record("node_file", nodeCN, newer, time.Now(), errors.New("a newer push failed"))

	applyNodeFile(t, store, "a", unconnectedNode, "a.bin", "missing-a") // this node's push reads an older generation
	if errs := status.ErrorsForNode(nodeCN); len(errs) != 1 || !strings.Contains(errs[0], "a newer push failed") {
		t.Fatalf("ErrorsForNode = %v: the clear of an older generation replaced the newer outcome", errs)
	}
	if e, _ := status.Get("node_file", nodeCN); e.Generation != newer {
		t.Fatalf("the node's outcome is generation %d, want the newer one kept", e.Generation)
	}
}
