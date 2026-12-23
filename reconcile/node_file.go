package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/cplanefile"
)

// NodeFileDesired is the desired-state source the NodeFile controller reconciles
// (satisfied by the generated node_file store; schema.reconcile.custom keeps the loop
// hand-written here).
type NodeFileDesired interface {
	Desired() []*pbaccess.ResourceNodeFileActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// NodeFileContent is where NodeFile takes the files from (cplanefile.Store).
type NodeFileContent interface {
	// Current describes a file's current content without reading it.
	Current(name string) (cplanefile.Descriptor, error)
	// ReadCurrent returns the current content and its descriptor.
	ReadCurrent(name string) ([]byte, cplanefile.Descriptor, error)
	OnUpload(func(name string))
}

// NodeFile wires the node_file reconcile loop: for each desired entry, read the named
// cplane_file from the CP file store and deliver it to every matching node as save_as
// (nodeFileClient.deliver: the content goes only to a node that does not hold it), on desired
// change, on node connect, and when the source cplane_file's content is updated
// (OnUpload). Hand-written (custom) because the content is sourced from the CP file
// store rather than copied from a DTO field. A re-push is harmless: it changes nothing
// on a node that has the files.
//
// Every check, the nodes are pushed again, which finds a file that was removed or edited
// on the node since: it is sent again, and the log says so (a node that cannot be
// repaired has the error in its status). It also tries a failed push again. Left out are
// a node whose agent predates HasFile, which would be sent every file, and one with two
// entries for a save_as, where each push may replace the file with the other entry's.
// So whatever else writes a declared file (dp-file send, acme obtain, an agent of
// another app that shares the file store) is undone by the next check.
//
// Note: new bytes do NOT reload every consumer.
// l4lb keeps its loaded objects until the next l4lb_object push finds their content
// changed — an explicit re-apply, or the node's next reconnect (CP restart included),
// since the CP re-pushes l4lb_object on every connect. So a new object staged here goes
// live at the latest on the next reconnect; stage it only when it is meant to run.
//
// A push goes through EVERY entry that targets the node (also when only one cplane_file
// was re-uploaded), through a pushQueue, so two pushes to a node never overlap and an older
// version of a file cannot land after a newer one. Because every push covers the node's
// whole target set, the node's status is the composition of every entry's latest outcome:
// it records ALL failures of the push, each named by its save_as (pushFailures), so a
// healthy entry's success never hides a failed one, and ErrorsForNode says which entry
// failed. That composed message is one line and bounded — the first nodeFileErrEntries
// failures (sorted by save_as) are named, the rest counted, and each error text flattened
// and cut — because it is shown verbatim in `node list`, in the node start gate and in the
// apply feedback, where a message that grows with the entry count or carries a multi-line
// SendFile error reads as noise. The full error of every failed entry stays in the log line
// the push writes. A push that finds no entry targeting the node clears the node's stale
// outcome — the error of an entry removed from desired must not linger in ErrorsForNode /
// the node start gate — and it clears only the outcome it just read
// (Status.ClearFailureIfUnchanged), not whatever the node's entry holds by the time it
// writes: pushes are queued per connection while the status is keyed by the node's CN, so
// a reconnect runs an older connection's push and the new one at the same time, and the
// failure the older one recorded at the generation this push read is not a stale leftover
// for this push to drop.
func NodeFile(ctx context.Context, store NodeFileDesired, broker *dpbroker.Broker, files NodeFileContent, status *Status, logger *slog.Logger, check time.Duration) {
	conns := &fileConns{m: map[*peer.Peer]*fileConn{}}
	q := newPushQueue("node_file", status, store.Generation, func(dpType string, p *peer.Peer) {
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		var fails []string
		targeted := false
		conn := conns.of(p)
		defer conn.pushed.Store(true)
		c := &nodeFileClient{DataplaneServiceClient: pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)), conn: conn, logger: logger.With("node", p.CommonName())}
		for _, item := range store.Desired() {
			if !nodeFileTargets(broker, item.Node, dpType, p) {
				continue
			}
			targeted = true
			if err := c.deliver(ctx, item, files); err != nil {
				logger.Error("reconcile node_file: delivery failed", "node", p.CommonName(), "save_as", item.SaveAs, "cplane_file", item.CplaneFile, "error", err)
				fails = append(fails, nodeFileFailure(item.SaveAs, err))
			}
		}
		if !targeted {
			// Nothing targets this node (anymore): an outcome recorded for an older set
			// is stale — replace a failed one with OK instead of leaving its error. The
			// clear is a compare-and-set on the outcome just read, not a read and then a
			// Record: pushes are queued per connection while Status is keyed by the node's
			// CN, so a reconnect leaves an older connection's push free to record its own
			// failure at the generation this push read, and a clear that ignores what the
			// node's entry says by now would record over it.
			if e, ok := status.Get("node_file", p.CommonName()); ok && !e.OK {
				status.ClearFailureIfUnchanged("node_file", p.CommonName(), gen, e)
			}
			return
		}
		status.Record("node_file", p.CommonName(), gen, time.Now(), pushFailures(fails))
	})
	store.OnChange(func() { broker.ForEachNode(q.Push) })
	broker.OnConnect(q.Push) // converge the (re)connected node to its desired files
	files.OnUpload(func(name string) {
		// The staged cplane_file `name` was (re)uploaded; re-push every node with a
		// node_file entry sourced from it so the new bytes land on the node.
		items := store.Desired()
		broker.ForEachNode(func(dpType string, p *peer.Peer) {
			for _, item := range items {
				if item.CplaneFile == name && nodeFileTargets(broker, item.Node, dpType, p) {
					q.Push(dpType, p)
					return
				}
			}
		})
	})
	safe.Go(logger, "node_file-check", func() {
		t := time.NewTicker(check)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			conns.retain(func() []*peer.Peer { return broker.List("*") })
			items := store.Desired()
			broker.ForEachNode(func(dpType string, p *peer.Peer) {
				if conns.of(p).checkable() && nodeFilesCheckable(items, func(node string) bool { return nodeFileTargets(broker, node, dpType, p) }) {
					safe.Go(logger, "node_file-push", func() { q.Push(dpType, p) }) // one that hangs must not hold up the others
				}
			})
		}
	})
}

// nodeFilesCheckable reports whether items has entries for a node, no two of them with
// the same save_as (the agent stores a file under its last path element).
func nodeFilesCheckable(items []*pbaccess.ResourceNodeFileActionGetResponseDTO, targets func(node string) bool) bool {
	seen := map[string]bool{}
	for _, item := range items {
		if !targets(item.Node) {
			continue
		}
		name := filepath.Base(item.SaveAs)
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	return len(seen) > 0
}

// fileConn is what the pushes on one connection learned about the node.
type fileConn struct {
	noHasFile atomic.Bool // the agent predates HasFile
	pushed    atomic.Bool // a push has finished, so noHasFile is known if it asked
	mu        sync.Mutex
	held      map[string]string // file name -> digest the node had, or was sent, last
}

// checkable reports whether a push now would send only what the node lacks.
func (c *fileConn) checkable() bool { return c.pushed.Load() && !c.noHasFile.Load() }

// hold notes that the node holds digest as saveAs and returns what it held before.
func (c *fileConn) hold(saveAs, digest string) (before string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held == nil {
		c.held = map[string]string{}
	}
	name := filepath.Base(saveAs) // as the agent stores it
	before = c.held[name]
	c.held[name] = digest
	return before
}

// fileConns keeps a fileConn per connection.
type fileConns struct {
	mu sync.Mutex
	m  map[*peer.Peer]*fileConn
}

func (c *fileConns) of(p *peer.Peer) *fileConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[p] == nil {
		c.m[p] = &fileConn{}
	}
	return c.m[p]
}

// retain forgets the connections that are not in list(). It lists under the lock: with a
// list from before, it would forget a node that connected and was pushed to since.
func (c *fileConns) retain(list func() []*peer.Peer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := list()
	maps.DeleteFunc(c.m, func(p *peer.Peer, _ *fileConn) bool { return !slices.Contains(live, p) })
}

// nodeFileClient is one push's client to a node.
type nodeFileClient struct {
	pb.DataplaneServiceClient
	conn   *fileConn
	logger *slog.Logger
}

// deliver makes the node hold item's current content as save_as: it asks the node
// whether it does (HasFile) and reads and sends the content only if not. An agent that
// predates HasFile is sent every file, as before.
//
// It asks for one file at a time, right before sending it, not for all of them at the
// start of the push: two entries may name the same save_as, and then the answer for the
// second depends on whether the first was sent.
func (c *nodeFileClient) deliver(ctx context.Context, item *pbaccess.ResourceNodeFileActionGetResponseDTO, files NodeFileContent) error {
	d, err := files.Current(item.CplaneFile)
	if err != nil {
		return err
	}
	return c.put(ctx, item.SaveAs, d, false, func() ([]byte, cplanefile.Descriptor, error) { return files.ReadCurrent(item.CplaneFile) })
}

// put makes the node hold the described content as saveAs, reading and sending it only
// if the node does not. read may return newer content than d describes, with its own
// descriptor.
func (c *nodeFileClient) put(ctx context.Context, saveAs string, d cplanefile.Descriptor, private bool, read func() ([]byte, cplanefile.Descriptor, error)) error {
	if !c.conn.noHasFile.Load() {
		resp, err := c.HasFile(ctx, &pb.DataplaneServiceHasFileRequest{SaveAs: saveAs, Digest: d.Digest, Size: d.Size, Private: private})
		switch {
		case err == nil && resp.Present:
			c.conn.hold(saveAs, d.Digest)
			return nil
		case err == nil:
			if c.conn.hold(saveAs, "") == d.Digest {
				c.logger.Warn("reconcile: a file on the node was removed or changed there; sending it again", "save_as", saveAs, "digest", d.Digest)
			}
		case !isUnimplemented(err):
			return fmt.Errorf("ask the node for the file: %w", err)
		default:
			c.conn.noHasFile.Store(true)
		}
	}
	content, d, err := read()
	if err != nil {
		return err
	}
	if _, err := c.SendFile(ctx, &pb.DataplaneServiceSendFileRequest{FileName: saveAs, SaveAs: saveAs, Content: content, Digest: d.Digest, Private: private}); err != nil {
		return err
	}
	c.conn.hold(saveAs, d.Digest)
	return nil
}

// nodeFileTargets reports whether a node_file selector targets p. Besides the per-node
// reconcile selectors it accepts "*/*", which broker.ResolveAll (what the change path
// used before pushes were per node) treats as every node.
func nodeFileTargets(broker *dpbroker.Broker, selector, dpType string, p *peer.Peer) bool {
	return selector == "*/*" || broker.MatchSpecificity(selector, dpType, p) > 0
}

// How much of a push's failures the recorded outcome spells out: nodeFileErrEntries named
// failures, the rest counted, each contributing at most nodeFileErrBytes bytes of error
// text. The composed message is operator-facing (see NodeFile), so it must stay readable
// however many entries failed and however long one SendFile error is.
const (
	nodeFileErrEntries = 5
	nodeFileErrBytes   = 200
	nodeFileErrCutMark = "..."
)

// nodeFileFailure renders one failed entry of a push as "save_as: error": the error on a
// single line (newlines become spaces) and no longer than nodeFileErrBytes, cut with "..."
// where text was dropped. The push logs each failure in full, so nothing is lost — this is
// only the text the node's status carries.
func nodeFileFailure(saveAs string, err error) string {
	msg := err.Error()
	msg = strings.ReplaceAll(msg, "\r\n", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	if len(msg) > nodeFileErrBytes {
		cut := nodeFileErrBytes - len(nodeFileErrCutMark)
		// Back off to a rune boundary so a cut in the middle of a multi-byte character
		// leaves valid text.
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + nodeFileErrCutMark
	}
	return saveAs + ": " + msg
}

// pushFailures composes a push's failed entries (nodeFileFailure's shape) into the one
// error to record, or nil when the push succeeded: "a.bin: ...; c.bin: ...", sorted so the
// same failure set reads the same way on every push (the desired set has no order of its
// own), and past nodeFileErrEntries named failures, "; and N more" for the rest.
//
// It is plain text, not a joined error tree: Status keeps only the message, and nothing
// inspects these errors with errors.Is / errors.As (checked across the repo), so the
// wrapping errors.Join would carry is of no use here.
func pushFailures(fails []string) error {
	switch len(fails) {
	case 0:
		return nil
	case 1:
		return errors.New(fails[0])
	}
	slices.Sort(fails)
	if extra := len(fails) - nodeFileErrEntries; extra > 0 {
		fails = append(fails[:nodeFileErrEntries], fmt.Sprintf("and %d more", extra))
	}
	return errors.New(strings.Join(fails, "; "))
}
