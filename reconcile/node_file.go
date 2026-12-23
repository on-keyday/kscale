package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/on-keyday/kscale/dpbroker"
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
// on a node that has the files. Note: new bytes do NOT reload every consumer.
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
func NodeFile(ctx context.Context, store NodeFileDesired, broker *dpbroker.Broker, files NodeFileContent, status *Status, logger *slog.Logger) {
	q := newPushQueue("node_file", status, store.Generation, func(dpType string, p *peer.Peer) {
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		var fails []string
		targeted := false
		c := &nodeFileClient{DataplaneServiceClient: pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))}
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
}

// nodeFileClient is one push's client to a node.
type nodeFileClient struct {
	pb.DataplaneServiceClient
	noHasFile bool // the agent predates HasFile
}

// deliver makes the node hold item's current content as save_as: it asks the node
// whether it does (HasFile) and reads and sends the content only if not. An agent that
// predates HasFile is sent every file, as before.
//
// It asks for one file at a time, right before sending it, not for all of them at the
// start of the push: two entries may name the same save_as, and then the answer for the
// second depends on whether the first was sent.
func (c *nodeFileClient) deliver(ctx context.Context, item *pbaccess.ResourceNodeFileActionGetResponseDTO, files NodeFileContent) error {
	if !c.noHasFile {
		d, err := files.Current(item.CplaneFile)
		if err != nil {
			return err
		}
		resp, err := c.HasFile(ctx, &pb.DataplaneServiceHasFileRequest{SaveAs: item.SaveAs, Digest: d.Digest, Size: d.Size})
		switch {
		case err == nil && resp.Present:
			return nil
		case err != nil && !isUnimplemented(err):
			return fmt.Errorf("ask the node for the file: %w", err)
		}
		c.noHasFile = err != nil
	}
	// The digest is that of the content read now: an upload since Current is sent as is.
	content, d, err := files.ReadCurrent(item.CplaneFile)
	if err != nil {
		return err
	}
	_, err = c.SendFile(ctx, &pb.DataplaneServiceSendFileRequest{FileName: item.SaveAs, SaveAs: item.SaveAs, Content: content, Digest: d.Digest})
	return err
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
