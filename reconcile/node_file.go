package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
)

// NodeFileDesired is the desired-state source the NodeFile controller reconciles
// (satisfied by the generated node_file store; schema.reconcile.custom keeps the loop
// hand-written here).
type NodeFileDesired interface {
	Desired() []*pbaccess.ResourceNodeFileActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// NodeFile wires the node_file reconcile loop: for each desired entry, read the named
// cplane_file from the CP file store and SendFile it to every matching node as save_as, on
// desired change, on node connect, and when the source cplane_file's content is updated
// (onCPFileUpload). Hand-written (custom) because the content is sourced from the CP file
// store rather than copied from a DTO field. Idempotent — SendFile overwrites — so a
// re-push is harmless. Note: re-shipping the bytes does NOT reload any consumer by itself.
// l4lb keeps its loaded objects until the next l4lb_object push finds their content
// changed — an explicit re-apply, or the node's next reconnect (CP restart included),
// since the CP re-pushes l4lb_object on every connect. So a new object staged here goes
// live at the latest on the next reconnect; stage it only when it is meant to run.
//
// A push sends a node EVERY entry that targets it (also when only one cplane_file was
// re-uploaded), through a pushQueue, so two pushes to a node never overlap and an older
// version of a file cannot land after a newer one. Because every push re-sends the node's
// whole target set, the node's status is the composition of every entry's latest outcome:
// it records ALL failures of the push joined (each naming its save_as), so a healthy
// entry's success never hides a failed one, and ErrorsForNode says which entry failed. A
// push that finds no entry targeting the node clears the node's stale outcome — the error
// of an entry removed from desired must not linger in ErrorsForNode / the node start gate.
func NodeFile(ctx context.Context, store NodeFileDesired, broker *dpbroker.Broker, readCPFile func(string) ([]byte, error), onCPFileUpload func(func(name string)), status *Status, logger *slog.Logger) {
	q := newPushQueue("node_file", status, store.Generation, func(dpType string, p *peer.Peer) {
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		var errs []error
		targeted := false
		for _, item := range store.Desired() {
			if !nodeFileTargets(broker, item.Node, dpType, p) {
				continue
			}
			targeted = true
			content, err := readCPFile(item.CplaneFile)
			if err != nil {
				logger.Error("reconcile node_file: read cplane file", "cplane_file", item.CplaneFile, "error", err)
				errs = append(errs, fmt.Errorf("%s: %w", item.SaveAs, err))
				continue
			}
			c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
			if _, err := c.SendFile(ctx, &pb.DataplaneServiceSendFileRequest{FileName: item.SaveAs, SaveAs: item.SaveAs, Content: content}); err != nil {
				logger.Error("reconcile node_file: SendFile failed", "node", p.CommonName(), "save_as", item.SaveAs, "error", err)
				errs = append(errs, fmt.Errorf("%s: %w", item.SaveAs, err))
			}
		}
		if !targeted {
			// Nothing targets this node (anymore): an outcome recorded for an older set
			// is stale — replace a failed one with OK instead of leaving its error.
			if e, ok := status.Get("node_file", p.CommonName()); ok && !e.OK {
				status.Record("node_file", p.CommonName(), gen, time.Now(), nil)
			}
			return
		}
		status.Record("node_file", p.CommonName(), gen, time.Now(), errors.Join(errs...))
	})
	store.OnChange(func() { broker.ForEachNode(q.Push) })
	broker.OnConnect(q.Push) // converge the (re)connected node to its desired files
	onCPFileUpload(func(name string) {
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

// nodeFileTargets reports whether a node_file selector targets p. Besides the per-node
// reconcile selectors it accepts "*/*", which broker.ResolveAll (what the change path
// used before pushes were per node) treats as every node.
func nodeFileTargets(broker *dpbroker.Broker, selector, dpType string, p *peer.Peer) bool {
	return selector == "*/*" || broker.MatchSpecificity(selector, dpType, p) > 0
}
