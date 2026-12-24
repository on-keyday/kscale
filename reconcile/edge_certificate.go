package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/edgecertificate"
)

// EdgeCertificateResource is the Status key EdgeCertificates records under.
const EdgeCertificateResource = "edge_certificate"

// EdgeCertificateReload is the Status.Withheld item for a node that has the files
// but did not load every certificate it is configured with.
const EdgeCertificateReload = "reload"

// EdgeCertificateUnread is the item for a certificate the control plane could not
// read from its own storage: the other certificates went out.
const EdgeCertificateUnread = "unread"

const edgeCertificatePushTimeout = 30 * time.Second

// EdgeCertificateSource is what EdgeCertificates delivers (edgecertificate.Renewer).
type EdgeCertificateSource interface {
	Files() ([]edgecertificate.File, error)
	OnChange(func())
	Generation() uint64
}

// EdgeCertificates keeps every popcache node supplied with the certificates: all of
// them when it connects and when one changes, on the tick what failed before, and
// every check all of them again, which finds a file removed or edited on the node. A
// file the node holds already is not sent (nodeFileClient.put). An agent that predates
// HasFile is sent all of them on each push, the tick's included, and is left out of the
// check. The node reloads its TLS certificates after a push that sent it a file, and
// otherwise only if it has not loaded what it holds on this connection: the first push
// after a connect (the file may have come another way), and after a reload that failed.
//
// A failed reload is recorded as withheld, not as a failed push: the files are on
// the node, and the reload also fails when popcache_config or an edge_site names
// other files that are missing. A failed push would keep the node from starting.
// So would one stored certificate that cannot be read, on every node: withheld too.
//
// Files of a deleted certificate stay on the nodes: popcache_config or an edge_site
// may still name them.
func EdgeCertificates(ctx context.Context, src EdgeCertificateSource, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick, check time.Duration) {
	conns := &fileConns{m: map[*peer.Peer]*fileConn{}}
	q := newPushQueue(EdgeCertificateResource, status, src.Generation, func(_ string, p *peer.Peer) {
		gen, cn := src.Generation(), p.CommonName() // the generation before Files()
		ctx, cancel := context.WithTimeout(ctx, edgeCertificatePushTimeout)
		defer cancel()
		withheld := map[string]string{}
		var errs []error
		files, err := src.Files()
		if err != nil {
			withheld[EdgeCertificateUnread] = err.Error()
		}
		delivered := map[string]string{} // name -> digest
		conn := conns.of(p)
		defer conn.pushed.Store(true)
		streams := rpc.NewTrsfStreamSource(p.Streams(), logger)
		c := &nodeFileClient{DataplaneServiceClient: pb.NewDataplaneServiceClient(streams), conn: conn, logger: logger.With("node", cn)}
		for _, f := range files {
			d := cplanefile.Descriptor{Digest: cplanefile.Digest(f.Content), Size: int64(len(f.Content))}
			if err := c.put(ctx, f.Name, d, true, func() ([]byte, cplanefile.Descriptor, error) { return f.Content, d, nil }); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f.Name, err))
				continue
			}
			delivered[f.Name] = d.Digest
		}
		if len(delivered) > 0 && (c.sent || !conn.hasLoaded(delivered)) {
			if _, err := pb.NewPopcacheControlServiceClient(streams).ReloadTlsCert(ctx, &wkt.Empty{}); err != nil {
				withheld[EdgeCertificateReload] = err.Error()
				delivered = nil
			}
			conn.setLoaded(delivered)
		}
		err = errors.Join(errs...)
		if err != nil {
			logger.Error("reconcile edge_certificate: delivery failed", "node", cn, "error", err)
		}
		status.SetWithheld(EdgeCertificateResource, cn, gen, withheld)
		status.Record(EdgeCertificateResource, cn, gen, time.Now(), err)
	})
	// Each node on its own: one that hangs must not keep a renewed certificate from
	// the others.
	src.OnChange(func() {
		var wg sync.WaitGroup
		for _, p := range broker.List("popcache") {
			wg.Add(1)
			safe.Go(logger, EdgeCertificateResource+"-push", func() {
				defer wg.Done()
				q.Push("popcache", p)
			})
		}
		wg.Wait()
	})
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpbroker.Matches("popcache", dpType) {
			q.Push(dpType, p)
		}
	})
	safe.Go(logger, EdgeCertificateResource, func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		checked := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				conns.retain(func() []*peer.Peer { return broker.List("popcache") })
				all := now.Sub(checked) >= check-tick/2 // ticks are not exact
				if all {
					checked = now
				}
				for _, p := range broker.List("popcache") {
					conn, cn := conns.of(p), p.CommonName()
					if all && conn.checkable() || status.NodeError(EdgeCertificateResource, cn) != nil || len(status.WithheldOn(EdgeCertificateResource, cn)) > 0 {
						conn.goPush(logger, EdgeCertificateResource+"-push", func() { q.Push("popcache", p) })
					}
				}
			}
		}
	})
}
