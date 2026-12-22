package reconcile

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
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
// them when it connects, the changed ones when they change, and on the tick what
// failed before. After a delivery the node reloads its TLS certificates.
//
// A failed reload is recorded as withheld, not as a failed push: the files are on
// the node, and the reload also fails when popcache_config or an edge_site names
// other files that are missing. A failed push would keep the node from starting.
// So would one stored certificate that cannot be read, on every node: withheld too.
//
// A file somebody removes from a connected node is not noticed: it is sent again
// when the node reconnects, or when a reload fails.
//
// Files of a deleted certificate stay on the nodes: popcache_config or an edge_site
// may still name them.
func EdgeCertificates(ctx context.Context, src EdgeCertificateSource, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick time.Duration) {
	var mu sync.Mutex
	sent := map[*peer.Peer]map[string][sha256.Size]byte{} // file name -> content the node has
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
		mu.Lock()
		has := sent[p]
		mu.Unlock()
		now := make(map[string][sha256.Size]byte, len(files))
		streams := rpc.NewTrsfStreamSource(p.Streams(), logger)
		for _, f := range files {
			sum := sha256.Sum256(f.Content)
			if has[f.Name] != sum {
				if _, err := pb.NewDataplaneServiceClient(streams).SendFile(ctx, &pb.DataplaneServiceSendFileRequest{FileName: f.Name, SaveAs: f.Name, Content: f.Content, Private: true}); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", f.Name, err))
					continue
				}
			}
			now[f.Name] = sum
		}
		mu.Lock()
		if slices.Contains(broker.List("popcache"), p) { // OnDisconnect has yet to run
			sent[p] = now
		}
		mu.Unlock()
		if len(now) > 0 {
			if _, err := pb.NewPopcacheControlServiceClient(streams).ReloadTlsCert(ctx, &wkt.Empty{}); err != nil {
				withheld[EdgeCertificateReload] = err.Error()
				mu.Lock()
				delete(sent, p) // the next push sends the files again
				mu.Unlock()
			}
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
	pushAll := func(due func(cn string) bool) {
		var wg sync.WaitGroup
		for _, p := range broker.List("popcache") {
			if due(p.CommonName()) {
				wg.Add(1)
				safe.Go(logger, EdgeCertificateResource+"-push", func() {
					defer wg.Done()
					q.Push("popcache", p)
				})
			}
		}
		wg.Wait()
	}
	src.OnChange(func() { pushAll(func(string) bool { return true }) })
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpbroker.Matches("popcache", dpType) {
			q.Push(dpType, p)
		}
	})
	broker.OnDisconnect(func(_ string, p *peer.Peer) {
		mu.Lock()
		delete(sent, p)
		mu.Unlock()
	})
	safe.Go(logger, EdgeCertificateResource, func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pushAll(func(cn string) bool {
					return status.NodeError(EdgeCertificateResource, cn) != nil || len(status.WithheldOn(EdgeCertificateResource, cn)) > 0
				})
			}
		}
	})
}
