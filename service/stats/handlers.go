// Package stats holds the control plane's per-node stat cache and the business
// behind StatsService. The cache is fed by the southbound StreamStats reporting
// path (a collector opens StreamStats on each node and stores the latest batch);
// get/watch read the cache, and transfer_state is a direct GetTransferState pull
// kept for debugging.
package stats

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/trsf/proxy"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	"golang.org/x/sync/errgroup"
)

// Cache holds the latest reported StatBatch per node (by common name).
type Cache struct {
	mu       sync.Mutex
	latest   map[string]*pbstat.StatBatch
	received map[string]time.Time // when latest arrived
}

func NewCache() *Cache {
	return &Cache{latest: map[string]*pbstat.StatBatch{}, received: map[string]time.Time{}}
}

func (c *Cache) Set(commonName string, b *pbstat.StatBatch) {
	c.mu.Lock()
	c.latest[commonName] = b
	c.received[commonName] = time.Now()
	c.mu.Unlock()
}

// ReceivedAt returns when a node's latest batch arrived; the zero time when there is none.
// The cache keeps a batch for as long as the node is connected, also when no more come.
func (c *Cache) ReceivedAt(commonName string) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.received[commonName]
}

// Delete drops a node's cached stats (called when it disconnects so the cache
// does not accumulate dead nodes).
func (c *Cache) Delete(commonName string) {
	c.mu.Lock()
	delete(c.latest, commonName)
	delete(c.received, commonName)
	c.mu.Unlock()
}

// Get returns one node's latest batch (empty if none reported yet).
func (c *Cache) Get(commonName string) *pbstat.StatBatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.latest[commonName]; b != nil {
		return b
	}
	return &pbstat.StatBatch{}
}

// Build returns the build a node reported in its latest batch (Stats.build), or
// nil when it reported none — an agent from before the field, or no batch yet on
// connection connID. The batch must come from connID (the collector stamps it
// into Connection.ConnId): the cache is keyed by common name and a reconnect
// keeps the old connection's batch until the new one reports, so without this an
// agent restarted on a new binary would show its OLD build until then — or for
// good, if its new stat stream never opens.
func (c *Cache) Build(commonName, connID string) *pbstat.BuildStat {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.latest[commonName]; b != nil {
		for _, st := range b.Stats {
			if st != nil && st.Build != nil && st.Connection != nil && st.Connection.ConnId == connID {
				return st.Build
			}
		}
	}
	return nil
}

// ContainerRuntime returns what a node reported in its latest batch about its container
// runtime, or nil: not a workload node, an agent that predates it, or, as for Build, no
// batch yet on connection connID.
func (c *Cache) ContainerRuntime(commonName, connID string) *pbstat.ContainerRuntimeStat {
	for _, st := range c.Get(commonName).Stats {
		if st != nil && st.ContainerRuntime != nil && st.Connection != nil && st.Connection.ConnId == connID {
			return st.ContainerRuntime
		}
	}
	return nil
}

// HostSpec returns the host spec (CPU count, memory) in a node's latest batch, or
// nil when there is none: not connected, no batch yet, or an agent that predates
// sending it.
func (c *Cache) HostSpec(commonName string) *pbstat.HostSpecStat {
	for _, st := range c.Get(commonName).Stats {
		if st != nil && st.HostSpec != nil {
			return st.HostSpec
		}
	}
	return nil
}

// All merges every node's latest batch into one (sorted by node for stability).
func (c *Cache) All() *pbstat.StatBatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	names := make([]string, 0, len(c.latest))
	for n := range c.latest {
		names = append(names, n)
	}
	sort.Strings(names)
	out := &pbstat.StatBatch{}
	for _, n := range names {
		if b := c.latest[n]; b != nil {
			out.Stats = append(out.Stats, b.Stats...)
		}
	}
	return out
}

type Handlers struct {
	pb.UnimplementedStatsServiceServer
	Cache  *Cache
	Broker *dpbroker.Broker
	Logger *slog.Logger
	// SelfGatherer, if set, is the control plane's OWN prometheus registry (drift
	// gauge etc.). ScrapeMetrics returns it for the sentinel common_name
	// "controlplane", so the metrics gateway can pull CP metrics over the same
	// authenticated transport — the CP needs no plain metrics port.
	SelfGatherer prometheus.Gatherer
}

// SelfMetricsTarget is the ScrapeMetrics common_name that returns the CP's own
// metrics (rather than a dataplane node's).
const SelfMetricsTarget = "controlplane"

var _ pb.StatsServiceServer = (*Handlers)(nil)

// snapshot returns the latest batches of the nodes selector matches: "" or "*" for all,
// else what dpbroker.ResolveAll takes. It is an error when no connected node matches.
func (h *Handlers) snapshot(selector string) (*pbstat.StatBatch, error) {
	if selector == "" || selector == "*" {
		return h.Cache.All(), nil
	}
	peers, err := h.Broker.ResolveAll(selector)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(peers))
	for i, p := range peers {
		names[i] = p.CommonName()
	}
	sort.Strings(names)
	out := &pbstat.StatBatch{}
	for _, n := range slices.Compact(names) {
		out.Stats = append(out.Stats, h.Cache.Get(n).Stats...)
	}
	return out, nil
}

func (h *Handlers) Get(ctx context.Context, req *pbaccess.ResourceStatsActionGetArgsDTO) (*pbstat.StatBatch, error) {
	return h.snapshot(req.CommonName)
}

func (h *Handlers) Watch(ctx context.Context, req *pbaccess.ResourceStatsActionWatchArgsDTO, stream *pb.StatsServiceWatchServerStream) error {
	interval := req.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		batch, err := h.snapshot(req.CommonName)
		if err != nil {
			batch = &pbstat.StatBatch{} // the node may (re)connect while the stream is open
		}
		if err := stream.Send(batch); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

const (
	// maxNodesAtOnce bounds how many nodes one ScrapeMetrics reads at the same time.
	maxNodesAtOnce = 16
	// maxMetricsResponse bounds a node's answer to a scrape, HTTP header included. It is
	// well above what a node reports; more is an error, since the part before the cut would
	// pass for all of it.
	maxMetricsResponse = 16 << 20
)

// nodeScrapeTimeout bounds the scrape of one node. The caller's own deadline does not
// travel with the RPC, and ends usually earlier.
var nodeScrapeTimeout = 10 * time.Second

// ScrapeMetrics dials the node's prometheus /metrics over the encrypted transport
// (a StreamMagicHTTP proxy stream routed to the node's metrics listener) and
// returns the exposition text — the control-plane side of /metrics-over-transport.
// It fails if no node that the selector matches could be read.
func (h *Handlers) ScrapeMetrics(ctx context.Context, req *pbaccess.ResourceStatsActionScrapeMetricsArgsDTO) (*pbaccess.ResourceStatsActionScrapeMetricsResponseDTO, error) {
	if req.CommonName == SelfMetricsTarget {
		text, err := gatherToText(h.SelfGatherer)
		if err != nil {
			return nil, err
		}
		return &pbaccess.ResourceStatsActionScrapeMetricsResponseDTO{Metrics: text}, nil
	}
	peers, err := h.Broker.ResolveAll(req.CommonName)
	if err != nil {
		return nil, err
	}
	texts, errs := make([]string, len(peers)), make([]error, len(peers))
	var g errgroup.Group
	g.SetLimit(maxNodesAtOnce)
	for i, p := range peers {
		g.Go(func() error {
			if texts[i], errs[i] = scrapeOverTransport(ctx, p); errs[i] != nil {
				errs[i] = fmt.Errorf("%s: %w", p.CommonName(), errs[i])
			}
			return nil
		})
	}
	_ = g.Wait()
	if !slices.Contains(errs, nil) {
		return nil, errors.Join(errs...)
	}
	multi := len(peers) > 1
	var out strings.Builder
	for i, p := range peers {
		if errs[i] != nil {
			h.Logger.Error("scrape-metrics", "node", p.CommonName(), "error", errs[i])
			fmt.Fprintf(&out, "# node: %s: not read: %q\n", p.CommonName(), errs[i].Error())
			continue
		}
		if multi { // label each node's block so a fan-out scrape is readable
			fmt.Fprintf(&out, "# node: %s\n", p.CommonName())
		}
		out.WriteString(texts[i])
		if multi && !strings.HasSuffix(texts[i], "\n") {
			out.WriteByte('\n')
		}
	}
	return &pbaccess.ResourceStatsActionScrapeMetricsResponseDTO{Metrics: out.String()}, nil
}

// scrapeOverTransport dials one node's /metrics over the encrypted transport (the
// StreamMagicHTTP proxy) and returns its exposition text.
func scrapeOverTransport(ctx context.Context, p *peer.Peer) (_ string, err error) {
	ctx, cancel := context.WithTimeout(ctx, nodeScrapeTimeout)
	defer cancel()
	dialer := proxy.NewDialerWrapper(ctx, p.Streams())
	conn, err := dialer.DialContext(ctx, "tcp", "/metrics")
	if err != nil {
		return "", fmt.Errorf("dial metrics: %w", err)
	}
	defer conn.Close()
	defer func() {
		if c, ok := conn.(interface{ CloseRead() error }); ok && err != nil {
			c.CloseRead()
		}
	}()
	// The conn does not know ctx: end what it waits for when ctx ends.
	defer context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })()
	httpReq, err := http.NewRequestWithContext(ctx, "GET", "http://node/metrics", nil)
	if err != nil {
		return "", err
	}
	if err := httpReq.Write(conn); err != nil {
		return "", fmt.Errorf("write metrics request: %w", err)
	}
	return readMetricsResponse(conn, httpReq, maxMetricsResponse)
}

// readMetricsResponse reads the answer to req from r, at most limit bytes of it.
func readMetricsResponse(r io.Reader, req *http.Request, limit int64) (string, error) {
	resp, err := http.ReadResponse(bufio.NewReader(&cappedReader{r: r, limit: limit, left: limit}), req)
	if err != nil {
		return "", fmt.Errorf("read metrics response: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the node answered the scrape with HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read metrics: %w", err)
	}
	return string(body), nil
}

// cappedReader fails once limit bytes were read. io.LimitReader would report an end.
type cappedReader struct {
	r           io.Reader
	limit, left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, fmt.Errorf("the node's metrics are over the limit of %d bytes", c.limit)
	}
	n, err := c.r.Read(p[:min(int64(len(p)), c.left)])
	c.left -= int64(n)
	return n, err
}

// gatherToText renders a prometheus Gatherer to text-format exposition.
func gatherToText(g prometheus.Gatherer) (string, error) {
	if g == nil {
		return "", nil
	}
	mfs, err := g.Gather()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			return "", err
		}
	}
	return buf.String(), nil
}

func (h *Handlers) TransferState(ctx context.Context, req *pbaccess.ResourceStatsActionTransferStateArgsDTO) (*pbaccess.ResourceStatsActionTransferStateResponseDTO, error) {
	peers, err := h.Broker.ResolveAll(req.CommonName)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	for _, p := range peers {
		fmt.Fprintf(&out, "=== %s ===\n", p.CommonName())
		c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), h.Logger))
		resp, err := c.GetTransferState(ctx, &wkt.Empty{})
		if err != nil {
			fmt.Fprintf(&out, "error: %v\n", err)
			continue
		}
		fmt.Fprintf(&out, "%+v\n", resp.State)
	}
	return &pbaccess.ResourceStatsActionTransferStateResponseDTO{Result: out.String()}, nil
}
