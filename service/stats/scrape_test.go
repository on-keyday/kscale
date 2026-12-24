package stats

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/trsf/proxy"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// endless is a response without an end; it counts what is read of it.
type endless struct {
	head io.Reader
	read int64
}

func (e *endless) Read(p []byte) (int, error) {
	n, _ := e.head.Read(p)
	for ; n < len(p); n++ {
		p[n] = 'x'
	}
	e.read += int64(n)
	return n, nil
}

// Neither the body nor the header of a node's answer is read past the limit.
func TestMetricsResponseLimit(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://node/metrics", nil)
	const limit = 100_000
	for name, head := range map[string]string{
		"body":   "HTTP/1.1 200 OK\r\n\r\n",
		"length": "HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\n",
		"header": "HTTP/1.1 200 OK\r\nX: ",
	} {
		r := &endless{head: strings.NewReader(head)}
		text, err := readMetricsResponse(r, req, limit)
		if err == nil || !strings.Contains(err.Error(), "over the limit") || text != "" {
			t.Errorf("%s: %d bytes, %v", name, len(text), err)
		}
		if r.read > limit {
			t.Errorf("%s: read %d bytes, the limit is %d", name, r.read, limit)
		}
	}
	const fits = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nup 1"
	if text, err := readMetricsResponse(strings.NewReader(fits), req, int64(len(fits))); err != nil || text != "up 1" {
		t.Errorf("exactly the limit: %q, %v", text, err)
	}
	if text, err := readMetricsResponse(strings.NewReader(fits), req, int64(len(fits))-1); err == nil {
		t.Errorf("one byte over: %q", text)
	}
}

type nodeClient struct {
	conn nodeConn
	mux  trsf.Multiplexer
}

func (n nodeClient) Connection() objproto.Connection { return n.conn }
func (n nodeClient) Streams() trsf.Multiplexer       { return n.mux }

type nodeConn struct {
	objproto.Connection
	done chan struct{}
}

func (c nodeConn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (c nodeConn) Done() <-chan struct{} { return c.done }

// connectNode adds a node that serves /metrics with h over its transport.
func connectNode(t *testing.T, b *dpbroker.Broker, cn string, h http.HandlerFunc) {
	t.Helper()
	near, far := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, near, far)
	lis := proxy.NewTransferProxyListener(t.Context())
	go (&http.Server{Handler: h}).Serve(lis)
	go func() {
		for {
			stream, err := far.AcceptBidirectionalStream(t.Context())
			if err != nil {
				return
			}
			if _, err := rpc.DecodeMagic(t.Context(), stream); err == nil {
				_ = lis.Send(stream)
			}
		}
	}()
	c := nodeClient{conn: nodeConn{done: make(chan struct{})}, mux: near}
	t.Cleanup(func() { close(c.conn.done) })
	b.Add("net", peer.NewPeer(c, access.NewContextCollector().CollectUser(
		access.NewUserContext(access.NewRootAuthority(cn), nil))))
}

func setNodeScrapeTimeout(t *testing.T, d time.Duration) {
	old := nodeScrapeTimeout
	nodeScrapeTimeout = d
	t.Cleanup(func() { nodeScrapeTimeout = old })
}

// A node that cannot be read is an error of its scrape, and not an empty answer; in a
// scrape of several it costs only its own part.
func TestScrapeMetricsOfABadNode(t *testing.T) {
	setNodeScrapeTimeout(t, time.Second)
	h := &Handlers{Broker: dpbroker.New(), Logger: slog.New(slog.DiscardHandler)}
	connectNode(t, h.Broker, "good.net.example", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "up 1\n") })
	connectNode(t, h.Broker, "failing.net.example", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "collector", 500) })
	connectNode(t, h.Broker, "stuck.net.example", func(_ http.ResponseWriter, r *http.Request) { <-t.Context().Done() })
	scrape := func(selector string) (string, error) {
		resp, err := h.ScrapeMetrics(t.Context(), &pbaccess.ResourceStatsActionScrapeMetricsArgsDTO{CommonName: selector})
		if err != nil {
			return "", err
		}
		return resp.Metrics, nil
	}
	if text, err := scrape("good"); err != nil || text != "up 1\n" {
		t.Errorf("good: %q, %v", text, err)
	}
	if text, err := scrape("failing"); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("failing: %q, %v", text, err)
	}
	if text, err := scrape("stuck"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("stuck: %q, %v", text, err)
	}
	text, err := scrape("*")
	if err != nil || !strings.Contains(text, "# node: good.net.example\nup 1\n") ||
		!strings.Contains(text, "# node: stuck.net.example: not read: ") || !strings.Contains(text, "# node: failing.net.example: not read: ") {
		t.Errorf("all: %q, %v", text, err)
	}
}

// A node that sends without end is cut off, and told to stop.
func TestScrapeMetricsOfAnEndlessNode(t *testing.T) {
	h := &Handlers{Broker: dpbroker.New(), Logger: slog.New(slog.DiscardHandler)}
	stopped := make(chan error, 1)
	connectNode(t, h.Broker, "endless.net.example", func(w http.ResponseWriter, _ *http.Request) {
		line := []byte(fmt.Sprintf("x{a=%q} 1\n", strings.Repeat("y", 60_000)))
		for {
			if _, err := w.Write(line); err != nil {
				stopped <- err
				return
			}
		}
	})
	_, err := h.ScrapeMetrics(t.Context(), &pbaccess.ResourceStatsActionScrapeMetricsArgsDTO{CommonName: "endless"})
	if err == nil || !strings.Contains(err.Error(), "over the limit") {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Error("the node still sends")
	}
}
