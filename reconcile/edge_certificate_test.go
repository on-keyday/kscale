package reconcile

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/popcache/encrypt"
	"github.com/on-keyday/kscale/popcache/server"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/edgecertificate"
)

// clockIssuer issues real 90-day certificates, dated by a clock the test moves.
type clockIssuer struct {
	mu     sync.Mutex
	now    time.Time
	serial int64
	stored *encrypt.AcmeResponse
	broken error // Stored's
}

func (c *clockIssuer) clock() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clockIssuer) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}
func (c *clockIssuer) Ready() error { return nil }
func (c *clockIssuer) Stored(edgecertificate.Spec) (*encrypt.AcmeResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stored, c.broken
}
func (c *clockIssuer) RenewalInfo(edgecertificate.Spec, *x509.Certificate) (encrypt.Window, time.Duration, error) {
	return encrypt.Window{}, 0, errors.New("no ARI")
}
func (c *clockIssuer) Order(spec edgecertificate.Spec, _ *x509.Certificate) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	c.serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(c.serial), NotBefore: c.now, NotAfter: c.now.Add(90 * 24 * time.Hour), DNSNames: spec.Domains}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	c.stored = &encrypt.AcmeResponse{
		Certificates: []*x509.Certificate{leaf},
		CertPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
	return nil
}

// edgeNode is a popcache node: the real server over a file store, behind the two
// RPCs the delivery uses.
type edgeNode struct {
	pb.UnimplementedDataplaneServiceServer
	pb.UnimplementedPopcacheControlServiceServer
	dir  string
	addr string

	mu      sync.Mutex
	srv     *server.Server
	stop    context.CancelFunc
	fail    bool // the connection breaks before a file is written (dataplane writes it whole or not at all)
	bad     bool // the TLS reload fails
	sent    int  // files received
	reloads int
	hang    chan struct{} // HasFile waits for it to close
}

func (n *edgeNode) SendFile(_ context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fail {
		return nil, errors.New("broken off")
	}
	if !req.Private {
		return nil, errors.New("a key sent as an ordinary file")
	}
	if req.Digest != cplanefile.Digest(req.Content) {
		return nil, errors.New("sent without its digest")
	}
	n.sent++
	return &wkt.Empty{}, os.WriteFile(filepath.Join(n.dir, req.SaveAs), req.Content, 0o600)
}

func (n *edgeNode) HasFile(_ context.Context, req *pb.DataplaneServiceHasFileRequest) (*pb.DataplaneServiceHasFileResponse, error) {
	if !req.Private {
		return nil, errors.New("a key asked for as an ordinary file")
	}
	n.mu.Lock()
	hang := n.hang
	n.mu.Unlock()
	if hang != nil {
		<-hang
	}
	b, err := os.ReadFile(filepath.Join(n.dir, req.SaveAs))
	return &pb.DataplaneServiceHasFileResponse{Present: err == nil && cplanefile.Digest(b) == req.Digest && int64(len(b)) == req.Size}, nil
}

func (n *edgeNode) sends() int { n.mu.Lock(); defer n.mu.Unlock(); return n.sent }

func (n *edgeNode) ReloadTlsCert(context.Context, *wkt.Empty) (*wkt.Empty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reloads++
	if n.bad {
		return nil, errors.New("other.crt is missing")
	}
	if n.srv == nil {
		return &wkt.Empty{}, nil
	}
	return &wkt.Empty{}, n.srv.ReloadTlsCert()
}

func (n *edgeNode) reloaded() int { n.mu.Lock(); defer n.mu.Unlock(); return n.reloads }

func (n *edgeNode) setFail(v bool) { n.mu.Lock(); n.fail = v; n.mu.Unlock() }

// start runs the server on what the file store holds; again: a restart. The port is
// taken again when the server cannot open it: another test of the package, running at
// the same time, may have taken the number for TCP between closing it below and the
// server opening it.
func (n *edgeNode) start(t *testing.T) {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stop != nil {
		n.stop()
	}
	root, err := os.OpenRoot(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	var taken error
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		srv, err := server.NewServer(server.Config{
			OriginURL: "http://127.0.0.1:1", InsecureListenAddr: "127.0.0.1:0", SecureListenAddr: addr, HTTP3ListenAddr: "127.0.0.1:0",
			FileDir: root, ServerCertFile: edgecertificate.FileName("site"), ServerKeyFile: edgecertificate.FileName("site"),
		}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		err = srv.Start(ctx)
		if err == nil {
			n.addr, n.srv = addr, srv
			t.Cleanup(cancel)
			n.stop = cancel
			return
		}
		cancel()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("the server does not start: %v", err)
		}
		taken = err
	}
	t.Fatalf("no port the server could open: %v", taken)
}

// serves returns the serial number of the certificate a TLS client gets.
func (n *edgeNode) serves(t *testing.T) int64 {
	t.Helper()
	c, err := tls.Dial("tcp", n.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

// From the declaration on nobody does anything: the certificate is obtained,
// delivered and served, renewed when the clock says so, and a node that was away
// or did not receive the delivery gets it later, and restarts with the old pair
// until then.
func TestEdgeCertificateRenewsAndConverges(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	b, status := dpbroker.New(), NewStatus()
	store := edgecertificate.New()
	issuer := &clockIssuer{now: time.Now()}
	renewer := edgecertificate.NewRenewer(store, issuer, logger)
	renewer.Now = issuer.clock
	EdgeCertificates(t.Context(), renewer, b, status, logger, 20*time.Millisecond, 50*time.Millisecond)

	connect := func(n *edgeNode, cn string) {
		servePeer(t, b, "popcache", cn, func(mgr *rpc.RPCManager) {
			pb.RegisterDataplaneServiceServer(mgr, n)
			pb.RegisterPopcacheControlServiceServer(mgr, n)
		})
	}
	onDisk := func(n *edgeNode) int64 {
		pair, err := tls.LoadX509KeyPair(filepath.Join(n.dir, edgecertificate.FileName("site")), filepath.Join(n.dir, edgecertificate.FileName("site")))
		if err != nil {
			return 0
		}
		return pair.Leaf.SerialNumber.Int64()
	}
	const cn1, cn2 = "p1.popcache.example", "p2.popcache.example"
	p1, p2 := &edgeNode{dir: t.TempDir()}, &edgeNode{dir: t.TempDir()}
	connect(p1, cn1)
	go renewer.Run(t.Context(), 20*time.Millisecond)
	if _, err := store.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site", Domains: []string{"www.example.com"}, CaDirUrl: "https://ca.example/dir"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the first certificate on p1", func() bool { return onDisk(p1) == 1 })
	p1.start(t)
	if got := p1.serves(t); got != 1 {
		t.Fatalf("p1 serves %d, want 1", got)
	}

	issuer.advance(61 * 24 * time.Hour)
	eventually(t, "p1 serves the renewed certificate", func() bool { return p1.serves(t) == 2 })

	// p2 was away during the renewal.
	connect(p2, cn2)
	eventually(t, "p2 gets the renewed certificate on connect", func() bool { return onDisk(p2) == 2 })
	p2.start(t)

	// The next renewal does not get through to p1, which restarts meanwhile.
	p1.setFail(true)
	issuer.advance(61 * 24 * time.Hour)
	eventually(t, "p2 serves the third certificate", func() bool { return p2.serves(t) == 3 })
	eventually(t, "the failed delivery shows", func() bool { return status.NodeError(EdgeCertificateResource, cn1) != nil })
	p1.start(t)
	if got := p1.serves(t); got != 2 {
		t.Errorf("p1 restarted with %d, want the old 2", got)
	}
	p1.setFail(false)
	eventually(t, "p1 catches up", func() bool { return p1.serves(t) == 3 })
	eventually(t, "the error is gone", func() bool { return status.NodeError(EdgeCertificateResource, cn1) == nil })

	// A reconnect sends nothing the node holds; a file removed there comes back.
	before := p2.sends()
	connect(p2, cn2)
	if got := p2.sends(); got != before {
		t.Errorf("a reconnect sent %d files again", got-before)
	}
	if err := os.Remove(filepath.Join(p2.dir, edgecertificate.FileName("site"))); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the removed file is back", func() bool { return onDisk(p2) == 3 })
}

// Neither a failing TLS reload nor an unreadable certificate keeps the node from
// being started; both are recorded, retried and cleared.
func TestEdgeCertificateWithheld(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	b, status := dpbroker.New(), NewStatus()
	store := edgecertificate.New()
	issuer := &clockIssuer{now: time.Now()}
	renewer := edgecertificate.NewRenewer(store, issuer, logger)
	EdgeCertificates(t.Context(), renewer, b, status, logger, 20*time.Millisecond, 50*time.Millisecond)
	const cn = "p1.popcache.example"
	n := &edgeNode{dir: t.TempDir(), bad: true}
	servePeer(t, b, "popcache", cn, func(mgr *rpc.RPCManager) {
		pb.RegisterDataplaneServiceServer(mgr, n)
		pb.RegisterPopcacheControlServiceServer(mgr, n)
	})
	apply := func() {
		if _, err := store.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site", Domains: []string{"www.example.com"}, CaDirUrl: "https://ca.example/dir"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := issuer.Order(edgecertificate.Spec{Domains: []string{"www.example.com"}}, nil); err != nil {
		t.Fatal(err)
	}
	apply()
	if got := status.WithheldOn(EdgeCertificateResource, cn); got[EdgeCertificateReload] == "" {
		t.Errorf("the failed reload is not recorded: %v", got)
	}
	n.mu.Lock()
	n.bad = false
	n.mu.Unlock()
	eventually(t, "the reload is tried again", func() bool { return len(status.WithheldOn(EdgeCertificateResource, cn)) == 0 })

	issuer.mu.Lock()
	issuer.broken = errors.New("damaged")
	issuer.mu.Unlock()
	apply()
	if got := status.WithheldOn(EdgeCertificateResource, cn); got[EdgeCertificateUnread] == "" {
		t.Errorf("the unreadable certificate is not recorded: %v", got)
	}
	if errs := status.ErrorsForNode(cn); len(errs) != 0 {
		t.Errorf("the node would not be started: %v", errs)
	}
}

// A node reloads its certificates after it was sent one, after a connect and after a
// reload that failed, not at every check. One that hangs does not hold up the others.
func TestEdgeCertificateReloadsWhenNeeded(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	b, status := dpbroker.New(), NewStatus()
	store := edgecertificate.New()
	issuer := &clockIssuer{now: time.Now()}
	EdgeCertificates(t.Context(), edgecertificate.NewRenewer(store, issuer, logger), b, status, logger, 10*time.Millisecond, 20*time.Millisecond)
	if err := issuer.Order(edgecertificate.Spec{Domains: []string{"www.example.com"}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(t.Context(), &pbaccess.ResourceEdgeCertificateActionApplyArgsDTO{Name: "site", Domains: []string{"www.example.com"}, CaDirUrl: "https://ca.example/dir"}); err != nil {
		t.Fatal(err)
	}
	connect := func(n *edgeNode, cn string) {
		servePeer(t, b, "popcache", cn, func(mgr *rpc.RPCManager) {
			pb.RegisterDataplaneServiceServer(mgr, n)
			pb.RegisterPopcacheControlServiceServer(mgr, n)
		})
	}
	const cn1, cn2 = "p1.popcache.example", "p2.popcache.example"
	p1, p2 := &edgeNode{dir: t.TempDir()}, &edgeNode{dir: t.TempDir()}
	settled := func(when string, n *edgeNode, want int) {
		t.Helper()
		time.Sleep(150 * time.Millisecond) // several checks
		if got := n.reloaded(); got != want {
			t.Fatalf("%s: %d reloads, want %d", when, got, want)
		}
	}
	connect(p1, cn1)
	settled("sent on connect", p1, 1)
	connect(p1, cn1)
	settled("a reconnect that sends nothing", p1, 2)
	file := filepath.Join(p1.dir, edgecertificate.FileName("site"))
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the check repairs the file", func() bool { return p1.sends() == 2 })
	settled("repaired", p1, 3)

	p1.mu.Lock()
	p1.bad = true
	p1.mu.Unlock()
	connect(p1, cn1)
	eventually(t, "a failed reload is tried again", func() bool { return p1.reloaded() >= 6 })
	p1.mu.Lock()
	p1.bad = false
	p1.mu.Unlock()
	eventually(t, "the reload succeeds", func() bool { return len(status.WithheldOn(EdgeCertificateResource, cn1)) == 0 })
	settled("after the reload that succeeded", p1, p1.reloaded())

	connect(p2, cn2)
	hang := make(chan struct{})
	defer close(hang)
	p1.mu.Lock()
	p1.hang = hang
	p1.mu.Unlock()
	time.Sleep(50 * time.Millisecond) // a check of p1 hangs now
	if err := os.Remove(filepath.Join(p2.dir, edgecertificate.FileName("site"))); err != nil {
		t.Fatal(err)
	}
	eventually(t, "p2 is repaired while p1 hangs", func() bool { return p2.sends() == 2 })
}
