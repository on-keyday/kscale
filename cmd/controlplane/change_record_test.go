package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/mock"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/peer"
	pbexec "github.com/on-keyday/kscale/protobuf/proto/exec"
	"github.com/on-keyday/kscale/remoteexec"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service"
)

func TestIssuancesAreRecorded(t *testing.T) {
	const cn = "node1.workload.dp.system.kscale.local"
	for _, c := range []struct {
		i    ca.Issuance
		want string
	}{
		{ca.Issuance{CommonName: cn, TokenID: "t1", From: "203.0.113.1:4000"},
			`caller="" resource=certificate action=enroll key=` + cn + ` outcome=allowed cause="bootstrap token t1 from 203.0.113.1:4000"`},
		{ca.Issuance{CommonName: cn, From: "203.0.113.1:4000", Err: errors.New("disk full")},
			"caller=" + cn + " resource=certificate action=renew key=" + cn + ` outcome=failed cause="handshake from 203.0.113.1:4000" error="disk full"`},
	} {
		var buf bytes.Buffer
		recordIssuance(slog.New(slog.NewTextHandler(&buf, nil)))(c.i)
		if !strings.Contains(buf.String(), c.want) {
			t.Errorf("%+v: recorded %s, want %s", c.i, buf.String(), c.want)
		}
	}
}

// The renewal of a certificate is kept apart from the enrollment of one: the holder of a
// certificate can renew as often as it likes, and that must not make the enrollment — and
// the other records kept with it — disappear from the log's memory. logbuf/rings_test.go
// covers the rings themselves; this is the wiring recordIssuance gives them.
func TestRenewalsDoNotPushOutEnrollments(t *testing.T) {
	const cn = "node1.workload.dp.system.kscale.local"
	b := &logbuf.Buffer{}
	logger := slog.New(logbuf.NewHandler(slog.NewTextHandler(io.Discard, nil), b))
	issuance := recordIssuance(logger)
	issuance(ca.Issuance{CommonName: cn, TokenID: "t1", From: "203.0.113.1:4000"})
	logbuf.Changes(logger).Info("another change")
	// As many renewals, and as many lines of what a peer causes, as the holder of a
	// certificate and an unauthenticated packet can each cause at will.
	for range 10 * logbuf.MaxTail {
		issuance(ca.Issuance{CommonName: cn, From: "203.0.113.1:4000"})
		logbuf.FromPeers(logger).Error("refused handshake")
	}
	all := b.Tail(0, false, "", 0)
	if len(all) < 2 {
		t.Fatalf("%d records retained, want the first 2 at least", len(all))
	}
	if all[0].Message != audit.ChangeMessage || !recordHasAttr(all[0].Attrs, "action", "enroll") {
		t.Errorf("the first record kept is %q %+v, want the enrollment", all[0].Message, all[0].Attrs)
	}
	if all[1].Message != "another change" {
		t.Errorf("the second record kept is %q, want the record logged with the enrollment", all[1].Message)
	}
}

func recordHasAttr(attrs []logbuf.Attr, key, value string) bool {
	for _, a := range attrs {
		if a.Key == key && a.Value == value {
			return true
		}
	}
	return false
}

// bufferStream is a stream whose peer has sent what was appended to it.
type bufferStream struct {
	trsf.BidirectionalStream
	buf bytes.Buffer
}

func (s *bufferStream) Read(p []byte) (int, error) { return s.buf.Read(p) }
func (s *bufferStream) CloseBoth() error           { return nil }
func (s *bufferStream) AppendData(_ bool, d ...[]byte) error {
	s.buf.Write(bytes.Join(d, nil))
	return nil
}

// A remote shell is a raw stream, which no generated gate records.
func TestRemoteShellIsRecorded(t *testing.T) {
	const domain = "kscale.local"
	for role, want := range map[string][]string{
		"viewer": {"outcome=denied"},
		"admin":  {"outcome=started", "outcome=failed error=\"target dataplane not connected\""},
	} {
		root := access.NewRootAuthority(domain)
		leaf, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", role}), true)
		if err != nil {
			t.Fatal(err)
		}
		cn := role + ".manager.ca.admin." + domain
		user := newUserContext(leaf, role, func() []string { return []string{role} }, time.Now())
		ctx := peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user)))
		stream := &bufferStream{}
		if err := remoteexec.WriteCommand(stream, &pbexec.ExecCommand{Cmd: "sh", Args: []string{"-c", "secret"}, DpType: "workload", Address: "conn1"}); err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		handleExecStream(ctx, slog.New(slog.DiscardHandler), service.GateDeps{
			Controller: access.NewAccessController(shellAllowedForAdmin()), Resources: predefined.ResourceMap(), Root: root,
			Audit: audit.WithChangeLog(audit.NewLoggerAudit(nil), slog.New(slog.NewTextHandler(&log, nil))),
		}, dpbroker.New(), stream)
		lines := strings.Split(strings.TrimSpace(log.String()), "\n")
		if len(lines) != len(want) {
			t.Fatalf("%s: records:\n%s", role, log.String())
		}
		for i, w := range want {
			if full := "caller=" + cn + " resource=remote_shell action=dp_execute_command key=workload/conn1/sh " + w; !strings.Contains(lines[i], full) {
				t.Errorf("%s: record %q lacks %q", role, lines[i], full)
			}
		}
		if strings.Contains(log.String(), "secret") {
			t.Errorf("%s: a record holds the arguments:\n%s", role, log.String())
		}
	}
}

// sessionStream is a remote-shell stream whose read side and write side are kept apart,
// which is what a session that runs a command here needs: what the command writes must not
// reappear as its stdin, and Cancel — objtrsf/exec ends its input handler with it — has to
// be a method it has, not a nil-interface panic. The peer's bytes are all written before
// the gate is called, and Read answers EOF once they run out. bufferStream joins the two
// sides into one buffer and so cannot carry a session that runs.
type sessionStream struct {
	trsf.BidirectionalStream
	in    bytes.Buffer // what the stream's peer appended: Read answers from this
	out   bytes.Buffer // what AppendData collects: what the session wrote back
	ended atomic.Bool  // set by Cancel and CloseBoth: the read side answers nothing more
}

func (s *sessionStream) Read(p []byte) (int, error) {
	if s.ended.Load() {
		return 0, io.EOF
	}
	return s.in.Read(p)
}
func (s *sessionStream) AppendData(_ bool, d ...[]byte) error {
	s.out.Write(bytes.Join(d, nil))
	return nil
}
func (s *sessionStream) CloseBoth() error {
	s.ended.Store(true)
	return nil
}
func (s *sessionStream) Cancel() { s.ended.Store(true) }

// sessionStreamPeer is a sessionStream as its peer writes to it: what the peer appends is
// what the control plane reads.
type sessionStreamPeer struct {
	trsf.BidirectionalStream
	s *sessionStream
}

func (p sessionStreamPeer) AppendData(_ bool, d ...[]byte) error {
	p.s.in.Write(bytes.Join(d, nil))
	return nil
}

// A command that ran and ended with a non-zero status is not a failure of the operation:
// "allowed" says the session was run, and how the command ended belongs to the session's
// own log. This runs one on the control plane — sh, exiting 3 — which objtrsf/exec hands
// back as an *exec.ExitError, and checks the pair of records ends allowed. exec.go's
// ExitError branch is what keeps a status from marking the operation failed; without it
// the pair would end failed with the status as its error.
func TestCommandWithNonzeroExitIsRecordedAllowed(t *testing.T) {
	const domain = "kscale.local"
	root := access.NewRootAuthority(domain)
	leaf, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", "admin"}), true)
	if err != nil {
		t.Fatal(err)
	}
	user := newUserContext(leaf, "admin", func() []string { return []string{"admin"} }, time.Now())
	ctx := peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user)))
	stream := &sessionStream{}
	if err := remoteexec.WriteCommand(sessionStreamPeer{s: stream}, &pbexec.ExecCommand{Cmd: "sh", Args: []string{"-c", "exit 3"}}); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	handleExecStream(ctx, slog.New(slog.DiscardHandler), service.GateDeps{
		Controller: access.NewAccessController(shellAllowedForAdmin()), Resources: predefined.ResourceMap(), Root: root,
		Audit: audit.WithChangeLog(audit.NewLoggerAudit(nil), slog.New(slog.NewTextHandler(&log, nil))),
	}, dpbroker.New(), stream)
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	const prefix = "caller=admin.manager.ca.admin." + domain + " resource=remote_shell action=cplane_execute_command key=sh "
	want := []string{prefix + "outcome=started", prefix + "outcome=allowed"}
	if len(lines) != len(want) {
		t.Fatalf("records:\n%s", log.String())
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Errorf("record %q lacks %q", lines[i], w)
		}
	}
	if strings.Contains(log.String(), "exit 3") {
		t.Errorf("a record holds the arguments:\n%s", log.String())
	}
}

// nodeConn is the broker's view of a mocked dataplane node: its ConnectionID is the address
// a remote shell is addressed to, Done is what takes the node out of the inventory. The
// bytes of that connection belong to the mock transport pair, not to it.
type nodeConn struct {
	objproto.Connection
	done chan struct{}
	once sync.Once
}

func (c *nodeConn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("udp", netip.MustParseAddrPort("127.0.0.1:4010"), 7)
}
func (c *nodeConn) Done() <-chan struct{} { return c.done }
func (c *nodeConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

type nodeClient struct {
	conn *nodeConn
	mux  trsf.Multiplexer
}

func (c nodeClient) Connection() objproto.Connection { return c.conn }
func (c nodeClient) Streams() trsf.Multiplexer       { return c.mux }

// relayStream is a remote-shell stream that answers with what its peer appended and then
// stays open, which is what a session the caller has not closed yet looks like to the relay:
// the gate reads the ExecCommand preamble out of it, and the relay copies in both directions
// until one side ends. A stream that answers EOF as soon as the peer has appended nothing
// more — bufferStream, sessionStream — would end the relay, and tear down the node's stream,
// before the node's answer came back. The relay calls CloseBoth from each of its two copies,
// so it is called here more than once.
type relayStream struct {
	trsf.BidirectionalStream
	in     bytes.Buffer // what the stream's peer appended: Read answers from this, until it runs out
	closed chan struct{}
	once   sync.Once
}

func (s *relayStream) Read(p []byte) (int, error) {
	if s.in.Len() > 0 {
		return s.in.Read(p)
	}
	<-s.closed
	return 0, io.EOF
}

// AppendData is where the relay's copy from the node lands. What the node's session wrote
// belongs to the node's own log, and this test hands the node nothing to write, so it is
// taken and dropped.
func (s *relayStream) AppendData(_ bool, d ...[]byte) error { return nil }
func (s *relayStream) CloseBoth() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// relayStreamPeer is a relayStream as its peer writes to it: what the peer appends is what
// the gate, and after it the relay, reads.
type relayStreamPeer struct {
	trsf.BidirectionalStream
	s *relayStream
}

func (p relayStreamPeer) AppendData(_ bool, d ...[]byte) error {
	p.s.in.Write(bytes.Join(d, nil))
	return nil
}

// The branch where the node is connected and the stream is handed to it. The pair of records
// is the same shape the cplane shell keeps — started, then allowed — and here "allowed" says
// the session reached the node and was relayed to its end, not that a command ran on the
// control plane. The command arrives at the node with its arguments, which is what the relay
// is for; the records hold none of them. The other exec tests stop at the gate or at the
// node that is not connected: nothing checked the relayed command nor the pair the successful
// relay ends with, so a relay that never opened the node's stream, or a node handed the wrong
// command, recorded allowed all the same.
func TestRelayToTheNodeIsRecordedAllowed(t *testing.T) {
	const (
		domain = "kscale.local"
		secret = "secret"
	)
	root := access.NewRootAuthority(domain)
	leaf, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", "admin"}), true)
	if err != nil {
		t.Fatal(err)
	}
	user := newUserContext(leaf, "admin", func() []string { return []string{"admin"} }, time.Now())
	ctx := peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user)))

	// One mock transport pair per side, as reconcile/sourceblock_test.go's servePeer does:
	// the broker's peer holds the client side — the multiplexer the control plane opens the
	// relayed stream on — and the node role below accepts on the other end of the pair.
	cpSide, nodeSide := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, cpSide, nodeSide)
	conn := &nodeConn{done: make(chan struct{})}
	t.Cleanup(func() { conn.Close() })
	broker := dpbroker.New()
	broker.Add("workload", peer.NewPeer(nodeClient{conn: conn, mux: cpSide},
		access.NewContextCollector().CollectUser(access.NewUserContext(
			access.NewRootAuthority("node1.workload.dp.system."+domain), nil))))
	address := conn.ConnectionID().String()

	// The node end: consume the EXEC magic, read the ExecCommand the relay carried over, hand
	// it to the test, and end the stream as a node does when the session ends. It does not
	// run the command: what is being recorded here is the control plane's handing it over.
	arrived := make(chan *pbexec.ExecCommand, 1)
	go func() {
		nctx := t.Context()
		stream, err := nodeSide.AcceptBidirectionalStream(nctx)
		if err != nil {
			return
		}
		defer stream.CloseBoth()
		if magic, err := rpc.DecodeMagic(nctx, stream); err != nil || magic != consts.StreamMagicEXEC {
			return
		}
		if cmd, err := remoteexec.ReadCommand(stream); err == nil {
			arrived <- cmd
		}
	}()

	stream := &relayStream{closed: make(chan struct{})}
	if err := remoteexec.WriteCommand(relayStreamPeer{s: stream}, &pbexec.ExecCommand{
		Cmd: "sh", Args: []string{"-c", secret}, DpType: "workload", Address: address,
	}); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	returned := make(chan struct{})
	go func() {
		handleExecStream(ctx, slog.New(slog.DiscardHandler), service.GateDeps{
			Controller: access.NewAccessController(shellAllowedForAdmin()), Resources: predefined.ResourceMap(), Root: root,
			Audit: audit.WithChangeLog(audit.NewLoggerAudit(nil), slog.New(slog.NewTextHandler(&log, nil))),
		}, broker, stream)
		close(returned)
	}()

	var got *pbexec.ExecCommand
	select {
	case got = <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay never carried the command to the node")
	}
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay never ended")
	}
	if got.Cmd != "sh" || !slices.Equal(got.Args, []string{"-c", secret}) {
		t.Errorf("the node was handed %+v, want sh with args -c %s", got, secret)
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	prefix := "caller=admin.manager.ca.admin." + domain + " resource=remote_shell action=dp_execute_command key=workload/" + address + "/sh "
	want := []string{prefix + "outcome=started", prefix + "outcome=allowed"}
	if len(lines) != len(want) {
		t.Fatalf("records:\n%s", log.String())
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Errorf("record %q lacks %q", lines[i], w)
		}
	}
	if strings.Contains(log.String(), secret) {
		t.Errorf("a record holds the arguments:\n%s", log.String())
	}
}
