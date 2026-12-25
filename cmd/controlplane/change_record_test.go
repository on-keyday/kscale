package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/trsf"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/peer"
	pbexec "github.com/on-keyday/kscale/protobuf/proto/exec"
	"github.com/on-keyday/kscale/remoteexec"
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
			Controller: access.NewAccessController(predefined.PolicyMap), Resources: predefined.ResourceMap(), Root: root,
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
		Controller: access.NewAccessController(predefined.PolicyMap), Resources: predefined.ResourceMap(), Root: root,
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
