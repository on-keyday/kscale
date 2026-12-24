package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/trsf"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/dpbroker"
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
