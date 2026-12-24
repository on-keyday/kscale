package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	wire "github.com/on-keyday/kscale/protobuf/wire"
)

// Building a caller asks for no roles, so that a connection counts as having made requests
// with a role only when it has; every evaluation asks again.
func TestNewUserContextAsksForRolesPerEvaluation(t *testing.T) {
	root := access.NewRootAuthority(demo.Domain)
	leaf, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", "x"}), true)
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	u := newUserContext(leaf, "monitor", func() []string { asked++; return []string{fmt.Sprint(asked)} }, time.Now())
	if asked != 0 {
		t.Fatalf("roles asked %d times before any request", asked)
	}
	for want := 1; want <= 2; want++ {
		a, ok := u.GetAttribute("roles")
		if !ok {
			t.Fatal("no roles attribute")
		}
		if got, _ := a.Value().([]string); len(got) != 1 || got[0] != fmt.Sprint(want) {
			t.Fatalf("evaluation %d: roles %v", want, a.Value())
		}
	}
}

// A whole control plane and two clients over loopback: the monitor's connection gets a
// role while it is up, loses it (and the connection) with the binding, and is what it was
// before after it reconnects.
func TestRoleBindingOverRealConnections(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	logger := slog.New(slog.DiscardHandler)
	dir, err := os.MkdirTemp("", "kscale-cp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The last save of the desired state may still be on its way after run returned.
		for i := 0; os.RemoveAll(dir) != nil && i < 100; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	probe, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	// Before run starts: it writes demo.Domain, which ClientCN reads.
	cns := map[string]string{"admin": demo.ClientCN("admin"), "monitor": demo.ClientCN("monitor")}
	stopped := make(chan error, 1)
	go func() {
		stopped <- run(ctx, logger, []string{"--data", dir, "--port", fmt.Sprint(port), "--ws-port", "0", "--demo"})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("the control plane did not stop")
		}
	})
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		// The last file --demo writes before serving are the tokens; monitor's comes after admin's.
		if _, err := os.Stat(client.BootstrapTokenPath(dir, "monitor")); err == nil {
			break
		}
		select {
		case err := <-stopped:
			stopped <- err
			t.Fatalf("control plane: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("no bootstrap token")
		}
	}

	connect := func(role string) (*peer.Peer, *wire.StreamSource) {
		t.Helper()
		var err error
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			tctx, tcancel := context.WithTimeout(ctx, 5*time.Second)
			cid, ep, eerr := client.Endpoint(logger, fmt.Sprintf("127.0.0.1:%d", port))
			if eerr != nil {
				tcancel()
				t.Fatal(eerr)
			}
			boot, eerr := client.EnrollFromDataDir(tctx, ep, cid, dir, role, cns[role], true, nil)
			tcancel()
			if err = eerr; err != nil {
				continue
			}
			p, src, cerr := client.Connect(ctx, ep, cid, role, boot, demo.PingInterval, logger)
			if err = cerr; err == nil {
				t.Cleanup(func() { p.Close() })
				return p, src
			}
		}
		t.Fatalf("connect as %s: %v", role, err)
		return nil, nil
	}
	_, admin := connect("admin")
	monPeer, monitor := connect("monitor")
	bindings := pb.NewRoleBindingServiceClient(admin)

	drain := func(src *wire.StreamSource) error {
		cctx, ccancel := context.WithTimeout(ctx, 10*time.Second)
		defer ccancel()
		_, err := pb.NewDataplaneNodeServiceClient(src).Drain(cctx, &pbaccess.ResourceDataplaneNodeActionDrainArgsDTO{CommonName: "*"})
		return err
	}
	const denied = "permission denied"
	if err := drain(monitor); err == nil || !strings.Contains(err.Error(), denied) {
		t.Fatalf("drain without a binding: %v", err)
	}
	apply := func(src *wire.StreamSource, role string) error {
		_, err := pb.NewRoleBindingServiceClient(src).Apply(ctx, &pbaccess.ResourceRoleBindingActionApplyArgsDTO{
			Name: "rollout", CommonName: demo.ClientCN("monitor"), GrantRole: role, ExpiresAt: "1h", Reason: "test"})
		return err
	}
	if err := apply(monitor, "viewer"); err == nil || !strings.Contains(err.Error(), denied) {
		t.Fatalf("a monitor writes bindings: %v", err)
	}
	if err := apply(admin, "admin"); err == nil || !strings.Contains(err.Error(), "cannot be granted") {
		t.Fatalf("a binding grants admin: %v", err)
	}
	if err := apply(admin, "node_drainer"); err != nil {
		t.Fatal(err)
	}
	// The same connection, past the gate now. There is no node to drain, which is an
	// error of the handler, if any.
	if err := drain(monitor); err != nil && strings.Contains(err.Error(), denied) {
		t.Fatalf("drain with the binding: %v", err)
	}
	if err := apply(monitor, "viewer"); err == nil || !strings.Contains(err.Error(), denied) {
		t.Fatalf("a bound monitor writes bindings: %v", err)
	}
	if _, err := bindings.Delete(ctx, &pbaccess.ResourceRoleBindingActionDeleteArgsDTO{Name: "rollout"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-monPeer.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection that used the role is still up")
	}
	_, monitor = connect("monitor")
	if err := drain(monitor); err == nil || !strings.Contains(err.Error(), denied) {
		t.Fatalf("drain after the binding is gone: %v", err)
	}
	if _, err := pb.NewDataplaneNodeServiceClient(monitor).List(ctx, &pbaccess.ResourceDataplaneNodeActionListArgsDTO{}); err != nil {
		t.Fatalf("the certificate's own role: %v", err)
	}
}
