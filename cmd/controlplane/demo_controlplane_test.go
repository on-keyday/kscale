package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// servingLog discards what it is given and closes serving at the first line the control
// plane logs once it has its port.
type servingLog struct {
	slog.Handler
	once    *sync.Once
	serving chan struct{}
}

func (h servingLog) Enabled(context.Context, slog.Level) bool { return true }

func (h servingLog) Handle(_ context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "control plane build") {
		h.once.Do(func() { close(h.serving) })
	}
	return nil
}

// startDemoControlPlane runs a control plane with --demo until the test ends (then ctx is
// done too) and returns its data directory and its UDP port on the loopback. It returns once
// that port is open.
func startDemoControlPlane(t *testing.T) (ctx context.Context, dir string, port int) {
	t.Helper()
	for range 10 {
		ctx, dir, port, err := tryDemoControlPlane(t)
		if err == nil {
			return ctx, dir, port
		}
		// run takes a port number, not a socket: another process may have taken the port
		// since it was looked up.
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("control plane: %v", err)
		}
	}
	t.Fatal("no free UDP port for the control plane")
	return nil, "", 0
}

func tryDemoControlPlane(t *testing.T) (_ context.Context, dir string, port int, _ error) {
	t.Helper()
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
	port = probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	log := servingLog{slog.DiscardHandler, new(sync.Once), make(chan struct{})}
	stopped := make(chan error, 1)
	go func() {
		stopped <- run(ctx, slog.New(log), []string{"--data", dir, "--port", fmt.Sprint(port), "--ws-port", "0", "--demo"})
	}()
	select {
	case err := <-stopped:
		cancel()
		if err == nil {
			err = errors.New("stopped at once")
		}
		return nil, "", 0, err
	case <-log.serving:
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatal("the control plane does not serve after 20 s")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("the control plane did not stop")
		}
	})
	return ctx, dir, port, nil
}
