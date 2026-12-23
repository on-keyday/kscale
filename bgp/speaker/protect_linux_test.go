package speaker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const testKey, otherKey Key = "s3cret-Key", "0ther-Key"

// protectedPeer runs a Receiver whose listener has protection p towards 127.0.0.1.
func protectedPeer(t *testing.T, p Protection) (*Receiver, string) {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) { serr = p.set(int(fd), netip.MustParseAddr("127.0.0.1")) }); err != nil {
			return err
		}
		return serr
	}}
	lc.SetMultipathTCP(false) // the kernel has no TCP MD5 on an MPTCP listener
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(ReceiverConfig{LocalAS: 64496, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quiet()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return r, ln.Addr().String()
}

// protectedSpeaker runs a Speaker with protection p that gives up a dial quickly.
func protectedSpeaker(t *testing.T, peer string, p Protection, log *slog.Logger) *Speaker {
	t.Helper()
	sp := New(Config{Peer: peer, LocalAS: 64497, PeerAS: 64496, RouterID: nh1, HoldTime: 9, RetryMin: 50 * time.Millisecond, Logger: log, Protection: p})
	sp.dialTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); sp.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return sp
}

func TestProtectedSession(t *testing.T) {
	both := Protection{GTSMHops: 1, MD5Key: testKey}
	for name, tc := range map[string]struct {
		peer, node Protection
		// why is in LastError when the session must not come up ("": it must).
		why string
	}{
		"same key":                {Protection{MD5Key: testKey}, Protection{MD5Key: testKey}, ""},
		"longest key":             {Protection{MD5Key: Key(strings.Repeat("k", 80))}, Protection{MD5Key: Key(strings.Repeat("k", 80))}, ""},
		"GTSM":                    {Protection{GTSMHops: 1}, Protection{GTSMHops: 1}, ""},
		"GTSM and key":            {both, both, ""},
		"GTSM, more hops":         {Protection{GTSMHops: 254}, Protection{GTSMHops: 3}, ""},
		"another key":             {Protection{MD5Key: otherKey}, Protection{MD5Key: testKey}, "another TCP MD5 key or none"},
		"peer without a key":      {Protection{}, Protection{MD5Key: testKey}, "another TCP MD5 key or none"},
		"node without a key":      {Protection{MD5Key: testKey}, Protection{}, "timeout"},
		"peer without GTSM":       {Protection{}, Protection{GTSMHops: 1}, "TTL under 255"},
		"node without GTSM":       {Protection{GTSMHops: 1}, Protection{}, "timeout"},
		"GTSM right, another key": {Protection{GTSMHops: 1, MD5Key: otherKey}, both, "another TCP MD5 key or none, or its packets arrive with a TTL under 255"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, addr := protectedPeer(t, tc.peer)
			var log syncBuffer
			sp := protectedSpeaker(t, addr, tc.node, slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
			if tc.why == "" {
				waitFor(t, "Established", func() bool { return sp.Status().Established && r.Established() == 1 })
			} else {
				waitFor(t, "a failed dial", func() bool { return sp.Status().LastError != "" })
				if e := sp.Status().LastError; !strings.Contains(e, tc.why) {
					t.Errorf("LastError = %q, want it to say %q", e, tc.why)
				}
				if sp.Status().Established || r.Established() != 0 {
					t.Error("the session came up")
				}
			}
			if out := log.String() + sp.Status().LastError; strings.Contains(out, string(testKey)) || strings.Contains(out, string(otherKey)) {
				t.Errorf("a key in the log or the status:\n%s", out)
			}
		})
	}
}

// A peer that is not listening is still reported as such, not as a mismatch.
func TestProtectionExplainsOnlyTimeouts(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	sp := protectedSpeaker(t, addr, Protection{GTSMHops: 200}, quiet())
	waitFor(t, "a failed dial", func() bool { return sp.Status().LastError != "" })
	if e := sp.Status().LastError; !strings.Contains(e, "refused") || strings.Contains(e, "TTL") {
		t.Errorf("LastError = %q", e)
	}
}

// A peer that shakes hands with TTL 255 and goes on with its own TTL, as FRR does without
// ttl-security: the speaker does not wait minutes for the OPEN it cannot get.
func TestGTSMPeerLowersTTLAfterAccept(t *testing.T) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		return rc.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, 255) })
	}}
	lc.SetMultipathTCP(false) // an MPTCP listener does not answer the SYN with this TTL
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			defer nc.Close()
			if rc, err := nc.(*net.TCPConn).SyscallConn(); err == nil {
				rc.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, 1) })
			}
			ka, _ := encodeKeepalive()
			nc.Write(ka) // would end the session with an FSM error if it arrived
			accepted.Add(1)
		}
	}()
	sp := protectedSpeaker(t, ln.Addr().String(), Protection{GTSMHops: 1}, quiet())
	waitFor(t, "a connection", func() bool { return accepted.Load() > 0 })
	waitFor(t, "the session given up", func() bool { return sp.Status().LastError != "" })
	if e := sp.Status().LastError; !strings.Contains(e, "no OPEN") || !strings.Contains(e, "TTL under 255") {
		t.Errorf("LastError = %q", e)
	}
	waitFor(t, "another dial", func() bool { return accepted.Load() > 1 })
}

// The options are on the socket before it connects.
func TestGTSMSocketOptions(t *testing.T) {
	_, addr := protectedPeer(t, Protection{GTSMHops: 1})
	for hops, minTTL := range map[uint8]int{0: 0, 1: 255, 3: 253} {
		var before, after [2]int
		read := func(rc syscall.RawConn, to *[2]int) {
			if err := rc.Control(func(fd uintptr) {
				for i, opt := range []int{unix.IP_TTL, unix.IP_MINTTL} {
					v, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, opt)
					if err != nil {
						t.Error(err)
					}
					to[i] = v
				}
			}); err != nil {
				t.Error(err)
			}
		}
		p := Protection{GTSMHops: hops}
		d := net.Dialer{Timeout: 300 * time.Millisecond, Control: func(network, address string, rc syscall.RawConn) error {
			read(rc, &before)
			err := p.control(network, address, rc)
			read(rc, &after)
			return err
		}}
		nc, err := d.Dial("tcp4", addr)
		if err == nil {
			nc.Close()
		}
		if hops == 0 {
			if after != before {
				t.Errorf("no protection: options %v -> %v, want them left alone", before, after)
			}
			continue
		}
		if err != nil {
			t.Errorf("%d hops: %v", hops, err)
		}
		if after != [2]int{255, minTTL} {
			t.Errorf("%d hops: TTL, minimum TTL = %v, want 255, %d", hops, after, minTTL)
		}
	}
}

// A protection that cannot be set ends the dial: nothing goes out without it.
func TestProtectionFailsClosed(t *testing.T) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0) // knows no IP or TCP option
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, p := range []Protection{{GTSMHops: 1}, {MD5Key: testKey}} {
		if err := p.set(fd, netip.MustParseAddr("198.51.100.1")); err == nil {
			t.Errorf("%v: a socket that refuses the option was accepted", p)
		} else if strings.Contains(err.Error(), string(testKey)) {
			t.Errorf("the key is in %q", err)
		}
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	defer ln.Close()
	d := net.Dialer{Control: Protection{MD5Key: testKey}.control}
	if nc, err := d.Dial("tcp6", ln.Addr().String()); err == nil {
		nc.Close()
		t.Error("an IPv6 peer was dialed without its protection")
	}
}

func TestParseProtection(t *testing.T) {
	for name, tc := range map[string]struct {
		hops uint32
		auth string
		key  Key
		ok   bool
	}{
		"none":             {0, "", "", true},
		"GTSM":             {1, "", "", true},
		"most hops":        {254, "", "", true},
		"too many hops":    {255, "", "", false},
		"wraps to 1":       {257, "", "", false},
		"md5":              {0, "md5", testKey, true},
		"md5, no key":      {0, "md5", "", false},
		"key, no md5":      {0, "", testKey, false},
		"unknown auth":     {0, "tcp-ao", testKey, false},
		"key of 80":        {0, "md5", Key(strings.Repeat("k", 80)), true},
		"key of 81":        {0, "md5", Key(strings.Repeat("k", 81)), false},
		"trailing newline": {0, "md5", testKey + "\n", false},
		"space":            {0, "md5", "s3cret Key", false},
		"not ASCII":        {0, "md5", "s3crét", false},
	} {
		p, err := ParseProtection(tc.hops, tc.auth, tc.key)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (p != (Protection{}) || strings.Contains(err.Error(), "s3c")) {
			t.Errorf("%s: %v, %v", name, p, err)
		}
	}
}

func TestKeyIsNotPrinted(t *testing.T) {
	cfg := Config{Protection: Protection{GTSMHops: 1, MD5Key: testKey}}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "key", testKey, "protection", cfg.Protection.String())
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "key", testKey, "cfg", cfg, "protection", cfg.Protection)
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s %q %x", cfg, cfg, cfg, testKey, testKey, testKey), log.String()} {
		if strings.Contains(s, string(testKey)) || strings.Contains(s, fmt.Sprintf("%x", string(testKey))) {
			t.Errorf("the key is in %s", s)
		}
	}
	// The checkpoint needs it.
	if b, err := json.Marshal(testKey); err != nil || string(b) != `"`+string(testKey)+`"` {
		t.Errorf("json: %s, %v", b, err)
	}
}

// syncBuffer is a log destination that may be read while it is written.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
