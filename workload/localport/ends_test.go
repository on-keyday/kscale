package localport

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
)

// relayed is one connection through a relay that checks for dead ends often, from both
// sides.
func relayed(t *testing.T) (m *Manager, client, pod *net.TCPConn) {
	t.Helper()
	m = New(nil)
	m.deadCheck = 20 * time.Millisecond
	t.Cleanup(func() { m.Close() })
	accepted, release := make(chan net.Conn, 1), make(chan struct{})
	host, ctr := freePort(t), backend(t, func(c net.Conn) { accepted <- c; <-release })
	t.Cleanup(func() { close(release) })
	set(t, m, []Target{target("llm", host, ctr)})
	client = dial(t, host)
	pod = (<-accepted).(*net.TCPConn)
	pod.SetDeadline(time.Now().Add(5 * time.Second))
	for end := time.Now().Add(2 * time.Second); !attached(m); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the relay has not taken the pod's side")
		}
	}
	return m, client, pod
}

// attached reports whether m's connections all have their pod's side.
func attached(m *Manager) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.listeners {
		l.mu.Lock()
		defer l.mu.Unlock()
		for c := range l.conns {
			if c.pod == nil {
				return false
			}
		}
	}
	return true
}

// relaying is how many connections m has.
func relaying(m *Manager) (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.listeners {
		l.mu.Lock()
		n += len(l.conns)
		l.mu.Unlock()
	}
	return n
}

func wantNone(t *testing.T, m *Manager, within time.Duration) {
	t.Helper()
	for end := time.Now().Add(within); relaying(m) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d connections still relayed after %v", relaying(m), within)
		}
	}
}

// A reset of one side reaches the other as a reset, also when that one is silent.
func TestResetIsPassedOn(t *testing.T) {
	for _, from := range []string{"client", "pod"} {
		t.Run(from, func(t *testing.T) {
			m, a, b := relayed(t)
			if from == "pod" {
				a, b = b, a
			}
			a.SetLinger(0)
			a.Close()
			if n, err := b.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("the other side read %d, %v, want a reset", n, err)
			}
			wantNone(t, m, 2*time.Second)
		})
	}
}

// So does one that comes in the middle of an answer, after the client has finished its
// request or while it still sends it.
func TestResetDuringAnswer(t *testing.T) {
	t.Run("request finished", func(t *testing.T) {
		_, client, pod := relayed(t)
		client.CloseWrite()
		if _, err := pod.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("the pod read %v, want EOF", err)
		}
		io.WriteString(pod, "half")
		if _, err := io.ReadFull(client, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		pod.SetLinger(0)
		pod.Close()
		if n, err := client.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("the client read %d, %v, want a reset", n, err)
		}
	})
	t.Run("request going on", func(t *testing.T) {
		for range 10 { // which direction notices first varies
			_, client, pod := relayed(t)
			// Until nothing more fits: the relay is then writing to the pod. The client
			// does not write any more, which would take the error from its read.
			client.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			var err error
			for buf := make([]byte, 1<<16); err == nil; {
				_, err = client.Write(buf)
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			pod.SetLinger(0)
			pod.Close()
			if n, err := client.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("the client read %d, %v, want a reset", n, err)
			}
		}
	})
}

// What the pod sent before its reset still reaches the client.
func TestAnswerBeforeResetArrives(t *testing.T) {
	_, client, pod := relayed(t)
	io.WriteString(client, "a request that the pod does not read")
	io.WriteString(pod, "no")
	time.Sleep(100 * time.Millisecond) // the request is there: closing resets
	pod.Close()
	b, err := io.ReadAll(client)
	if string(b) != "no" || !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("read %q, %v, want the answer, then a reset", b, err)
	}
}

// A side that finished sending keeps its connection for as long as it reads; once its
// socket is closed the connection ends, although the other side says nothing.
func TestFinishedSideThatIsGone(t *testing.T) {
	for _, from := range []string{"client", "pod"} {
		t.Run(from, func(t *testing.T) {
			m, a, b := relayed(t)
			// The kernel forgets a closed socket after a second instead of a minute, and
			// the relay's end of a is probed as often.
			raw, err := a.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_LINGER2, 1) })
			if err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			for _, l := range m.listeners {
				l.mu.Lock()
				for c := range l.conns {
					for _, end := range []net.Conn{c.client, c.pod} {
						if err := end.(*net.TCPConn).SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: time.Second, Interval: time.Second, Count: 9}); err != nil {
							t.Error(err)
						}
					}
				}
				l.mu.Unlock()
			}
			m.mu.Unlock()

			a.CloseWrite()
			if _, err := b.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("the other side read %v, want EOF", err)
			}
			time.Sleep(1500 * time.Millisecond)
			io.WriteString(b, "late")
			buf := make([]byte, 4)
			if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "late" {
				t.Fatalf("read %q, %v after a long wait, want the late answer", buf, err)
			}
			a.Close()
			wantNone(t, m, 10*time.Second)
		})
	}
}

// A port relays so many connections and no more: one more is closed and counted, and
// there is room again when one ends. A caller that may not connect takes no room.
func TestTooManyConnections(t *testing.T) {
	m := New(nil)
	m.maxConns = 2
	t.Cleanup(func() { m.Close() })
	uid := make(chan uint32, 8)
	m.callerUID = func(net.Conn) (uint32, error) { return <-uid, nil }
	host, ctr := freePort(t), backend(t, echo)
	set(t, m, from(host, ctr, 1000))
	works := func(as uint32) (*net.TCPConn, bool) {
		uid <- as
		c := dial(t, host)
		io.WriteString(c, "x")
		_, err := io.ReadFull(c, make([]byte, 1))
		return c, err == nil
	}
	first, ok1 := works(1000)
	_, ok2 := works(1000)
	if !ok1 || !ok2 {
		t.Fatal("refused below the limit")
	}
	if _, ok := works(1000); ok {
		t.Error("relayed above the limit")
	}
	if _, ok := works(1001); ok {
		t.Error("relayed for another user")
	}
	if notAllowed, _, tooMany := m.Refused(); notAllowed != 1 || tooMany != 1 {
		t.Errorf("refused: %d not allowed, %d too many, want 1 and 1", notAllowed, tooMany)
	}
	m.open.max.Store(2) // all ports together
	m.maxConns = 1
	other := freePort(t)
	set(t, m, append(from(host, ctr, 1000), Target{Name: "other", PodIP: loopback, Ports: []workload.LocalPort{{HostPort: other, ContainerPort: ctr}}}))
	if b, _ := io.ReadAll(dial(t, other)); len(b) != 0 {
		t.Errorf("read %q", b)
	}
	if _, _, tooMany := m.Refused(); tooMany != 2 {
		t.Errorf("%d too many, want 2: another port has no room of its own above the limit of all", tooMany)
	}
	first.Close()
	for end := time.Now().Add(2 * time.Second); relaying(m) != 1 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	if _, ok := works(1000); !ok {
		t.Error("no room after a connection ended")
	}
}
