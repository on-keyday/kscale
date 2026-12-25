package netdp

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestPortRanges(t *testing.T) {
	snat := portRange{61000, 65535}
	for _, c := range []struct {
		local    portRange
		reserved string
		open     int
	}{
		{portRange{32768, 60999}, "\n", 0},
		{portRange{32768, 61000}, "\n", 1},
		{portRange{1024, 65535}, "\n", 4536},
		{portRange{1024, 65535}, "8080,9000-9100\n", 4536},
		{portRange{1024, 65535}, "8080,61000-65535\n", 0},
		{portRange{1024, 65535}, "60000-62000,62002-65535\n", 1},
		{portRange{62000, 63000}, "62000", 1000},
	} {
		reserved, err := parsePortRanges(c.reserved)
		if err != nil {
			t.Fatal(err)
		}
		if n := countOpen(snat, c.local, reserved); n != c.open {
			t.Errorf("local %v, reserved %q: %d open, want %d", c.local, c.reserved, n, c.open)
		}
	}
	if _, err := parsePortRanges("1,x-3"); err == nil {
		t.Error("a list that is none: no error")
	}
}

const (
	localRange    = "ip_local_port_range"
	reservedPorts = "ip_local_reserved_ports"
)

// fakeLocalPorts keeps the test from reserving ports on the machine it runs on.
func fakeLocalPorts(t *testing.T) {
	t.Helper()
	localPortsDir = t.TempDir() + "/"
	t.Cleanup(func() { localPortsDir = procIPv4 })
	setPorts(t, localRange, "32768 60999")
	setPorts(t, reservedPorts, "")
}

// portsNetns puts the test into a network namespace of its own, for good: the thread
// ends with the test's goroutine.
func portsNetns(t *testing.T) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	ns, err := netns.New()
	if err != nil {
		cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	t.Cleanup(func() { ns.Close() })
	lo, err := netlink.LinkByName("lo")
	if err == nil {
		err = netlink.LinkSetUp(lo)
	}
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func setPorts(t *testing.T, name, v string) {
	t.Helper()
	if err := os.WriteFile(localPortsDir+name, []byte(v+"\n"), 0o600); err != nil {
		t.Fatalf("%s = %s: %v", name, v, err)
	}
}

func getReserved(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(localPortsDir + reservedPorts)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestReserveLocalPorts(t *testing.T) {
	portsNetns(t)
	snat := portRange{61000, 65535}
	reserve := func(wantAdded bool, wantOpen int, wantErr string) {
		t.Helper()
		added, open, err := reserveLocalPorts(snat)
		if added != wantAdded || open != wantOpen || (err == nil) != (wantErr == "") || err != nil && !strings.Contains(err.Error(), wantErr) {
			t.Errorf("added %v, open %d, error %v; want %v, %d, %q", added, open, err, wantAdded, wantOpen, wantErr)
		}
	}
	expect := func(want string) {
		t.Helper()
		if got := getReserved(t); got != want {
			t.Errorf("reserved %q, want %q", got, want)
		}
	}

	setPorts(t, localRange, "32768 60999")
	setPorts(t, reservedPorts, "8080")
	reserve(false, 0, "")
	expect("8080") // no overlap: nothing is touched

	setPorts(t, localRange, "32768 65535")
	setPorts(t, reservedPorts, "8080,40000-40010,61005-61010")
	reserve(true, 0, "")
	expect("8080,40000-40010,61000-65535")
	reserve(false, 0, "")
	expect("8080,40000-40010,61000-65535")

	// Too little would be left for the node.
	setPorts(t, localRange, "60000 65535")
	setPorts(t, reservedPorts, "8080")
	reserve(false, 4536, "would leave the node 1000 ports")
	expect("8080")
}

// A list longer than one page is read whole and keeps every entry.
func TestReserveKeepsLongList(t *testing.T) {
	portsNetns(t)
	setPorts(t, localRange, "32768 65535")
	var want []portRange
	for p := 10001; p < 14001; p += 2 {
		want = append(want, portRange{p, p})
		if err := addReserved(portRange{p, p}); err != nil {
			t.Fatal(err)
		}
	}
	if added, open, err := reserveLocalPorts(portRange{61000, 65535}); !added || open != 0 || err != nil {
		t.Fatalf("added %v, open %d, error %v", added, open, err)
	}
	_, got, err := readLocalPorts()
	if want = append(want, portRange{61000, 65535}); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%d ranges, want the %d there were and the SNAT ports: %v", len(got), len(want), err)
	}
}

// The kernel gives a reserved port to nobody who leaves the choice to it, and to
// whoever names it.
func TestReservedPortsAreNotChosen(t *testing.T) {
	portsNetns(t)
	setPorts(t, localRange, "61000 61003")
	for _, network := range []string{"tcp4", "udp4"} {
		bind := func(port int) (int, error) {
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			if network == "udp4" {
				c, err := net.ListenPacket(network, addr)
				if err != nil {
					return 0, err
				}
				t.Cleanup(func() { c.Close() })
				return c.LocalAddr().(*net.UDPAddr).Port, nil
			}
			l, err := net.Listen(network, addr)
			if err != nil {
				return 0, err
			}
			t.Cleanup(func() { l.Close() })
			return l.Addr().(*net.TCPAddr).Port, nil
		}
		if err := addReserved(portRange{61000, 61001}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if p, err := bind(0); err != nil || p < 61002 {
				t.Errorf("%s: got port %d, %v; want 61002 or 61003", network, p, err)
			}
		}
		if p, err := bind(0); err == nil {
			t.Errorf("%s: got port %d with all that are not reserved in use", network, p)
		}
		if _, err := bind(61000); err != nil {
			t.Errorf("%s: a reserved port by its number: %v", network, err)
		}
		setPorts(t, reservedPorts, "")
		if p, err := bind(0); err != nil || p != 61001 {
			t.Errorf("%s: got port %d, %v without the reservation; the checks above prove nothing", network, p, err)
		}
	}
}

// asUser runs f in ns as an unprivileged user with only the capabilities caps.
func asUser(t *testing.T, ns netns.NsHandle, caps uint32, f func()) {
	t.Helper()
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if err = errors.Join(netns.Set(ns), unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0)); err != nil {
			return
		}
		// Not unix.Setresuid, which changes every thread of the process.
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, 65534, 65534, 65534); e != 0 {
			err = e
			return
		}
		hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		data := [2]unix.CapUserData{{Effective: caps, Permitted: caps}}
		if err = unix.Capset(&hdr, &data[0]); err != nil {
			return
		}
		f()
	}()
	<-done
	if err != nil {
		t.Fatalf("become an unprivileged user: %v", err)
	}
}

// An agent that is not root can reserve with CAP_NET_ADMIN, which it has for the
// datapath. Where it cannot write, nothing changes and it says how many are open.
func TestReserveUnprivileged(t *testing.T) {
	ns := portsNetns(t)
	setPorts(t, localRange, "32768 65535")
	setPorts(t, reservedPorts, "8080")
	snat := portRange{61000, 65535}
	var added bool
	var open int
	var err error
	run := func() { added, open, err = reserveLocalPorts(snat) }
	refused := func(what string, want error) {
		t.Helper()
		if added || open != 4536 || !errors.Is(err, want) {
			t.Errorf("%s: added %v, open %d, error %v", what, added, open, err)
		}
		if got := getReserved(t); got != "8080" {
			t.Errorf("%s: reserved %q", what, got)
		}
	}
	asUser(t, ns, 0, run)
	refused("no capability", fs.ErrPermission)
	_ = (&wgLab{t: t}).readOnlySysctl(ns, func() error { run(); return nil })
	refused("read-only /proc/sys", unix.EROFS)

	asUser(t, ns, 1<<unix.CAP_NET_ADMIN, run)
	if !added || open != 0 || err != nil {
		t.Errorf("CAP_NET_ADMIN: added %v, open %d, error %v", added, open, err)
	}
	if got := getReserved(t); got != "8080,61000-65535" {
		t.Errorf("CAP_NET_ADMIN: reserved %q", got)
	}
}

// The datapath reserves its ports when it is loaded and again with a sweep, only while a
// pod has egress, and what stays open is in the metrics and logged once.
func TestDatapathReservesPorts(t *testing.T) {
	portsNetns(t)
	d := loadEgressForTest(t)
	localPortsDir = procIPv4 // of the namespace
	d.snat.PortLo, d.snat.PortHi = 61000, 65535
	var log bytes.Buffer
	d.logger = slog.New(slog.NewTextHandler(&log, nil))
	sweep := func(wantReserved string, wantOpen uint64) {
		t.Helper()
		if _, err := d.SweepSNAT(); err != nil {
			t.Fatal(err)
		}
		m, err := d.Metrics()
		if err != nil {
			t.Fatal(err)
		}
		if got := getReserved(t); got != wantReserved || m.EgressPortsUnreserved != wantOpen {
			t.Errorf("reserved %q, %d open; want %q, %d", got, m.EgressPortsUnreserved, wantReserved, wantOpen)
		}
	}
	setPorts(t, localRange, "32768 65535")
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if got := getReserved(t); got != "61000-65535" {
		t.Errorf("reserved %q after the load", got)
	}
	setPorts(t, reservedPorts, "8080") // the host's own settings, applied later
	sweep("8080,61000-65535", 0)

	setPorts(t, localRange, "61000 65535")
	setPorts(t, reservedPorts, "8080")
	log.Reset()
	sweep("8080", 4536)
	sweep("8080", 4536)
	if n := strings.Count(log.String(), "level=WARN"); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, log.String())
	}

	setPorts(t, localRange, "32768 65535")
	egress := d.egress
	d.egress = nil
	sweep("8080", 0)
	d.egress = egress
	sweep("8080,61000-65535", 0)

	// A datapath taken over whose state could not be read back goes on with its SNAT.
	setPorts(t, reservedPorts, "8080")
	d.coll, d.frozen = nil, d.coll
	defer func() { d.coll, d.frozen = d.frozen, nil }()
	sweep("8080,61000-65535", 0)
	setPorts(t, localRange, "61000 65535")
	setPorts(t, reservedPorts, "8080")
	sweep("8080", 4536)
}
