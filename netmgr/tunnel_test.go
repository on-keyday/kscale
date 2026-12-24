package netmgr

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

var (
	testLocal    = netip.MustParseAddr("198.51.100.1")
	testOldLocal = netip.MustParseAddr("198.51.100.2")
	macR1        = [6]byte{0xaa, 0, 0, 0, 0, 0x01}
	macR2        = [6]byte{0xaa, 0, 0, 0, 0, 0x02}
	macR1b       = [6]byte{0xaa, 0, 0, 0, 0, 0x1b}
	addrR1       = netip.MustParseAddr("203.0.113.11")
	addrR2       = netip.MustParseAddr("203.0.113.12")
	r1           = RemoteInfo{Address: addrR1, MacAddress: macR1}
	r2           = RemoteInfo{Address: addrR2, MacAddress: macR2}
)

func marked(mac [6]byte, local, remote netip.Addr, index int) tunnel {
	return tunnel{Name: tunnelName(mac), Index: index, Local: local, Remote: remote, Group: TunnelGroup}
}

func names(ts []tunnel) []string {
	var out []string
	for _, t := range ts {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

func remoteNames(rs []RemoteInfo) []string {
	var out []string
	for _, r := range rs {
		out = append(out, tunnelName(r.MacAddress))
	}
	sort.Strings(out)
	return out
}

func TestPlanTunnels(t *testing.T) {
	n1, n2, n1b := tunnelName(macR1), tunnelName(macR2), tunnelName(macR1b)
	cases := []struct {
		name    string
		actual  []tunnel
		desired []RemoteInfo
		del     []string
		keep    []string
		add     []string
		dropped []string
	}{
		{
			// A restarted agent: nothing in memory, {r1, r2} in the kernel,
			// desired {r1}. r2 goes, r1 stays as is.
			name:    "restart drops the gone front and keeps the rest",
			actual:  []tunnel{marked(macR1, testLocal, addrR1, 10), marked(macR2, testLocal, addrR2, 11)},
			desired: []RemoteInfo{r1},
			del:     []string{n2},
			keep:    []string{n1},
		},
		{
			// Same front address, new MAC: the old-name tunnel is deleted
			// (first, freeing the (local, remote) pair) and the new one added.
			name:    "same address with a different MAC is replaced",
			actual:  []tunnel{marked(macR1, testLocal, addrR1, 10)},
			desired: []RemoteInfo{{Address: addrR1, MacAddress: macR1b}},
			del:     []string{n1},
			add:     []string{n1b},
		},
		{
			name:    "same MAC with a different address is recreated",
			actual:  []tunnel{marked(macR1, testLocal, addrR2, 10)},
			desired: []RemoteInfo{r1},
			del:     []string{n1},
			add:     []string{n1},
		},
		{
			name: "unmarked ipip links are never deleted",
			actual: []tunnel{
				{Name: "tunl0", Index: 2},
				{Name: "operator0", Index: 3, Local: testLocal, Remote: addrR2},
				// Our name form, but in another group: someone else's.
				{Name: n2, Index: 4, Local: testLocal, Remote: addrR2, Group: 5},
				// Our name form, group 0, but another local address: not
				// adopted.
				{Name: n2, Index: 5, Local: testOldLocal, Remote: addrR2},
			},
			desired: nil,
		},
		{
			name:    "a marked tunnel on the old local address is recreated",
			actual:  []tunnel{marked(macR1, testOldLocal, addrR1, 10), marked(macR2, testOldLocal, addrR2, 11)},
			desired: []RemoteInfo{r1},
			del:     []string{n1, n2},
			add:     []string{n1},
		},
		{
			// Created before the mark existed: hex name, group 0, our local.
			name: "a legacy unmarked tunnel of ours is adopted, or deleted if gone",
			actual: []tunnel{
				{Name: n1, Index: 10, Local: testLocal, Remote: addrR1},
				{Name: n2, Index: 11, Local: testLocal, Remote: addrR2},
			},
			desired: []RemoteInfo{r1},
			del:     []string{n2},
			keep:    []string{n1},
		},
		{
			name:    "nothing in the kernel creates all",
			desired: []RemoteInfo{r1, r2},
			add:     []string{n1, n2},
		},
		{
			// The code before the mark took over whatever held a desired
			// name, so a group-0 tunnel of ours on an old local address is
			// adopted by name and recreated on the new one.
			name:    "a legacy tunnel on another local address holding a desired name is recreated",
			actual:  []tunnel{{Name: n1, Index: 10, Local: testOldLocal, Remote: addrR1}},
			desired: []RemoteInfo{r1},
			del:     []string{n1},
			add:     []string{n1},
		},
		{
			name:    "duplicate address in desired applies the lowest MAC",
			desired: []RemoteInfo{r1, {Address: addrR1, MacAddress: macR2}},
			add:     []string{n1},
			dropped: []string{n2},
		},
		{
			name:    "duplicate MAC in desired applies the lowest address",
			desired: []RemoteInfo{{Address: addrR2, MacAddress: macR1}, r1},
			actual:  []tunnel{marked(macR1, testLocal, addrR1, 10)},
			keep:    []string{n1},
			dropped: []string{n1},
		},
		{
			name:    "duplicate address in desired does not depend on order",
			actual:  []tunnel{marked(macR1, testLocal, addrR1, 10)},
			desired: []RemoteInfo{{Address: addrR1, MacAddress: macR2}, r1},
			keep:    []string{n1},
			dropped: []string{n2},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			desired, dropped := uniqueFronts(c.desired)
			if got := remoteNames(dropped); !reflect.DeepEqual(got, c.dropped) {
				t.Errorf("dropped = %v, want %v", got, c.dropped)
			}
			p := planTunnels(c.actual, desired, testLocal)
			if got := names(p.Del); !reflect.DeepEqual(got, c.del) {
				t.Errorf("del = %v, want %v", got, c.del)
			}
			if got := names(p.Keep); !reflect.DeepEqual(got, c.keep) {
				t.Errorf("keep = %v, want %v", got, c.keep)
			}
			if got := remoteNames(p.Add); !reflect.DeepEqual(got, c.add) {
				t.Errorf("add = %v, want %v", got, c.add)
			}
		})
	}
}

// fakeOps records the calls reconcileTunnels makes.
type fakeOps struct {
	links   []tunnel
	listErr error
	addErr  map[string]error
	delErr  map[string]error
	stepErr map[string]error // by the call as recorded: "group x", "up x", "rpf x"
	calls   []string
}

func (f *fakeOps) step(call string) error {
	f.calls = append(f.calls, call)
	return f.stepErr[call]
}

func (f *fakeOps) list() ([]tunnel, error) {
	f.calls = append(f.calls, "list")
	return f.links, f.listErr
}
func (f *fakeOps) add(name string, local, remote netip.Addr, parent int) error {
	f.calls = append(f.calls, "add "+name)
	return f.addErr[name]
}
func (f *fakeOps) del(t tunnel) error {
	f.calls = append(f.calls, "del "+t.Name)
	return f.delErr[t.Name]
}
func (f *fakeOps) setGroup(t tunnel) error {
	return f.step("group " + t.Name)
}
func (f *fakeOps) setUp(name string) error {
	return f.step("up " + name)
}
func (f *fakeOps) sysctls(name string) error {
	return f.step("rpf " + name)
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestReconcileTunnelsListFailureChangesNothing(t *testing.T) {
	listErr := errors.New("netlink dump interrupted")
	f := &fakeOps{listErr: listErr}
	m := &VIPManager{ops: f, sit: &fakeOps{}, LocalAddr: testLocal, PhyDev: 1}
	err := m.UpdateRemote([]RemoteInfo{r1}, discard())
	if !errors.Is(err, listErr) {
		t.Fatalf("UpdateRemote error = %v, want the list error", err)
	}
	if !reflect.DeepEqual(f.calls, []string{"list"}) {
		t.Fatalf("calls = %v, want only the list", f.calls)
	}
}

func TestReconcileTunnelsOrder(t *testing.T) {
	n1, n1b, n2 := tunnelName(macR1), tunnelName(macR1b), tunnelName(macR2)
	f := &fakeOps{links: []tunnel{
		{Name: "tunl0", Index: 2},
		{Name: n2, Index: 11, Local: testLocal, Remote: addrR2}, // legacy, adopted
		marked(macR1, testLocal, addrR1, 10),                    // r1's MAC changes
	}}
	err := reconcileTunnels(f, []RemoteInfo{r2, {Address: addrR1, MacAddress: macR1b}}, testLocal, 1, discard())
	if err != nil {
		t.Fatalf("reconcileTunnels: %v", err)
	}
	// Deletions first (the new n1b needs the (local, r1) pair n1 holds), the
	// adopted tunnel is marked in place, never deleted.
	want := []string{"list", "del " + n1, "group " + n2, "up " + n2, "rpf " + n2, "add " + n1b, "up " + n1b, "rpf " + n1b}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls =\n %v\nwant\n %v", f.calls, want)
	}
}

func TestReconcileTunnelsContinuesPastAFailure(t *testing.T) {
	n1, n2 := tunnelName(macR1), tunnelName(macR2)
	addErr := errors.New("file exists")
	f := &fakeOps{addErr: map[string]error{n1: addErr}}
	err := reconcileTunnels(f, []RemoteInfo{r1, r2}, testLocal, 1, discard())
	if !errors.Is(err, addErr) {
		t.Fatalf("error = %v, want the add error", err)
	}
	want := []string{"list", "add " + n1, "add " + n2, "up " + n2, "rpf " + n2}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
}

func TestReconcileTunnelsDeleteFailureIsReported(t *testing.T) {
	n1, n1b := tunnelName(macR1), tunnelName(macR1b)
	delErr := errors.New("device busy")
	addErr := errors.New("file exists")
	// The old-MAC tunnel cannot be deleted, so the new one cannot take its
	// (local, remote) pair: both failures are returned.
	f := &fakeOps{
		links:  []tunnel{marked(macR1, testLocal, addrR1, 10)},
		delErr: map[string]error{n1: delErr},
		addErr: map[string]error{n1b: addErr},
	}
	err := reconcileTunnels(f, []RemoteInfo{{Address: addrR1, MacAddress: macR1b}}, testLocal, 1, discard())
	if !errors.Is(err, delErr) || !errors.Is(err, addErr) {
		t.Fatalf("error = %v, want both the delete and the add error", err)
	}
	want := []string{"list", "del " + n1, "add " + n1b}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
}

func TestUpdateRemoteUnbound(t *testing.T) {
	f := &fakeOps{}
	m := &VIPManager{ops: f, sit: &fakeOps{}}
	if err := m.UpdateRemote([]RemoteInfo{r1}, discard()); err == nil {
		t.Fatal("UpdateRemote on an unbound manager succeeded")
	}
	if len(f.calls) != 0 {
		t.Fatalf("calls = %v, want none", f.calls)
	}
}

// A step that fails ends the work on its tunnel only, and is returned.
func TestReconcileTunnelsStepFailures(t *testing.T) {
	n1, n2 := tunnelName(macR1), tunnelName(macR2)
	legacy := []tunnel{{Name: n1, Index: 10, Local: testLocal, Remote: addrR1}}
	for _, c := range []struct {
		fail  string
		links []tunnel
		n1    []string // the calls for r1's tunnel
	}{
		{"group " + n1, legacy, []string{"group " + n1}},
		{"up " + n1, legacy, []string{"group " + n1, "up " + n1}},
		{"rpf " + n1, legacy, []string{"group " + n1, "up " + n1, "rpf " + n1}},
		{"up " + n1, nil, []string{"add " + n1, "up " + n1}},
		{"rpf " + n1, nil, []string{"add " + n1, "up " + n1, "rpf " + n1}},
	} {
		failed := errors.New("no")
		f := &fakeOps{links: c.links, stepErr: map[string]error{c.fail: failed}}
		if err := reconcileTunnels(f, []RemoteInfo{r1, r2}, testLocal, 1, discard()); !errors.Is(err, failed) {
			t.Errorf("%s: error = %v", c.fail, err)
		}
		want := append(append([]string{"list"}, c.n1...), "add "+n2, "up "+n2, "rpf "+n2)
		if !reflect.DeepEqual(f.calls, want) {
			t.Errorf("%s: calls = %v, want %v", c.fail, f.calls, want)
		}
	}
}

// Converge applies the last fronts again: on the address the device has now, and after a
// failure, which keeps the IPv4 VIP out of the applied ones meanwhile.
func TestConverge(t *testing.T) {
	n1 := tunnelName(macR1)
	f := &fakeOps{}
	addr, devErr := testOldLocal, error(nil)
	m := &VIPManager{ops: f, sit: &fakeOps{}, VIP: netip.MustParsePrefix("192.0.2.10/32"),
		putVIP: func(string, netip.Prefix) (bool, error) { return false, nil },
		device: func(string) (netip.Addr, int, error) { return addr, 1, devErr }}
	var log strings.Builder
	logger := slog.New(slog.NewTextHandler(&log, nil))
	converge := func(when string, want ...string) {
		t.Helper()
		f.calls = nil
		m.Converge(logger)
		if !reflect.DeepEqual(f.calls, want) {
			t.Fatalf("%s: calls = %v, want %v", when, f.calls, want)
		}
	}

	converge("not bound")
	if err := m.BindToDevice("eth0", logger); err != nil {
		t.Fatal(err)
	}
	converge("no fronts known")
	if err := m.UpdateRemote([]RemoteInfo{r1}, logger); err != nil {
		t.Fatal(err)
	}
	converge("the tunnel was deleted", "list", "add "+n1, "up "+n1, "rpf "+n1)

	f.links = []tunnel{marked(macR1, testOldLocal, addrR1, 10)}
	log.Reset()
	converge("nothing changed", "list", "up "+n1, "rpf "+n1)
	if log.Len() != 0 {
		t.Fatalf("nothing changed, but logged:\n%s", &log)
	}
	devErr = errors.New("no address")
	addr = netip.Addr{}
	converge("the device has no address", "list", "up "+n1, "rpf "+n1)
	if got := m.AppliedVIPs(); len(got) != 0 {
		t.Fatalf("applied VIPs %v without an address", got)
	}
	addr, devErr = testLocal, nil
	converge("the device has another address", "list", "del "+n1, "add "+n1, "up "+n1, "rpf "+n1)
	if got := m.AppliedVIPs(); len(got) != 1 {
		t.Fatalf("applied VIPs %v with an address again", got)
	}

	f.links, f.addErr = nil, map[string]error{n1: errors.New("file exists")}
	log.Reset()
	converge("another link is in the way", "list", "add "+n1)
	converge("still", "list", "add "+n1)
	if n := strings.Count(log.String(), "file exists"); n != 1 {
		t.Fatalf("the same error was logged %d times:\n%s", n, &log)
	}
	if got := m.AppliedVIPs(); len(got) != 0 {
		t.Fatalf("applied VIPs %v without the tunnel", got)
	}
	f.addErr = nil
	converge("it is gone", "list", "add "+n1, "up "+n1, "rpf "+n1)
	if got := m.AppliedVIPs(); len(got) != 1 {
		t.Fatalf("applied VIPs %v after the repair", got)
	}
}

// Converge puts a VIP back that was taken off its device, bound or not; while it cannot,
// that VIP is not an applied one. What was never given, or was removed, stays away.
func TestConvergePutsTheVIPBack(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("2001:db8::10/128")
	var put []netip.Prefix
	added, fail := true, map[netip.Prefix]error{}
	m := &VIPManager{ops: &fakeOps{}, sit: &fakeOps{}, VIPDevice: "lo",
		putVIP: func(dev string, vip netip.Prefix) (bool, error) {
			if dev != "lo" {
				t.Errorf("put on %q", dev)
			}
			put = append(put, vip)
			return added && fail[vip] == nil, fail[vip]
		}}
	var log strings.Builder
	logger := slog.New(slog.NewTextHandler(&log, nil))
	converge := func(when string, applied []netip.Addr, want ...netip.Prefix) {
		t.Helper()
		put = nil
		m.Converge(logger)
		if !reflect.DeepEqual(put, want) {
			t.Fatalf("%s: put %v, want %v", when, put, want)
		}
		if got := m.AppliedVIPs(); !reflect.DeepEqual(got, applied) {
			t.Fatalf("%s: applied %v, want %v", when, got, applied)
		}
	}

	converge("no VIP", nil)
	m.VIP, m.VIPv6 = v4, v6
	converge("both were taken off", []netip.Addr{v4.Addr(), v6.Addr()}, v4, v6)
	if n := strings.Count(log.String(), "put back"); n != 2 {
		t.Fatalf("logged %d times that a VIP was put back:\n%s", n, &log)
	}
	added = false
	log.Reset()
	converge("both are there", []netip.Addr{v4.Addr(), v6.Addr()}, v4, v6)
	if log.Len() != 0 {
		t.Fatalf("nothing changed, but logged:\n%s", &log)
	}
	for vip, other := range map[netip.Prefix]netip.Prefix{v4: v6, v6: v4} {
		fail[vip] = errors.New("permission denied")
		log.Reset()
		converge("one cannot be put back", []netip.Addr{other.Addr()}, v4, v6)
		converge("still", []netip.Addr{other.Addr()}, v4, v6)
		if n := strings.Count(log.String(), "permission denied"); n != 1 {
			t.Fatalf("the same error was logged %d times:\n%s", n, &log)
		}
		delete(fail, vip)
		converge("it can again", []netip.Addr{v4.Addr(), v6.Addr()}, v4, v6)
	}
}

// A list that changed while it was read is read again, a few times; another error is not.
func TestRetryDump(t *testing.T) {
	other := errors.New("no buffer space")
	for _, c := range []struct {
		name  string
		errs  []error // of the first calls; nil after them
		calls int
		want  error
	}{
		{"complete", nil, 1, nil},
		{"interrupted once", []error{netlink.ErrDumpInterrupted}, 2, nil},
		{"interrupted, then another error", []error{netlink.ErrDumpInterrupted, other}, 2, other},
		{"always interrupted", slices.Repeat([]error{netlink.ErrDumpInterrupted}, 2*dumpTries), dumpTries, netlink.ErrDumpInterrupted},
	} {
		calls := 0
		got, err := retryDump(func() (int, error) {
			calls++
			if calls <= len(c.errs) {
				return calls, c.errs[calls-1]
			}
			return calls, nil
		})
		if calls != c.calls || got != calls || !errors.Is(err, c.want) {
			t.Errorf("%s: %d calls, returned %d, %v; want %d calls, %v", c.name, calls, got, err, c.calls, c.want)
		}
	}
}
