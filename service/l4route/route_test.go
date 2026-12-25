package l4route

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
)

func TestParsePort(t *testing.T) {
	for _, bad := range []string{"", "8443", "tcp", "tcp:", "tcp:0", "tcp:65536", "icmp:echo", "sctp:1", "tcp:x"} {
		if _, _, err := ParsePort(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	proto, port, err := ParsePort("udp:9443")
	if err != nil || proto != "udp" || port != 9443 {
		t.Fatalf("udp:9443 -> %s %d %v", proto, port, err)
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []struct {
		node  string
		nodes []string
	}{
		{"workload/g1", nil},
		{"", []string{"net/g1", "net/g2"}},
		{"net/g1", []string{"net/g2", "net/g3"}},
		{"net/g1", []string{""}}, // an empty entry is skipped
	} {
		if err := Validate("r", "tcp:8443", c.node, c.nodes); err != nil {
			t.Errorf("%q %q: %v", c.node, c.nodes, err)
		}
	}
	tooMany := make([]string, MaxNodes+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("net/g%d", i)
	}
	if err := Validate("r", "tcp:8443", "", tooMany[:MaxNodes]); err != nil {
		t.Errorf("%d nodes refused: %v", MaxNodes, err)
	}
	for _, c := range []struct {
		name, port, node string
		nodes            []string
	}{
		{"", "tcp:8443", "g1", nil},
		{"r", "tcp:8443", "", nil},
		{"r", "tcp:8443", "", []string{""}},
		{"r", "tcp:8443", "*", nil},
		{"r", "tcp:8443", "workload/*", nil},
		{"r", "tcp:8443", "g1", []string{"workload/*"}},
		{"r", "tcp:8443", "g1", []string{"g2", "g1"}},
		{"r", "tcp:8443", "", tooMany},
		{"r", "8443", "g1", nil},
	} {
		if err := Validate(c.name, c.port, c.node, c.nodes); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

// TestLimitsAreTheL4LBs: the CP refuses what the XDP tables cannot hold.
func TestLimitsAreTheL4LBs(t *testing.T) {
	if MaxNodes != l4lbdrv.PORT_ROUTE_POOL_MAX {
		t.Fatalf("MaxNodes = %d, lb.c PORT_ROUTE_POOL_MAX = %d", MaxNodes, l4lbdrv.PORT_ROUTE_POOL_MAX)
	}
	if MaxRoutes != l4lbdrv.PORT_ROUTE_MAP_SIZE/2 {
		t.Fatalf("MaxRoutes = %d, l4lbdrv accepts %d", MaxRoutes, l4lbdrv.PORT_ROUTE_MAP_SIZE/2)
	}
	var items []*pbaccess.ResourceL4RouteActionGetResponseDTO
	for i := 0; i <= MaxRoutes; i++ {
		items = append(items, &pbaccess.ResourceL4RouteActionGetResponseDTO{Name: fmt.Sprintf("r%d", i), Port: fmt.Sprintf("tcp:%d", 1000+i), Node: "g1"})
	}
	if err := ValidateSet(items[:MaxRoutes]); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSet(items); err == nil {
		t.Fatalf("%d routes accepted", len(items))
	}
}

func TestValidateSetRejectsSharedPort(t *testing.T) {
	items := []*pbaccess.ResourceL4RouteActionGetResponseDTO{
		{Name: "a", Port: "tcp:8443", Node: "g1"},
		{Name: "b", Port: "udp:8443", Node: "g1"}, // same number, other protocol: fine
	}
	if err := ValidateSet(items); err != nil {
		t.Fatal(err)
	}
	items = append(items, &pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "c", Port: "tcp:8443", Node: "s2"})
	if err := ValidateSet(items); err == nil || !strings.Contains(err.Error(), `already routed by "a"`) {
		t.Fatalf("shared tcp:8443 not refused: %v", err)
	}
}

func spec(iface, mac, ip string) *pbstat.Stats {
	return &pbstat.Stats{NetworkSpec: &pbstat.NetworkSpecStat{Interfaces: []*pbstat.InterfaceSpecStat{
		{Name: "lo", Mac: "", Ips: []string{"127.0.0.1/8"}},
		{Name: iface, Mac: mac, Ips: []string{ip}},
	}}}
}

func bound(iface string) *pbstat.Stats {
	return &pbstat.Stats{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{BoundIfaces: &pbstat.StringList{Items: []string{iface}}}}
}

// TestNodeAddr: the address comes from the bound interface in the NetworkSpec,
// whichever entries carry them, and needs no ServerID (unlike an l4lb backend).
func TestNodeAddr(t *testing.T) {
	d, err := NodeAddr(&pbstat.StatBatch{Stats: []*pbstat.Stats{
		spec("eth0", "02:00:00:00:00:09", "198.51.100.9/24"),
		{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{}}, // e.g. a lifecycle entry without ifaces
		bound("eth0"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if d.IPAddr.String() != "198.51.100.9" || d.HardwareAddr.String() != "02:00:00:00:00:09" {
		t.Fatalf("dest = %v / %v", d.IPAddr, d.HardwareAddr)
	}
	for name, b := range map[string]*pbstat.StatBatch{
		"nothing reported": nil,
		"no bound iface":   {Stats: []*pbstat.Stats{spec("eth0", "02:00:00:00:00:09", "198.51.100.9/24")}},
		"no network spec":  {Stats: []*pbstat.Stats{bound("eth0")}},
		"bound iface unknown": {Stats: []*pbstat.Stats{
			spec("eth0", "02:00:00:00:00:09", "198.51.100.9/24"), bound("eth1")}},
		"ipv6 only": {Stats: []*pbstat.Stats{
			spec("eth0", "02:00:00:00:00:09", "2001:db8::9/64"), bound("eth0")}},
	} {
		if _, err := NodeAddr(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestApplyRefusesBeforeStoring: a malformed or port-sharing declaration is
// refused and nothing is stored.
func TestApplyRefusesBeforeStoring(t *testing.T) {
	ctx := context.Background()
	s := &Service{Handlers: New()}
	if _, err := s.Handlers.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "a", Port: "tcp:8443", Node: "g1"}); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*pbaccess.ResourceL4RouteActionApplyArgsDTO{
		{Name: "b", Port: "tcp:8443", Node: "s2"},
		{Name: "c", Port: "tcp", Node: "s2"},
		{Name: "d", Port: "tcp:9000", Node: "*"},
		{Name: "e", Port: "tcp:9001", Node: "g1", Nodes: []string{"g1"}},
	} {
		if _, err := s.Apply(ctx, req); err == nil {
			t.Errorf("%+v accepted", req)
		}
	}
	if d := s.Handlers.Desired(); len(d) != 1 || d[0].Name != "a" {
		t.Fatalf("store = %+v", d)
	}
}

// fakeConn is the minimum of objproto.Connection the broker touches (ID, Done).
type fakeConn struct {
	objproto.Connection
	done chan struct{}
}

func (c *fakeConn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (c *fakeConn) Done() <-chan struct{} { return c.done }

type fakeClient struct{ conn *fakeConn }

func (c fakeClient) Connection() objproto.Connection { return c.conn }
func (c fakeClient) Streams() trsf.Multiplexer       { return nil }

func connectedPeer(t *testing.T, cn string) *peer.Peer {
	fc := &fakeConn{done: make(chan struct{})}
	t.Cleanup(func() { close(fc.done) })
	policy := access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))
	return peer.NewPeer(fakeClient{fc}, policy)
}

type statMap map[string]*pbstat.StatBatch

func (m statMap) Get(cn string) *pbstat.StatBatch { return m[cn] }

func reported(ip string) *pbstat.StatBatch {
	return &pbstat.StatBatch{Stats: []*pbstat.Stats{spec("eth0", "02:00:00:00:00:09", ip+"/24"), bound("eth0")}}
}

// PoolFixture is a broker with net agents g1..g4 connected — g1, g2 and g4
// report an address (g4 the same one as g1), g3 none — and g5 not connected.
func poolFixture(t *testing.T) (*dpbroker.Broker, statMap) {
	b := dpbroker.New()
	cache := statMap{}
	for i := 1; i <= 4; i++ {
		b.Add("net", connectedPeer(t, fmt.Sprintf("g%d.net.dp.system.kscale.local", i)))
	}
	cache["g1.net.dp.system.kscale.local"] = reported("198.51.100.1")
	cache["g2.net.dp.system.kscale.local"] = reported("198.51.100.2")
	cache["g4.net.dp.system.kscale.local"] = reported("198.51.100.1")
	return b, cache
}

// TestResolvePool: the members that resolve make the target, in declaration
// order; each one that does not (not connected, no address, an address another
// member has) is left out with its reason, and a second selector for the same
// node adds nothing. Only when none resolves is it an error.
func TestResolvePool(t *testing.T) {
	b, cache := poolFixture(t)
	it := &pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "svc", Port: "udp:9443", Node: "net/g2",
		Nodes: []string{"net/g1", "net/g3", "net/g5", "g2", "net/g4"}}
	tg, err := Resolve(it, b, cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tg.Proto != "udp" || tg.Port != 9443 || len(tg.Members) != 2 ||
		tg.Members[0].Node != "g2.net.dp.system.kscale.local" || tg.Members[0].Dest.IPAddr.String() != "198.51.100.2" ||
		tg.Members[1].Node != "g1.net.dp.system.kscale.local" || tg.Members[1].Dest.IPAddr.String() != "198.51.100.1" {
		t.Fatalf("target = %+v", tg)
	}
	if len(tg.Unresolved) != 3 || !strings.HasPrefix(tg.Unresolved[0], "net/g3: ") ||
		!strings.HasPrefix(tg.Unresolved[1], "net/g5: ") || !strings.HasPrefix(tg.Unresolved[2], "net/g4: ") {
		t.Fatalf("unresolved = %q", tg.Unresolved)
	}

	// The single-node form resolves as before.
	tg, err = Resolve(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "one", Port: "tcp:8443", Node: "net/g1"}, b, cache, nil)
	if err != nil || len(tg.Members) != 1 || len(tg.Unresolved) != 0 {
		t.Fatalf("single node: %+v %v", tg, err)
	}

	_, err = Resolve(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "none", Port: "tcp:8443", Nodes: []string{"net/g3", "net/g5"}}, b, cache, nil)
	if err == nil || !strings.Contains(err.Error(), "net/g3") || !strings.Contains(err.Error(), "net/g5") {
		t.Fatalf("no member resolves: %v", err)
	}
}

// TestDiffPool: diff names each member left out, and a route none of whose
// members resolves.
func TestDiffPool(t *testing.T) {
	b, cache := poolFixture(t)
	s := &Service{Handlers: New(), Broker: b, Cache: cache}
	ctx := context.Background()
	for _, req := range []*pbaccess.ResourceL4RouteActionApplyArgsDTO{
		{Name: "pool", Port: "tcp:8443", Nodes: []string{"net/g1", "net/g2", "net/g3"}},
		{Name: "down", Port: "tcp:8444", Node: "net/g5"},
	} {
		if _, err := s.Handlers.Apply(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := s.Diff(ctx, &pbaccess.ResourceL4RouteActionDiffArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(resp.Entries, "\n")
	for _, want := range []string{
		"pool tcp:8443: node unresolved: net/g3: ",
		"down tcp:8444: node unresolved: net/g5: ",
		"down tcp:8444: no node resolves",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diff lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "pool tcp:8443: no node resolves") ||
		strings.Contains(got, "unresolved: net/g1") || strings.Contains(got, "unresolved: net/g2") {
		t.Errorf("diff flags a resolving member:\n%s", got)
	}
	// Apply succeeds, and warns when none or only part of a pool is programmed.
	for _, c := range []struct{ nodes, want string }{
		{"net/g1,net/g3", "programmed to 1 node(s) only; left out: net/g3: "},
		{"net/g3", "not programmed yet: no node resolves: net/g3: "},
		{"net/g1,net/g2", ""},
	} {
		resp, err := s.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "pool", Port: "tcp:8443", Nodes: strings.Split(c.nodes, ",")})
		if err != nil {
			t.Fatalf("apply to %s: %v", c.nodes, err)
		}
		if w := strings.Join(resp.ApplyWarnings, "\n"); !strings.HasPrefix(w, c.want) || (w == "") != (c.want == "") {
			t.Errorf("apply to %s warns %q, want %q", c.nodes, w, c.want)
		}
	}
	// The warnings are the apply's: not stored with the route.
	for _, it := range s.Desired() {
		if len(it.ApplyWarnings) != 0 {
			t.Errorf("%s is stored with warnings %q", it.Name, it.ApplyWarnings)
		}
	}
}

// downAt is a Readiness by address: the reason a node is not ready, or "?" for
// one not known yet, or "new" for one that just came up.
type downAt map[string]string

func (d downAt) PortState(addr netip.Addr, _ string, _ uint16) (PortState, string) {
	switch why := d[addr.String()]; why {
	case "":
		return PortReady, ""
	case "?":
		return PortUnknown, "not reported yet"
	case "unreported":
		return PortUnreported, "not reported yet"
	case "new":
		return PortSettling, "just came up"
	default:
		return PortNotReady, why
	}
}

func (d downAt) LastPool(string, uint16) []netip.Addr { return nil }
func (d downAt) Resolved(string, Member) string       { return "" }
func (d downAt) Unresolved(string) (Member, bool)     { return Member{}, false }
func (d downAt) Drained(string) bool                  { return false }

// withLast is downAt after a pool was sent.
type withLast struct {
	downAt
	last []netip.Addr
}

func (w withLast) LastPool(string, uint16) []netip.Addr { return w.last }

// TestResolveReadiness: a member that is not ready is left out with its reason
// while another one can carry the port; one that just came up joins while none
// is ready, and is not taken out again; when none is up the last pool stays, or
// all; a member of unknown readiness stays.
func TestResolveReadiness(t *testing.T) {
	b, cache := poolFixture(t)
	const g1, g2 = "g1.net.dp.system.kscale.local", "g2.net.dp.system.kscale.local"
	for _, c := range []struct {
		name     string
		nodes    []string
		down     downAt
		members  []string
		notReady int
		failOpen bool
		unknown  int
		last     string
	}{
		{"all ready", []string{"net/g1", "net/g2"}, downAt{}, []string{g1, g2}, 0, false, 0, ""},
		{"one down", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED"}, []string{g2}, 1, false, 0, "198.51.100.1"},
		{"all down", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED", "198.51.100.2": "EXITED"}, []string{g1, g2}, 2, true, 0, ""},
		{"all down, last pool one", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED", "198.51.100.2": "EXITED"}, []string{g2}, 2, true, 0, "198.51.100.2"},
		{"all down, last pool gone", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED", "198.51.100.2": "EXITED"}, []string{g1, g2}, 2, true, 0, "198.51.100.9"},
		{"the other does not resolve", []string{"net/g1", "net/g5"}, downAt{"198.51.100.1": "EXITED"}, []string{g1}, 1, true, 0, ""},
		{"one down, one unknown", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED", "198.51.100.2": "?"}, []string{g2}, 1, false, 1, ""},
		{"one up, one new", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "new"}, []string{g2}, 1, false, 0, "198.51.100.2"},
		{"one up, one new in the pool", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "new"}, []string{g1, g2}, 0, false, 0, "198.51.100.1"},
		{"both new, one in the pool", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "new", "198.51.100.2": "new"}, []string{g1, g2}, 0, false, 0, "198.51.100.1"},
		{"one down, one new", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED", "198.51.100.2": "new"}, []string{g2}, 1, false, 0, "198.51.100.1"},
		{"one up, one unreported", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "unreported"}, []string{g2}, 1, false, 0, "198.51.100.2"},
		{"one up, one unreported in the pool", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "unreported"}, []string{g1, g2}, 0, false, 1, "198.51.100.1"},
		{"one up, one unreported, nothing sent before", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "unreported"}, []string{g1, g2}, 0, false, 1, ""},
		{"one down, one unreported", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "unreported", "198.51.100.2": "EXITED"}, []string{g1}, 1, false, 1, "198.51.100.2"},
		{"one new, one unreported", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "unreported", "198.51.100.2": "new"}, []string{g2}, 1, false, 0, "198.51.100.2"},
		{"single node new", []string{"net/g1"}, downAt{"198.51.100.1": "new"}, []string{g1}, 0, false, 0, ""},
		{"single node down", []string{"net/g1"}, downAt{"198.51.100.1": "EXITED"}, []string{g1}, 1, true, 0, ""},
	} {
		ready := withLast{downAt: c.down}
		if c.last != "" {
			ready.last = []netip.Addr{netip.MustParseAddr(c.last)}
		}
		tg, err := Resolve(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "svc", Port: "tcp:8443", Nodes: c.nodes}, b, cache, ready)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for _, m := range tg.Members {
			got = append(got, m.Node)
		}
		if strings.Join(got, " ") != strings.Join(c.members, " ") || len(tg.NotReady) != c.notReady || tg.FailOpen != c.failOpen || len(tg.Unknown) != c.unknown {
			t.Errorf("%s: %+v", c.name, tg)
		}
		var leftOut []netip.Addr
		for sel, m := range map[string]struct{ cn, addr string }{"net/g1": {g1, "198.51.100.1"}, "net/g2": {g2, "198.51.100.2"}} {
			if slices.Contains(c.nodes, sel) && !slices.Contains(c.members, m.cn) {
				leftOut = append(leftOut, netip.MustParseAddr(m.addr))
			}
		}
		if !slices.Equal(tg.LeftOut, leftOut) { // never more than one of the two
			t.Errorf("%s: LeftOut %v beside the members %v, want %v", c.name, tg.LeftOut, got, leftOut)
		}
	}
}

// TestResolveFull: of more nodes than a pool takes, those that are down take no
// place, those of the last pool keep theirs, and the rest is reported.
func TestResolveFull(t *testing.T) {
	b, cache := dpbroker.New(), statMap{}
	it := &pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "svc", Port: "tcp:8443"}
	addr := func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) }
	for i := range MaxNodes + 3 {
		cn := fmt.Sprintf("g%02d.workload.dp.system.kscale.local", i)
		b.Add("workload", connectedPeer(t, cn))
		cache[cn] = reported(addr(i))
		it.Nodes = append(it.Nodes, cn)
	}
	resolve := func(r Readiness) (pool []string, tg Target) {
		tg, err := Resolve(it, b, cache, r)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tg.Members {
			pool = append(pool, m.Node)
		}
		return pool, tg
	}
	for _, r := range []Readiness{nil, downAt{}} {
		if pool, tg := resolve(r); strings.Join(pool, " ") != strings.Join(it.Nodes[:MaxNodes], " ") || len(tg.Full) != 3 {
			t.Errorf("all ready: %v, full %v", pool, tg.Full)
		}
	}
	down := downAt{addr(0): "EXITED"}
	pool, tg := resolve(down)
	if strings.Join(pool, " ") != strings.Join(it.Nodes[1:MaxNodes+1], " ") || len(tg.Full) != 2 {
		t.Fatalf("g00 down: %v, full %v", pool, tg.Full)
	}
	if notes := strings.Join(tg.NotReadyNotes("svc"), "\n"); !strings.Contains(notes, "svc: the pool is full (16 nodes), left out: g17.") {
		t.Errorf("notes: %s", notes)
	}
	last := withLast{downAt: downAt{}}
	for _, m := range tg.Members {
		last.last = append(last.last, m.Dest.IPAddr)
	}
	if again, tg := resolve(last); strings.Join(again, " ") != strings.Join(pool, " ") || len(tg.Full) != 3 {
		t.Errorf("g00 back: %v, want the pool of before %v", again, pool)
	}
	last.last = last.last[1:] // g01 was not in it: its place goes to the first that waits
	if again, _ := resolve(last); again[0] != it.Nodes[0] || again[1] != it.Nodes[2] || len(again) != MaxNodes {
		t.Errorf("one place free: %v", again)
	}
}

// TestDiffNotReady: diff names the member left out, and says when readiness is
// ignored because no member is ready. Apply does not fail on either.
func TestDiffNotReady(t *testing.T) {
	b, cache := poolFixture(t)
	s := &Service{Handlers: New(), Broker: b, Cache: cache, Ready: downAt{"198.51.100.1": "container web is EXITED"}}
	ctx := context.Background()
	for _, req := range []*pbaccess.ResourceL4RouteActionApplyArgsDTO{
		{Name: "pool", Port: "tcp:8443", Nodes: []string{"net/g1", "net/g2"}},
		{Name: "one", Port: "tcp:8444", Node: "net/g1"},
	} {
		if _, err := s.Apply(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := s.Diff(ctx, &pbaccess.ResourceL4RouteActionDiffArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	got := "\n" + strings.Join(resp.Entries, "\n") + "\n"
	for _, want := range []string{
		"\npool tcp:8443: node not ready: net/g1: container web is EXITED\n",
		"\none tcp:8444: node not ready: net/g1: container web is EXITED\n",
		"\none tcp:8444: no node is ready: still sent to g1.net.dp.system.kscale.local\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diff lacks %q:%s", want, got)
		}
	}
	if strings.Contains(got, "pool tcp:8443: no node is ready") {
		t.Errorf("diff:%s", got)
	}
}

// drainedNodes is withLast with nodes in maintenance, by selector or CommonName.
type drainedNodes struct {
	withLast
	drained map[string]bool
}

func (d drainedNodes) Drained(sel string) bool { return d.drained[sel] }

// TestResolveDrained: a member in maintenance is left out while another can take
// over, and stays while none can; one that does not resolve is not reported as
// unresolved.
func TestResolveDrained(t *testing.T) {
	b, cache := poolFixture(t)
	const g1, g2 = "g1.net.dp.system.kscale.local", "g2.net.dp.system.kscale.local"
	a2 := netip.MustParseAddr("198.51.100.2")
	for _, c := range []struct {
		name    string
		nodes   []string
		down    downAt
		last    []netip.Addr
		drained []string
		members []string
		out     int
		kept    int
	}{
		{"another is ready", []string{"net/g1", "net/g2"}, nil, nil, []string{g1}, []string{g2}, 1, 0},
		{"another of unknown readiness", []string{"net/g1", "net/g2"}, downAt{"198.51.100.2": "?"}, nil, []string{g1}, []string{g2}, 1, 0},
		{"another is down", []string{"net/g1", "net/g2"}, downAt{"198.51.100.2": "EXITED"}, nil, []string{g1}, []string{g1}, 0, 1},
		{"another just came up", []string{"net/g1", "net/g2"}, downAt{"198.51.100.2": "new"}, nil, []string{g1}, []string{g1}, 0, 1},
		{"another settles in the last pool", []string{"net/g1", "net/g2"}, downAt{"198.51.100.2": "new"}, []netip.Addr{a2}, []string{g1}, []string{g2}, 1, 0},
		{"none is up", []string{"net/g1", "net/g2"}, downAt{"198.51.100.1": "EXITED", "198.51.100.2": "EXITED"}, nil, []string{g1}, []string{g1, g2}, 0, 1},
		{"the only one", []string{"net/g1"}, nil, nil, []string{g1}, []string{g1}, 0, 1},
		{"all", []string{"net/g1", "net/g2"}, nil, nil, []string{g1, g2}, []string{g1, g2}, 0, 2},
		{"gone", []string{"net/g1", "net/g5"}, nil, nil, []string{"net/g5"}, []string{g1}, 1, 0},
	} {
		r := drainedNodes{withLast{c.down, c.last}, map[string]bool{}}
		for _, d := range c.drained {
			r.drained[d] = true
		}
		tg, err := Resolve(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "svc", Port: "tcp:8443", Nodes: c.nodes}, b, cache, r)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var got []string
		for _, m := range tg.Members {
			got = append(got, m.Node)
		}
		if strings.Join(got, ",") != strings.Join(c.members, ",") || len(tg.Drained)+len(tg.DrainedAway) != c.out || len(tg.DrainKept) != c.kept || len(tg.Unresolved) != 0 {
			t.Errorf("%s: %+v", c.name, tg)
		}
	}
}
