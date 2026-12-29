package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dns/control"
	"github.com/on-keyday/kscale/dns/server"
)

const (
	cfZone   = "zone1"
	cfDomain = "cdn.example.com"
	cfMark   = "Created via kscale" // spelled out: records in real zones carry it
)

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Comment string `json:"comment,omitempty"`
}

// fakeCloudflare is the part of the Cloudflare API the backend uses, over one zone.
type fakeCloudflare struct {
	mu         sync.Mutex
	records    []cfRecord
	nextID     int
	writes     []string         // "create A 192.0.2.1", "delete A 192.0.2.1"
	bodies     []map[string]any // of the creates
	refuse     string           // requests of this method fail; "writes", "all"
	refusePage int              // this page of the record list fails
	// onWrite runs before the next write, once.
	onWrite func(f *fakeCloudflare)
}

func (f *fakeCloudflare) addLocked(r cfRecord) cfRecord {
	f.nextID++
	r.ID = fmt.Sprint("r", f.nextID)
	f.records = append(f.records, r)
	return r
}

func (f *fakeCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(result any, info map[string]int) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result, "result_info": info})
	}
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 1, "message": msg}}})
	}
	const base = "/zones/" + cfZone
	if r.Method != http.MethodGet {
		if g := f.onWrite; g != nil {
			f.onWrite = nil
			g(f)
		}
	}
	if f.refuse == "all" || f.refuse == r.Method || f.refuse == "writes" && r.Method != http.MethodGet {
		fail(http.StatusForbidden, "refused")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base:
		reply(map[string]string{"id": cfZone, "name": "example.com"}, nil)
	case r.Method == http.MethodGet && r.URL.Path == base+"/dns_records":
		// Two a page, so that nothing passes by looking at the first page only.
		const per = 2
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == f.refusePage {
			fail(http.StatusForbidden, "refused")
			return
		}
		from := min((page-1)*per, len(f.records))
		reply(f.records[from:min(from+per, len(f.records))], map[string]int{
			"page": page, "per_page": per, "total_pages": (len(f.records) + per - 1) / per, "total_count": len(f.records)})
	case r.Method == http.MethodPost && r.URL.Path == base+"/dns_records":
		var rec cfRecord
		var body map[string]any
		raw, err := io.ReadAll(r.Body)
		if err := errors.Join(err, json.Unmarshal(raw, &rec), json.Unmarshal(raw, &body)); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		f.bodies = append(f.bodies, body)
		for _, o := range f.records {
			if o.Type == rec.Type && o.Name == rec.Name && o.Content == rec.Content {
				fail(http.StatusBadRequest, "An identical record already exists.")
				return
			}
		}
		f.writes = append(f.writes, "create "+rec.Type+" "+rec.Content)
		reply(f.addLocked(rec), nil)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, base+"/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, base+"/dns_records/")
		i := slices.IndexFunc(f.records, func(o cfRecord) bool { return o.ID == id })
		if i < 0 {
			fail(http.StatusNotFound, "Record does not exist.")
			return
		}
		f.writes = append(f.writes, "delete "+f.records[i].Type+" "+f.records[i].Content)
		f.records = slices.Delete(f.records, i, i+1)
		reply(map[string]string{"id": id}, nil)
	default:
		fail(http.StatusNotFound, r.Method+" "+r.URL.Path)
	}
}

// add puts records into the zone that this agent did not make.
func (f *fakeCloudflare) add(rs ...cfRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range rs {
		f.addLocked(r)
	}
}

func (f *fakeCloudflare) setRefuse(v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refuse = v
}

// managed is the content of the domain's marked A records, sorted.
func (f *fakeCloudflare) managed() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records {
		if r.Type == "A" && r.Name == cfDomain && r.Comment == cfMark {
			out = append(out, r.Content)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (f *fakeCloudflare) takeWrites() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := strings.Join(f.writes, ", ")
	f.writes = nil
	return w
}

// newCloudflare returns a configured, not started, controller on f.
func newCloudflare(t *testing.T, f *fakeCloudflare) *control.Controller {
	t.Helper()
	return newCloudflareResyncing(t, f, time.Hour)
}

func newCloudflareResyncing(t *testing.T, f *fakeCloudflare, resync time.Duration) *control.Controller {
	t.Helper()
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	logger := slog.New(slog.DiscardHandler)
	c := control.New(logger, server.NewCloudflareDNSWithTimes(10*time.Millisecond, resync, logger,
		cloudflare.BaseURL(ts.URL), cloudflare.UsingRateLimit(10000), cloudflare.UsingRetryPolicy(0, 0, 0)))
	t.Cleanup(func() { c.Stop() })
	must(t, c.SetDomain(cfDomain))
	must(t, c.SetAPIToken("token"))
	must(t, c.SetZoneID(cfZone))
	return c
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func addrs(vips ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range vips {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}

// reported is what vip.applied_on is derived from.
func reported(c *control.Controller) string {
	var out []string
	for _, s := range c.Stats() {
		if s.CdnAppRealtime != nil && s.CdnAppRealtime.Vip != nil {
			out = append(out, s.CdnAppRealtime.Vip.Items...)
		}
	}
	return strings.Join(out, " ")
}

func eventually(t *testing.T, what string, get func() string, want string) {
	t.Helper()
	var got string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if got = get(); got == want {
			return
		}
	}
	t.Fatalf("%s = %q, want %q", what, got, want)
}

func equal(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %q, want %q", what, got, want)
	}
}

// settle does now what the worker would do in the background: write what is owed to the
// zone. So nothing written after it means that nothing was owed.
func settle(t *testing.T, c *control.Controller) {
	t.Helper()
	_ = c.Server().SyncVIPs(t.Context()) // an error if the writes are paused, as they may be
}

// settleAfterNoSetVips is settle once the UpdateVips so far have waited for NoSetVips.
func settleAfterNoSetVips(t *testing.T, c *control.Controller) {
	t.Helper()
	time.Sleep(c.NoSetVips + 100*time.Millisecond)
	settle(t, c)
}

func TestCloudflareFollowsTheVipSetWhileRunning(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	ctx := t.Context()
	must(t, c.UpdateVip(addrs("192.0.2.1")[0], false))
	equal(t, "reported before Start", reported(c), "")
	must(t, c.Start(ctx))
	equal(t, "writes at Start", f.takeWrites(), "create A 192.0.2.1")
	equal(t, "reported", reported(c), "192.0.2.1")

	must(t, c.SetVips(ctx, addrs("192.0.2.2", "192.0.2.1", "2001:db8::1"), nil))
	equal(t, "writes at an addition", f.takeWrites(), "create A 192.0.2.2")
	equal(t, "reported", reported(c), "192.0.2.1 192.0.2.2")

	// The record of the new VIP comes before the old one goes.
	must(t, c.SetVips(ctx, addrs("192.0.2.2", "192.0.2.3"), addrs("192.0.2.1")))
	equal(t, "writes at a replacement", f.takeWrites(), "create A 192.0.2.3, delete A 192.0.2.1")
	equal(t, "reported", reported(c), "192.0.2.2 192.0.2.3")

	// An UpdateVip that started before the deletion and arrives after it.
	must(t, c.UpdateVip(addrs("192.0.2.1")[0], false))
	settle(t, c)
	equal(t, "writes at a late UpdateVip", f.takeWrites(), "")
	must(t, c.SetVips(ctx, nil, addrs("192.0.2.1", "192.0.2.2", "192.0.2.3")))
	equal(t, "writes at the deletion of all", f.takeWrites(), "delete A 192.0.2.2, delete A 192.0.2.3")
	equal(t, "reported", reported(c), "")
}

// A control plane without SetVips: UpdateVip alone, one VIP a call.
func TestCloudflareCollectsUpdateVips(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	// Left by an earlier run; it may be a VIP whose push has not arrived yet.
	f.add(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.9", Comment: cfMark})
	must(t, c.Start(t.Context()))
	for _, v := range addrs("192.0.2.1", "192.0.2.2") {
		must(t, c.UpdateVip(v, false))
	}
	eventually(t, "A records", f.managed, "192.0.2.1 192.0.2.2 192.0.2.9")
	eventually(t, "reported", func() string { return reported(c) }, "192.0.2.1 192.0.2.2 192.0.2.9")

	// A newer control plane withdraws it; a later, older one adds again.
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1", "192.0.2.2"), addrs("192.0.2.9")))
	equal(t, "A records", f.managed(), "192.0.2.1 192.0.2.2")
	c.NoSetVips = 50 * time.Millisecond
	conn, cut := context.WithCancel(t.Context())
	c.ControlPlaneConnected(conn)
	must(t, c.UpdateVip(addrs("192.0.2.9")[0], false))
	cut() // before it is known to be an older one
	settleAfterNoSetVips(t, c)
	equal(t, "A records after a short connection", f.managed(), "192.0.2.1 192.0.2.2")

	// The wait of one connection says nothing about the next, which was not sent the VIP.
	c.ControlPlaneConnected(t.Context())
	must(t, c.UpdateVip(addrs("192.0.2.9")[0], false))
	c.ControlPlaneConnected(t.Context())
	settleAfterNoSetVips(t, c)
	equal(t, "A records on the next connection", f.managed(), "192.0.2.1 192.0.2.2")
	must(t, c.UpdateVip(addrs("192.0.2.9")[0], false))
	eventually(t, "A records", f.managed, "192.0.2.1 192.0.2.2 192.0.2.9")
}

// The control plane withdraws a VIP that is declared. An older one starts a new
// connection with an UpdateVip for every VIP, that one too: it is not published in between.
func TestCloudflareWithheldVip(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	ctx := t.Context()
	must(t, c.SetVips(ctx, addrs("192.0.2.1", "192.0.2.2"), nil))
	must(t, c.Start(ctx))
	must(t, c.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")))
	f.takeWrites()

	c.NoSetVips = 500 * time.Millisecond
	for _, withdrawn := range [][]netip.Addr{addrs("192.0.2.1"), nil} { // nil: it does not know yet
		c.ControlPlaneConnected(ctx)
		for _, v := range addrs("192.0.2.1", "192.0.2.2") {
			must(t, c.UpdateVip(v, false))
		}
		settle(t, c)
		must(t, c.SetVips(ctx, addrs("192.0.2.2"), withdrawn))
		must(t, c.UpdateVip(addrs("192.0.2.1")[0], false))
		settleAfterNoSetVips(t, c)
		equal(t, "writes at a reconnect", f.takeWrites(), "")
		equal(t, "reported", reported(c), "192.0.2.2")
	}
	must(t, c.SetVips(ctx, addrs("192.0.2.1", "192.0.2.2"), nil))
	equal(t, "writes when it is no longer withdrawn", f.takeWrites(), "create A 192.0.2.1")
}

// What a control plane sends when one VIP is in use and another on standby (vip.Assigned).
// A restart of the agent writes nothing, and the name has an address at every moment of a
// replacement, also if the agent restarted before it.
func TestCloudflareStandbyVip(t *testing.T) {
	f := &fakeCloudflare{}
	ctx := t.Context()
	a, b := addrs("192.0.2.1"), addrs("192.0.2.2")
	var c *control.Controller
	for i, writes := range []string{"create A 192.0.2.1", "", ""} {
		c = newCloudflare(t, f)
		c.ControlPlaneConnected(ctx)
		must(t, c.UpdateVip(a[0], false))
		if i == 2 { // started before the push
			must(t, c.Start(ctx))
			settle(t, c)
			must(t, c.SetVips(ctx, a, b))
		} else {
			must(t, c.SetVips(ctx, a, b))
			must(t, c.Start(ctx))
		}
		settle(t, c)
		equal(t, "writes", f.takeWrites(), writes)
		equal(t, "reported", reported(c), "192.0.2.1")
		if i < 2 {
			must(t, c.Stop())
		}
	}
	must(t, c.UpdateVip(b[0], false))
	must(t, c.SetVips(ctx, b, a))
	equal(t, "writes when the one in use is deleted", f.takeWrites(), "create A 192.0.2.2, delete A 192.0.2.1")
}

func TestCloudflareLeavesOtherRecordsAlone(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	others := []cfRecord{
		{Type: "A", Name: cfDomain, Content: "198.51.100.1"},                                     // no mark
		{Type: "A", Name: cfDomain, Content: "198.51.100.2", Comment: "not " + cfMark},           // another comment
		{Type: "TXT", Name: cfDomain, Content: "v=spf1 -all", Comment: cfMark},                   // another type
		{Type: "MX", Name: cfDomain, Content: "mail.example.com"},                                //
		{Type: "CAA", Name: cfDomain, Content: `0 issue "ca.example"`},                           //
		{Type: "AAAA", Name: cfDomain, Content: "2001:db8::1", Comment: cfMark},                  //
		{Type: "A", Name: "my" + cfDomain, Content: "198.51.100.3", Comment: cfMark},             // no label boundary
		{Type: "A", Name: "www." + cfDomain, Content: "198.51.100.4", Comment: cfMark},           // a subdomain
		{Type: "CNAME", Name: "docs." + cfDomain, Content: "docs.example.net"},                   //
		{Type: "TXT", Name: "_acme-challenge." + cfDomain, Content: "token", Comment: "by hand"}, //
	}
	f.add(others...)
	f.add(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.9", Comment: cfMark}) // ours, stale
	check := func(when string) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, o := range others {
			if !slices.ContainsFunc(f.records, func(r cfRecord) bool { r.ID = ""; return r == o }) {
				t.Errorf("%s: %+v is gone", when, o)
			}
		}
	}

	// Every address in the zone is withdrawn: only the mark, type and name protect them.
	all := addrs("192.0.2.9", "198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "2001:db8::1")
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1"), all))
	must(t, c.Start(t.Context()))
	check("Start")
	equal(t, "writes at Start", f.takeWrites(), "create A 192.0.2.1, delete A 192.0.2.9")
	must(t, c.SetVips(t.Context(), addrs("192.0.2.2"), append(all, addrs("192.0.2.1")...)))
	check("a change")
	f.takeWrites()

	// Stop leaves the records, its own too, and nothing is written after it.
	must(t, c.Stop())
	must(t, c.SetVips(t.Context(), nil, append(all, addrs("192.0.2.2")...)))
	check("Stop")
	equal(t, "writes at and after Stop", f.takeWrites(), "")
	equal(t, "reported after Stop", reported(c), "192.0.2.2")

	// Started again, it catches up.
	must(t, c.Start(t.Context()))
	check("the second Start")
	equal(t, "writes at the second Start", f.takeWrites(), "delete A 192.0.2.2")
}

// A record of the VIP that somebody else made serves as it is, and is not ours to delete.
func TestCloudflareUsesAnUnmarkedRecordOfTheVip(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	f.add(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.1"})
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1"), nil))
	must(t, c.Start(t.Context()))
	equal(t, "reported", reported(c), "192.0.2.1")
	must(t, c.SetVips(t.Context(), nil, addrs("192.0.2.1")))
	equal(t, "writes", f.takeWrites(), "")
	equal(t, "reported", reported(c), "")
}

func TestCloudflareRetriesAndReportsOnlyWhatIsPublished(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	ctx := t.Context()
	must(t, c.SetVips(ctx, addrs("192.0.2.1"), nil))
	must(t, c.Start(ctx))
	f.setRefuse("writes")
	if err := c.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")); err == nil {
		t.Fatal("SetVips reported success while the API refuses writes")
	}
	equal(t, "reported", reported(c), "192.0.2.1")
	equal(t, "A records", f.managed(), "192.0.2.1")
	f.setRefuse("")
	eventually(t, "A records", f.managed, "192.0.2.2")
	eventually(t, "reported", func() string { return reported(c) }, "192.0.2.2")
}

// Two agents of one name: the other one creates the record between this one's
// list and its create.
func TestCloudflareLosesARaceWithoutAnError(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	must(t, c.Start(t.Context()))
	f.mu.Lock()
	f.onWrite = func(f *fakeCloudflare) {
		f.addLocked(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.1", Comment: cfMark})
	}
	f.mu.Unlock()
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1"), nil))
	equal(t, "reported", reported(c), "192.0.2.1")
	equal(t, "A records", f.managed(), "192.0.2.1")
}

func TestCloudflareStartFailsWithoutItsConfig(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	c := control.New(logger, server.NewCloudflareDNS(logger, cloudflare.BaseURL("http://127.0.0.1:1")))
	if err := c.Start(t.Context()); err == nil {
		t.Fatal("Start succeeded without a token, zone and domain")
	}
	equal(t, "status", fmt.Sprint(status(c)), fmt.Sprint(consts.AppStatusError))
}

func TestCloudflareReportsAVipItCouldNotWithdraw(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	ctx := t.Context()
	must(t, c.SetVips(ctx, addrs("192.0.2.1", "192.0.2.2"), nil))
	must(t, c.Start(ctx))
	f.setRefuse(http.MethodDelete)
	if err := c.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")); err == nil {
		t.Fatal("SetVips reported success while the API refuses deletions")
	}
	equal(t, "reported", reported(c), "192.0.2.1 192.0.2.2")
	f.setRefuse("")
	eventually(t, "reported", func() string { return reported(c) }, "192.0.2.2")

	// A VIP that cannot be added does not hold back a withdrawal while another
	// one serves.
	f.add(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.9", Comment: cfMark})
	f.setRefuse(http.MethodPost)
	if err := c.SetVips(ctx, addrs("192.0.2.2", "192.0.2.3"), addrs("192.0.2.9")); err == nil {
		t.Fatal("SetVips reported success while the API refuses additions")
	}
	equal(t, "A records", f.managed(), "192.0.2.2")
	// But the last one serving is kept until its replacement is there.
	if err := c.SetVips(ctx, addrs("192.0.2.3"), addrs("192.0.2.2")); err == nil {
		t.Fatal("SetVips reported success while the API refuses additions")
	}
	equal(t, "A records", f.managed(), "192.0.2.2")
	f.setRefuse("")
	eventually(t, "A records", f.managed, "192.0.2.3")
}

// Somebody deletes the record; nothing changes on this side.
func TestCloudflareRepairsTheZone(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflareResyncing(t, f, 20*time.Millisecond)
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1"), nil))
	must(t, c.Start(t.Context()))
	for range 2 {
		f.mu.Lock()
		f.records = nil
		f.mu.Unlock()
		eventually(t, "A records", f.managed, "192.0.2.1")
	}
}

func TestCloudflareFollowsADomainChange(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1"), nil))
	must(t, c.Start(t.Context()))
	must(t, c.SetDomain("new.example.com"))
	eventually(t, "names", func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		var names []string
		for _, r := range f.records {
			names = append(names, r.Name)
		}
		return strings.Join(names, " ")
	}, cfDomain+" new.example.com")
	eventually(t, "reported", func() string { return reported(c) }, "192.0.2.1")
}

func status(c *control.Controller) consts.AppStatus {
	return consts.AppStatus(*c.Stats()[0].CdnAppRealtime.Appstat)
}

// The record names the VIP itself (not a Cloudflare proxy, which would not pass the
// VIP's other ports) and can be moved within minutes.
func TestCloudflareCreatesAPlainRecord(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	must(t, c.SetVips(t.Context(), addrs("192.0.2.1"), nil))
	must(t, c.Start(t.Context()))
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) != 1 {
		t.Fatalf("%d creates, want 1", len(f.bodies))
	}
	for k, want := range map[string]any{"type": "A", "name": cfDomain, "content": "192.0.2.1", "ttl": 300.0, "proxied": false, "comment": cfMark} {
		if got, ok := f.bodies[0][k]; !ok || got != want {
			t.Errorf("%s = %v, want %v", k, got, want)
		}
	}
}

// An agent restarted while the API does not answer: the VIP changes that follow are
// refused, not taken in silence, and reach the zone once it answers.
func TestCloudflareStartedDuringAnOutage(t *testing.T) {
	f := &fakeCloudflare{}
	f.add(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.1", Comment: cfMark})
	c := newCloudflare(t, f)
	ctx := t.Context()
	must(t, c.SetVips(ctx, addrs("192.0.2.1"), nil))
	f.setRefuse("all")
	if err := c.Start(ctx); err == nil {
		t.Fatal("Start hid that the zone could not be read")
	}
	equal(t, "status", fmt.Sprint(status(c)), fmt.Sprint(consts.AppStatusRunning))
	if err := c.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")); err == nil {
		t.Fatal("SetVips reported success during the outage")
	}
	equal(t, "reported", reported(c), "")
	f.setRefuse("")
	eventually(t, "A records", f.managed, "192.0.2.2")
	eventually(t, "reported", func() string { return reported(c) }, "192.0.2.2")

	// Stop reaches a server whose Start failed.
	must(t, c.Stop())
	f.setRefuse("all")
	if err := c.Start(ctx); err == nil {
		t.Fatal("the second Start hid the outage")
	}
	must(t, c.Stop())
	f.setRefuse("")
	must(t, c.SetVips(ctx, addrs("192.0.2.3"), nil))
	time.Sleep(100 * time.Millisecond) // several retry delays
	equal(t, "A records after Stop", f.managed(), "192.0.2.2")
}

// Nothing is written on the strength of a part of the list.
func TestCloudflareReadFailures(t *testing.T) {
	for name, set := range map[string]func(f *fakeCloudflare, on bool){
		"every read": func(f *fakeCloudflare, on bool) { f.setRefuse(map[bool]string{true: http.MethodGet}[on]) },
		"page 2": func(f *fakeCloudflare, on bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.refusePage = map[bool]int{true: 2}[on]
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeCloudflare{}
			c := newCloudflare(t, f)
			ctx := t.Context()
			f.add(cfRecord{Type: "TXT", Name: cfDomain, Content: "a"}, cfRecord{Type: "TXT", Name: cfDomain, Content: "b"})
			must(t, c.SetVips(ctx, addrs("192.0.2.1", "192.0.2.2"), nil)) // on page 2
			must(t, c.Start(ctx))
			f.takeWrites()
			set(f, true)
			if err := c.SetVips(ctx, addrs("192.0.2.2", "192.0.2.3"), addrs("192.0.2.1")); err == nil {
				t.Fatal("SetVips reported success without having read the zone")
			}
			equal(t, "writes", f.takeWrites(), "")
			equal(t, "reported", reported(c), "192.0.2.1 192.0.2.2")
			set(f, false)
			eventually(t, "reported", func() string { return reported(c) }, "192.0.2.2 192.0.2.3")
			equal(t, "writes", f.takeWrites(), "create A 192.0.2.3, delete A 192.0.2.1")
		})
	}
}

// A VIP the control plane does not mention is not a deleted one: it may have lost its
// state, and be given other VIPs since.
func TestCloudflareAbsenceIsNotADeletion(t *testing.T) {
	f := &fakeCloudflare{}
	f.add(cfRecord{Type: "A", Name: cfDomain, Content: "192.0.2.1", Comment: cfMark}) // of an earlier run
	c := newCloudflare(t, f)
	ctx := t.Context()
	must(t, c.SetVips(ctx, nil, nil))
	must(t, c.Start(ctx))
	equal(t, "A records", f.managed(), "192.0.2.1")
	must(t, c.SetVips(ctx, addrs("192.0.2.7"), nil))
	equal(t, "A records", f.managed(), "192.0.2.1 192.0.2.7")
	must(t, c.SetVips(ctx, nil, addrs("192.0.2.7")))
	equal(t, "A records", f.managed(), "192.0.2.1")
	equal(t, "reported", reported(c), "192.0.2.1") // the control plane sees it as drift
}

// Two agents of one name; one loses the control plane, and the VIPs change.
func TestCloudflareWritesNothingWithoutTheControlPlane(t *testing.T) {
	f := &fakeCloudflare{}
	ctx := t.Context()
	cut := newCloudflareResyncing(t, f, 10*time.Millisecond)
	conn, disconnect := context.WithCancel(ctx)
	cut.ControlPlaneConnected(conn)
	must(t, cut.SetVips(ctx, addrs("192.0.2.1"), addrs("192.0.2.2")))
	must(t, cut.Start(ctx))
	other := newCloudflare(t, f)
	must(t, other.Start(ctx))
	disconnect()
	time.Sleep(50 * time.Millisecond) // a sync that was under way
	must(t, other.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")))
	f.takeWrites()
	time.Sleep(100 * time.Millisecond) // several resyncs of cut
	equal(t, "writes of the agent that was cut off", f.takeWrites(), "")
	equal(t, "A records", f.managed(), "192.0.2.2")

	// Connected again, it waits for the push, then repairs as before. The end of an
	// earlier connection does not stop it.
	conn2, disconnect2 := context.WithCancel(ctx)
	cut.ControlPlaneConnected(conn2)
	time.Sleep(50 * time.Millisecond)
	equal(t, "writes before the push", f.takeWrites(), "")
	cut.ControlPlaneConnected(ctx)
	must(t, cut.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")))
	disconnect2()
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	f.records = nil
	f.mu.Unlock()
	eventually(t, "A records", f.managed, "192.0.2.2")
}

// The connection ends while a sync is between its create and its delete, and the VIP it
// is about to withdraw is applied again.
func TestCloudflareLosingTheControlPlaneEndsASync(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	ctx := t.Context()
	conn, disconnect := context.WithCancel(ctx)
	c.ControlPlaneConnected(conn)
	must(t, c.SetVips(ctx, addrs("192.0.2.1"), nil))
	must(t, c.Start(ctx))
	f.takeWrites()
	f.mu.Lock()
	f.onWrite = func(*fakeCloudflare) {
		disconnect()
		time.Sleep(50 * time.Millisecond) // the pause gets through
	}
	f.mu.Unlock()
	if err := c.SetVips(ctx, addrs("192.0.2.2"), addrs("192.0.2.1")); err == nil {
		t.Error("SetVips reported success for a sync that was cut short")
	}
	f.mu.Lock()
	f.onWrite = nil
	f.mu.Unlock()
	if err := c.SetVips(conn, addrs("192.0.2.2"), addrs("192.0.2.1")); err == nil {
		t.Error("a push of a connection that is over was taken")
	}
	time.Sleep(200 * time.Millisecond)
	if w := f.takeWrites(); strings.Contains(w, "delete") {
		t.Errorf("writes = %q, want no deletion", w)
	}
}

// The control plane gives a challenge to every agent, and again to one that reconnects.
func TestCloudflareTakesAChallengeTwice(t *testing.T) {
	f := &fakeCloudflare{}
	c := newCloudflare(t, f)
	for range 2 {
		if err := c.SetAcmeToken(cfDomain, "token"); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetAcmeToken(cfDomain, "another"); err != nil { // the wildcard's
		t.Fatal(err)
	}
	// Another agent is faster, between the look at the zone and the write.
	f.mu.Lock()
	f.onWrite = func(f *fakeCloudflare) {
		f.addLocked(cfRecord{Type: "TXT", Name: "_acme-challenge." + cfDomain, Content: "raced"})
	}
	f.mu.Unlock()
	if err := c.SetAcmeToken(cfDomain, "raced"); err != nil {
		t.Fatal(err)
	}
	if got := f.takeWrites(); got != "create TXT token, create TXT another" {
		t.Errorf("writes: %s", got)
	}
}
