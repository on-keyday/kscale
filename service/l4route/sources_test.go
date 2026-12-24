package l4route

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy([]string{"203.0.113.9/24", " 198.51.100.7 ", "::/0"}, []string{"2001:db8::1", "::ffff:203.0.113.77/120"})
	if err != nil {
		t.Fatal(err)
	}
	if a, d := Strings(p.Allow), Strings(p.Deny); !slices.Equal(a, []string{"203.0.113.0/24", "198.51.100.7/32", "::/0"}) ||
		!slices.Equal(d, []string{"2001:db8::1/128", "203.0.113.0/24"}) {
		t.Fatalf("allow %q deny %q", a, d)
	}
	for _, bad := range []string{"", " ", "example.org", "203.0.113.0/33", "203.0.113", "fe80::1%eth0", "tcp:80", "2001:db8::/129"} {
		if _, err := ParsePolicy([]string{bad}, nil); err == nil || !strings.Contains(err.Error(), "allow_sources") {
			t.Errorf("allow %q: %v", bad, err)
		}
		if _, err := ParsePolicy(nil, []string{bad}); err == nil || !strings.Contains(err.Error(), "deny_sources") {
			t.Errorf("deny %q: %v", bad, err)
		}
	}
	if _, err := ParsePolicy([]string{"203.0.113.0/24", "203.0.113.1/24"}, nil); err == nil {
		t.Error("one prefix twice accepted")
	}
}

// TestApplySources: apply stores what was written, and refuses a bad entry and a set
// past the l4lb's limit without storing it.
func TestApplySources(t *testing.T) {
	if MaxSources != l4lbdrv.MaxSourcePolicyPrefixes {
		t.Fatalf("MaxSources = %d, l4lbdrv takes %d", MaxSources, l4lbdrv.MaxSourcePolicyPrefixes)
	}
	b, cache := poolFixture(t)
	s := &Service{Handlers: New(), Broker: b, Cache: cache}
	ctx := context.Background()
	apply := func(name, port string, allow, deny []string) error {
		_, err := s.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: name, Port: port, Node: "net/g1", AllowSources: allow, DenySources: deny})
		return err
	}
	if err := apply("a", "tcp:8443", []string{"203.0.113.9/24", "2001:db8::/48"}, []string{"203.0.113.7"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceL4RouteActionGetArgsDTO{Name: "a"})
	if err != nil || !slices.Equal(got.AllowSources, []string{"203.0.113.9/24", "2001:db8::/48"}) || !slices.Equal(got.DenySources, []string{"203.0.113.7"}) {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if err := apply("b", "tcp:8444", []string{"203.0.113.0/40"}, nil); err == nil {
		t.Error("a bad CIDR accepted")
	}
	if err := apply("b", "tcp:8444", []string{""}, nil); err == nil {
		t.Error("an empty entry accepted")
	}
	var many []string
	for i := range MaxSources - 2 {
		many = append(many, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	if err := apply("b", "tcp:8444", nil, many); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("past the limit: %v", err)
	}
	if n := len(s.Handlers.Desired()); n != 1 {
		t.Fatalf("%d routes stored, want 1", n)
	}
	if err := apply("b", "tcp:8444", nil, many[:MaxSources-3]); err != nil {
		t.Errorf("at the limit: %v", err)
	}
}

// TestWithheldRoute: an l4lb that did not get the route is in the route's apply and diff.
func TestWithheldRoute(t *testing.T) {
	b, cache := poolFixture(t)
	s := &Service{Handlers: New(), Broker: b, Cache: cache, Withheld: func(port string) []string {
		if port == "tcp:8443" {
			return []string{"lb1: too old"}
		}
		return nil
	}}
	ctx := context.Background()
	if _, err := s.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "a", Port: "tcp:08443", Node: "net/g1", DenySources: []string{"203.0.113.7"}}); err == nil || !strings.Contains(err.Error(), "lb1: too old") {
		t.Fatalf("apply = %v", err)
	}
	// Withheld and unresolved: still an error, which says both.
	if _, err := s.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "a", Port: "tcp:8443", Node: "net/g5", DenySources: []string{"203.0.113.7"}}); err == nil || !strings.Contains(err.Error(), "lb1: too old") || !strings.Contains(err.Error(), "not programmed yet: ") {
		t.Fatalf("apply of an unresolved route = %v", err)
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "b", Port: "tcp:8444", Node: "net/g1"}); err != nil {
		t.Fatalf("apply of another route = %v", err)
	}
	resp, err := s.Diff(ctx, &pbaccess.ResourceL4RouteActionDiffArgsDTO{})
	if err != nil || !slices.Contains(resp.Entries, "a tcp:8443: withheld from lb1: too old") {
		t.Fatalf("diff = %q, %v", resp, err)
	}
}

func TestDiffCoveredSource(t *testing.T) {
	b, cache := poolFixture(t)
	s := &Service{Handlers: New(), Broker: b, Cache: cache}
	if _, err := s.Apply(context.Background(), &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "a", Port: "tcp:8443", Node: "net/g1",
		AllowSources: []string{"203.0.113.0/24", "198.51.100.0/24", "2001:db8::/48"}, DenySources: []string{"203.0.0.0/16", "198.51.100.7"}}); err != nil {
		t.Fatal(err)
	}
	resp, err := s.Diff(context.Background(), &pbaccess.ResourceL4RouteActionDiffArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range resp.Entries {
		if strings.Contains(e, "allowed source") {
			got = append(got, e)
		}
	}
	if want := []string{"a tcp:8443: allowed source 203.0.113.0/24 is denied by 203.0.0.0/16"}; !slices.Equal(got, want) {
		t.Fatalf("diff = %q, want %q", got, want)
	}
}

// TestPersistFiltered: the entry an older control plane restores has no route with a
// policy; both entries together restore everything; a route declared meanwhile on the
// name or the port of a filtered one stays.
func TestPersistFiltered(t *testing.T) {
	ctx := context.Background()
	h := New()
	for _, r := range []*pbaccess.ResourceL4RouteActionApplyArgsDTO{
		{Name: "open", Port: "tcp:22", Node: "g1"},
		{Name: "allow", Port: "tcp:8443", Node: "g1", AllowSources: []string{"203.0.113.0/24"}},
		{Name: "deny", Port: "tcp:8444", Node: "g1", DenySources: []string{"2001:db8::/48"}},
	} {
		if _, err := h.Apply(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	openRaw, err := OpenPersist{h}.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	filteredRaw, err := FilteredPersist{h}.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	names := func(h *Handlers) string {
		var out []string
		for _, it := range h.Desired() {
			out = append(out, fmt.Sprintf("%s %s %v %v", it.Name, it.Port, it.AllowSources, it.DenySources))
		}
		slices.Sort(out)
		return strings.Join(out, "; ")
	}
	older := New()
	if err := older.Restore(openRaw); err != nil || names(older) != "open tcp:22 [] []" {
		t.Fatalf("an older control plane restores %q, %v", names(older), err)
	}
	restore := func(open json.RawMessage) *Handlers {
		t.Helper()
		r := New()
		if err := (OpenPersist{r}).Restore(open); err != nil {
			t.Fatal(err)
		}
		if err := (FilteredPersist{r}).Restore(filteredRaw); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := restore(openRaw); names(r) != names(h) {
		t.Fatalf("restored %q, want %q", names(r), names(h))
	}
	for _, r := range []*pbaccess.ResourceL4RouteActionApplyArgsDTO{
		{Name: "allow", Port: "tcp:9000", Node: "g2"},
		{Name: "other", Port: "tcp:8444", Node: "g2"},
	} {
		if _, err := older.Apply(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	later, err := older.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(restore(later)), "allow tcp:9000 [] []; open tcp:22 [] []; other tcp:8444 [] []"; got != want {
		t.Fatalf("restored %q, want %q", got, want)
	}
}

// The second Restore, which finds a revision on every open route, does not hide that the
// first one gave it to them: it has to be saved.
func TestRestampedOverBothEntries(t *testing.T) {
	h := New()
	if err := (OpenPersist{h}).Restore(json.RawMessage(`{"a":{"name":"a","port":"tcp:22"}}`)); err != nil {
		t.Fatal(err)
	}
	if err := (FilteredPersist{h}).Restore(json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	var s desiredstate.Store = OpenPersist{h}
	if r, ok := s.(desiredstate.Restamper); !ok || !r.Restamped() {
		t.Fatal("the revision given to the open route is not reported")
	}
}

// TestPersistDroppedRouteLeavesFile: a route with a policy whose name or port another
// route took under an older control plane is gone for good once this one has loaded the
// file: also from the file, and also after the route that took it is deleted. What a
// newer control plane added to the entries that stay is kept.
func TestPersistDroppedRouteLeavesFile(t *testing.T) {
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)
	keys := desiredstate.Keys{Current: desiredstate.Key{Secret: key}, CASecret: bytes.Repeat([]byte{8}, 32)}
	path := filepath.Join(t.TempDir(), "desired.dat")
	manager := func(h *Handlers) *desiredstate.Manager {
		m := desiredstate.NewManager(path, keys, slog.New(slog.DiscardHandler))
		m.Register("l4_route", OpenPersist{h})
		m.Register("l4_route_filtered", FilteredPersist{h})
		return m
	}
	start := func() (*Handlers, *desiredstate.Manager) {
		t.Helper()
		h := New()
		m := manager(h)
		if err := m.Load(); err != nil {
			t.Fatal(err)
		}
		return h, m
	}
	stop := func(m *desiredstate.Manager) { // Run saves once more when it ends
		ended, cancel := context.WithCancel(ctx)
		cancel()
		m.Run(ended, time.Hour)
	}
	names := func(h *Handlers) string {
		var out []string
		for _, it := range h.Desired() {
			out = append(out, it.Name)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	const file = `{"l4_route":{
			"name":{"name":"name","port":"tcp:9000","node":"g2"},
			"other":{"name":"other","port":"tcp:8444","node":"g2"}},
		"l4_route_filtered":{
			"name":{"name":"name","port":"tcp:8443","node":"g1","allow_sources":["203.0.113.0/24"]},
			"port":{"name":"port","port":"tcp:8444","node":"g1","deny_sources":["203.0.113.0/24"]},
			"stays":{"name":"stays","port":"tcp:8445","node":"g1","deny_sources":["203.0.113.0/24"],"newer":"kept"}}}`
	// In the form a save leaves, so that only what Load drops makes the next save write.
	write := func() {
		t.Helper()
		if err := castorage.SaveAESEncryptedDataToFile(path, []byte(file), keys.CASecret); err != nil {
			t.Fatal(err)
		}
		m := desiredstate.NewManager(path, keys, slog.New(slog.DiscardHandler)) // no store: all is kept
		if err := m.Load(); err != nil {
			t.Fatal(err)
		}
		stop(m)
		if _, current, err := desiredstate.ReadFile(path, keys); err != nil || !current {
			t.Fatalf("not rewritten: %v", err)
		}
	}
	write()
	filteredInFile := func() string {
		t.Helper()
		data, _, err := desiredstate.ReadFile(path, keys)
		if err != nil {
			t.Fatal(err)
		}
		var blob map[string]map[string]json.RawMessage
		var top map[string]json.RawMessage
		if err := json.Unmarshal(data, &top); err != nil {
			t.Fatal(err)
		}
		delete(top, "$format")
		rest, _ := json.Marshal(top)
		if err := json.Unmarshal(rest, &blob); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(blob["l4_route_filtered"]["stays"]), `"newer":"kept"`) {
			t.Errorf("the unknown field of a route that stays is lost: %s", data)
		}
		return strings.Join(slices.Sorted(maps.Keys(blob["l4_route_filtered"])), " ")
	}

	h, m := start()
	if got := names(h); got != "name other stays" {
		t.Fatalf("restored %q", got)
	}
	stop(m) // nothing changed since the load
	if got := filteredInFile(); got != "stays" {
		t.Fatalf("the file still holds %q, want only the route that stays", got)
	}

	// The same with a change before the first save.
	write()
	h, m = start()
	for _, name := range []string{"name", "other"} {
		if _, err := h.Delete(ctx, &pbaccess.ResourceL4RouteActionDeleteArgsDTO{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	stop(m)
	h, _ = start()
	if got := names(h); got != "stays" {
		t.Fatalf("after deleting the routes that took the name and the port, a restart brings back %q, want only stays", got)
	}
}
