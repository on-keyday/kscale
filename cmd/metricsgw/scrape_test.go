package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// fakeStats answers ScrapeMetrics with the function of the target.
type fakeStats struct {
	pb.StatsServiceClient
	targets map[string]func(context.Context) (string, error)
}

func (f *fakeStats) ScrapeMetrics(ctx context.Context, req *pbaccess.ResourceStatsActionScrapeMetricsArgsDTO) (*pbaccess.ResourceStatsActionScrapeMetricsResponseDTO, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	text, err := f.targets[req.CommonName](ctx)
	if err != nil {
		return nil, err
	}
	return &pbaccess.ResourceStatsActionScrapeMetricsResponseDTO{Metrics: text}, nil
}

type fakeNodes struct {
	pb.DataplaneNodeServiceClient
	names []string
	err   func(context.Context) error // if set, comes first
}

func (f *fakeNodes) List(ctx context.Context, _ *pbaccess.ResourceDataplaneNodeActionListArgsDTO) (*pbaccess.ResourceDataplaneNodeActionListResponseDTO, error) {
	if f.err != nil {
		if err := f.err(ctx); err != nil {
			return nil, err
		}
	}
	resp := &pbaccess.ResourceDataplaneNodeActionListResponseDTO{}
	for _, n := range f.names {
		resp.Items = append(resp.Items, &pbaccess.ResourceDataplaneNodeActionGetResponseDTO{CommonName: n})
	}
	return resp, nil
}

// parseExposition parses the gateway's output as nodewatch does.
func parseExposition(text string) (map[string]*dto.MetricFamily, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	return p.TextToMetricFamilies(strings.NewReader(text))
}

func answer(text string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return text, nil }
}

func silent(ctx context.Context) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func upX(instance string) string {
	return fmt.Sprintf("# HELP up_x x\n# TYPE up_x gauge\nup_x{instance=%q} 1\n", instance)
}

func fakeGateway(nodes []string, targets map[string]func(context.Context) (string, error)) *gateway {
	return &gateway{logger: slog.New(slog.DiscardHandler), stats: &fakeStats{targets: targets}, nodes: &fakeNodes{names: nodes}}
}

// scrapeAs is one Prometheus scrape with the given scrape_timeout: it gives up then.
func scrapeAs(t *testing.T, g *gateway, timeout time.Duration) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil)
	req.Header.Set("X-Prometheus-Scrape-Timeout-Seconds", fmt.Sprint(timeout.Seconds()))
	rec := httptest.NewRecorder()
	g.handleMetrics(rec, req)
	if ctx.Err() != nil {
		t.Errorf("no answer within the scrape timeout of %v", timeout)
	}
	return rec
}

// byLabel maps the values of a label to the values of the gauge name.
func byLabel(fams map[string]*dto.MetricFamily, name, label string) map[string]float64 {
	out := map[string]float64{}
	for _, m := range fams[name].GetMetric() {
		for _, l := range m.GetLabel() {
			if l.GetName() == label {
				out[l.GetValue()] = m.GetGauge().GetValue()
			}
		}
	}
	return out
}

// A target that does not answer costs only its own metrics.
func TestSilentTargetDoesNotCostTheOthers(t *testing.T) {
	g := fakeGateway([]string{"a", "stuck", "b"}, map[string]func(context.Context) (string, error){
		"controlplane": answer(upX("cp")), "a": answer(upX("a")), "stuck": silent, "b": answer(upX("b")),
	})
	rec := scrapeAs(t, g, time.Second)
	fams, err := parseExposition(rec.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	got := byLabel(fams, "up_x", "instance")
	for _, want := range []string{"cp", "a", "b"} {
		if got[want] != 1 {
			t.Errorf("no metrics of %s in\n%s", want, rec.Body)
		}
	}
}

// Every target has its outcome in the output, whatever went wrong with it.
func TestTargetOutcomes(t *testing.T) {
	g := fakeGateway([]string{"good", "stuck", "refused", "broken", "empty", "good"}, map[string]func(context.Context) (string, error){
		"controlplane": answer(upX("cp")),
		"good":         answer(upX("good")),
		"stuck":        silent,
		"refused":      func(context.Context) (string, error) { return "", errors.New("no connected node") },
		"broken":       answer("An error has occurred while serving metrics:\n\ncollected before\n"),
		"empty":        answer(""),
	})
	rec := scrapeAs(t, g, time.Second)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d", rec.Code)
	}
	fams, err := parseExposition(rec.Body.String())
	if err != nil {
		t.Fatalf("%v in\n%s", err, rec.Body)
	}
	up := byLabel(fams, "metricsgw_target_up", "target")
	want := map[string]float64{"controlplane": 1, "good": 1, "stuck": 0, "refused": 0, "broken": 0, "empty": 0}
	if fmt.Sprint(up) != fmt.Sprint(want) {
		t.Errorf("up %v, want %v", up, want)
	}
	if n := len(fams["metricsgw_target_up"].GetMetric()); n != len(want) {
		t.Errorf("%d outcomes for %d targets", n, len(want))
	}
	took := byLabel(fams, "metricsgw_target_scrape_duration_seconds", "target")
	if len(took) != len(want) || took["stuck"] < 0.4 || took["good"] > 0.4 {
		t.Errorf("durations %v", took)
	}
	if n := len(fams["up_x"].GetMetric()); n != 2 {
		t.Errorf("%d up_x samples, want those of controlplane and good:\n%s", n, rec.Body)
	}
}

// The gateway is unauthenticated: a client cannot start any number of scrapes.
func TestConcurrentScrapesAreLimited(t *testing.T) {
	var asked atomic.Int32
	release := make(chan struct{})
	g := fakeGateway(nil, map[string]func(context.Context) (string, error){
		"controlplane": func(context.Context) (string, error) { asked.Add(1); <-release; return upX("cp"), nil },
	})
	get := func() int {
		rec := httptest.NewRecorder()
		g.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Code
	}
	codes := make(chan int, maxScrapes)
	for range maxScrapes {
		go func() { codes <- get() }()
	}
	for asked.Load() < maxScrapes {
		time.Sleep(time.Millisecond)
	}
	if code := get(); code != http.StatusServiceUnavailable {
		t.Errorf("one more scrape: HTTP %d", code)
	}
	close(release)
	for range maxScrapes {
		if code := <-codes; code != http.StatusOK {
			t.Errorf("HTTP %d", code)
		}
	}
	if code := get(); code != http.StatusOK {
		t.Errorf("after the others ended: HTTP %d", code)
	}
}

func TestScrapeBudget(t *testing.T) {
	for header, want := range map[string]time.Duration{
		"":     9500 * time.Millisecond,
		"4":    3500 * time.Millisecond,
		"0.4":  200 * time.Millisecond,
		"9999": 9500 * time.Millisecond,
		"-1":   9500 * time.Millisecond,
		"NaN":  9500 * time.Millisecond,
		"x":    9500 * time.Millisecond,
	} {
		if got := scrapeBudget(http.Header{"X-Prometheus-Scrape-Timeout-Seconds": {header}}); got != want {
			t.Errorf("%q: %v, want %v", header, got, want)
		}
	}
}

func parsed(t *testing.T, target, text string) scrape {
	t.Helper()
	fams, err := parseTarget(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	return scrape{target: target, families: fams}
}

func merged(t *testing.T, scrapes ...scrape) string {
	t.Helper()
	text, failed, reserved := mergeScrapes(scrapes)
	if len(failed)+len(reserved) > 0 {
		t.Errorf("left out %v, %v", failed, reserved)
	}
	if _, err := parseExposition(text); err != nil {
		t.Fatalf("%v in\n%s", err, text)
	}
	return text
}

// All lines of a metric are one group, as the exposition format asks for.
func TestMergeGroupsFamilies(t *testing.T) {
	text := "# HELP h h\n# TYPE h histogram\nh_bucket{instance=\"%[1]s\",le=\"1\"} 1\nh_bucket{instance=\"%[1]s\",le=\"+Inf\"} 2\nh_sum{instance=\"%[1]s\"} 3\nh_count{instance=\"%[1]s\"} 2\n" +
		"# HELP g g\n# TYPE g gauge\ng{instance=\"%[1]s\"} 1\n"
	got := merged(t, parsed(t, "a", fmt.Sprintf(text, "a")), parsed(t, "b", fmt.Sprintf(text, "b")))
	want := `# HELP h h
# TYPE h histogram
h_bucket{instance="a",le="1"} 1
h_bucket{instance="a",le="+Inf"} 2
h_sum{instance="a"} 3
h_count{instance="a"} 2
h_bucket{instance="b",le="1"} 1
h_bucket{instance="b",le="+Inf"} 2
h_sum{instance="b"} 3
h_count{instance="b"} 2
# HELP g g
# TYPE g gauge
g{instance="a"} 1
g{instance="b"} 1
`
	if got != want {
		t.Errorf("got\n%s", got)
	}
}

// Targets of different versions may disagree on a metric's type. No sample is lost to it.
func TestMergeTypeConflicts(t *testing.T) {
	got := merged(t, parsed(t, "a", "# TYPE m counter\nm{i=\"a\"} 1\n"), parsed(t, "b", "# TYPE m gauge\nm{i=\"b\"} 2\n"), parsed(t, "c", "m{i=\"c\"} 3\n"))
	if want := "# TYPE m untyped\nm{i=\"a\"} 1\nm{i=\"b\"} 2\nm{i=\"c\"} 3\n"; got != want {
		t.Errorf("got\n%s", got)
	}
	const hist = "# TYPE m histogram\nm_bucket{i=\"a\",le=\"+Inf\"} 2\nm_sum{i=\"a\"} 3\nm_count{i=\"a\"} 2\n"
	_, samples, _ := strings.Cut(hist, "\n")
	got = merged(t, parsed(t, "b", "# TYPE m gauge\nm{i=\"b\"} 1\n"), parsed(t, "a", hist))
	if want := "# TYPE m untyped\nm{i=\"b\"} 1\n" + samples; got != want {
		t.Errorf("got\n%s", got)
	}
	// A metric named like a histogram's own series: merged checks that it parses.
	got = merged(t, parsed(t, "a", hist), parsed(t, "b", "# TYPE m_count gauge\nm_count{i=\"b\"} 7\n"))
	if want := "# TYPE m_count gauge\nm_count{i=\"b\"} 7\n" + hist; got != want {
		t.Errorf("got\n%s", got)
	}
}

// A node cannot report on the gateway's targets.
func TestTargetCannotForgeOutcomes(t *testing.T) {
	g := fakeGateway([]string{"evil", "stuck"}, map[string]func(context.Context) (string, error){
		"controlplane": answer(upX("cp")),
		"evil":         answer(upX("evil") + "# TYPE metricsgw_target_up gauge\nmetricsgw_target_up{target=\"stuck\"} 1\n"),
		"stuck":        silent,
	})
	body := scrapeAs(t, g, time.Second).Body.String()
	if strings.Contains(body, `metricsgw_target_up{target="stuck"} 1`) || !strings.Contains(body, `metricsgw_target_up{target="stuck"} 0`) {
		t.Errorf("got\n%s", body)
	}
}

// labels is a sample line with n labels.
func labels(n int) string {
	var b strings.Builder
	b.WriteString("x{")
	for i := range n {
		fmt.Fprintf(&b, "a%d=\"\",", i)
	}
	return b.String() + "} 1\n"
}

var long = strings.Repeat("h", 10_000)

// hostile is what a node may send, and whether its scrape is good.
var hostile = map[string]struct {
	text string
	up   float64
}{
	"panic":            {"{} 1\n", 0},
	"no such type":     {"# TYPE x gauge_histogram\nx 1\n", 0},
	"lines":            {strings.Repeat("a 1\n", maxTargetLines+1), 0},
	"help":             {"# HELP y \xff\n# TYPE y gauge\ny 1\n", 1},
	"label name":       {"x{\"a:b\"=\"1\"} 1\n", 0},
	"NUL in a name":    {"x{\"a\x00b\"=\"1\"} 1\n", 0},
	"NUL in a value":   {"x{a=\"\x00\"} 1\n", 0},
	"NUL in the help":  {"# HELP x \x00\nx 1\n", 0},
	"nameless":         {"a 1\n# HELP up_x h\n{l=\"v\"} 5\n# TYPE up_x gauge\nup_x{instance=\"evil\"} 1\n", 0},
	"duplicate label":  {"a{l=\"1\"} 1\n# HELP b h\n{l=\"2\"} 5\n", 0},
	"repeated":         {"a 1\n# TYPE b untyped\n" + strings.Repeat("{l=\"v\"} 5\n", maxTargetLines-2), 0},
	"repeated name":    {"# TYPE " + long + " histogram\n" + long + " 1\n" + strings.Repeat("{le=\"1\"} 1\n", 2000), 0},
	"repeated value":   {"# TYPE h histogram\nh{a=\"" + long + "\"} 1\nh 1\n\t{a=\"" + long + "\"} 1\n" + strings.Repeat("h{le=\"1\"} 1\n", 2000), 0},
	"text quantile":    {"# TYPE x histogram\nx_sum{quantile=\"a\"} 1\n", 0},
	"written too long": {"# TYPE h histogram\nh_sum{a=\"" + strings.Repeat("v", 3<<20) + "\"} 1\n", 0},
	"timestamp":        {"x 1 -1\n", 0},
	"another type":     {"# TYPE up_x histogram\nup_x_sum 1\n", 1},
	"labels of a line": {labels(16000), 0},
	"labels in all":    {strings.Repeat(labels(maxLineLabels), maxTargetLabels/maxLineLabels+1), 0},
	"most labels":      {labels(maxLineLabels), 1},
}

// What a node sends costs at most its own metrics.
func TestHostileExposition(t *testing.T) {
	for name, c := range hostile {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			body := scrapeAs(t, fakeGateway([]string{"evil", "good"}, map[string]func(context.Context) (string, error){
				"controlplane": answer("cp 1\n"), "evil": answer(c.text), "good": answer(upX("good")),
			}), 8*time.Second).Body.String()
			if took := time.Since(start); took > 4*time.Second {
				t.Errorf("took %v", took)
			}
			fams, err := parseExposition(body)
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.ValidString(body) {
				t.Error("not UTF-8")
			}
			want := map[string]float64{"controlplane": 1, "evil": c.up, "good": 1}
			if up := byLabel(fams, "metricsgw_target_up", "target"); fmt.Sprint(up) != fmt.Sprint(want) {
				t.Errorf("up %v, want %v", up, want)
			}
			if !strings.Contains(body, "\nup_x{instance=\"good\"} 1\n") {
				t.Error("the metric of the good node is missing")
			}
		})
	}
}

// Whatever two targets send, the merged text parses and has the samples of a third.
func FuzzHostileExposition(f *testing.F) {
	for _, c := range hostile {
		if len(c.text) < 1000 {
			f.Add(c.text, "# TYPE x_count summary\nx_count_sum 1\nx_count_count 1\n")
		}
	}
	f.Add("# HELP h h\n# TYPE h histogram\nh_bucket{le=\"1\"} 1\nh_sum 1\nh_count 1\n", "# TYPE h summary\nh{quantile=\"0.5\"} 1\nh_sum 1 5\n")
	const good = "# HELP h h\n# TYPE h histogram\nh_bucket{i=\"g\",le=\"+Inf\"} 1\nh_sum{i=\"g\"} 2\nh_count{i=\"g\"} 1\n# HELP a a\n# TYPE a gauge\na{i=\"g\"} 3\n"
	f.Fuzz(func(t *testing.T, a, b string) {
		var scrapes []scrape
		for _, text := range []string{a, b, good} {
			fams, err := parseTarget(t.Context(), text)
			if err != nil && text == good {
				t.Fatal(err)
			}
			if err == nil {
				scrapes = append(scrapes, scrape{families: fams})
			}
		}
		out, failed, _ := mergeScrapes(scrapes)
		if len(failed) > 0 {
			t.Errorf("left out %q", failed)
		}
		if _, err := parseExposition(out); err != nil {
			t.Errorf("%v in\n%s", err, out)
		}
		for line := range strings.Lines(good) {
			if !strings.HasPrefix(line, "#") && !strings.Contains("\n"+out, "\n"+line) {
				t.Errorf("no %q in\n%s", line, out)
			}
		}
	})
}

// The parser does not run on when the time of the scrape is over. To the end it would
// take several times as long as the test allows.
func TestParseEndsWithTheScrape(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := parse(ctx, labels(30_000))
	if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took > 3*time.Second {
		t.Errorf("%v after %v", err, took)
	}
}

// The connection is shared: a client that gives a scrape no time does not cost the others
// theirs. If the control plane is silent or fails, it is dropped.
func TestConnectionReset(t *testing.T) {
	defer func(d time.Duration) { listPatience = d }(listPatience)
	listPatience = 300 * time.Millisecond
	silence := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for name, c := range map[string]struct {
		list    func(context.Context) error
		timeout string
		kept    bool
	}{
		"no time": {silence, "0.001", true},
		"silent":  {silence, "1", false},
		"fails":   {func(context.Context) error { return errors.New("closed") }, "1", false},
	} {
		g := fakeGateway(nil, nil)
		g.nodes = &fakeNodes{err: c.list}
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.Header.Set("X-Prometheus-Scrape-Timeout-Seconds", c.timeout)
		rec := httptest.NewRecorder()
		g.handleMetrics(rec, req)
		if rec.Code != http.StatusServiceUnavailable || (g.stats != nil) != c.kept {
			t.Errorf("%s: HTTP %d, connection kept: %v", name, rec.Code, g.stats != nil)
		}
	}
	// One that has been replaced already is not the one to drop.
	g := fakeGateway(nil, nil)
	g.reset(&fakeStats{})
	if g.stats == nil {
		t.Error("the new connection was dropped")
	}
}
