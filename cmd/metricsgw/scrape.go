package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"golang.org/x/sync/errgroup"
)

const (
	// maxScrapeTimeout is Prometheus's default scrape_timeout: assumed when the client does
	// not say how long it waits, and the most that a client gets.
	maxScrapeTimeout = 10 * time.Second
	// scrapeMargin is what is left of the client's timeout to merge and send the answer.
	scrapeMargin = 500 * time.Millisecond
	// maxTargetsAtOnce bounds how many targets one scrape reads at the same time. As long as
	// fewer than this do not answer, the others are still read.
	maxTargetsAtOnce = 32
	// maxScrapes bounds the scrapes under way: /metrics is not authenticated, and each
	// scrape makes the control plane ask every node.
	maxScrapes = 4
	// What a target's exposition may hold, well above what a node reports. Parsed, a sample
	// takes far more memory than the few bytes it can have in the text, and the parser's
	// time grows with the square of the labels of a line.
	maxTargetLines  = 200_000
	maxTargetLabels = 500_000
	maxLineLabels   = 64
	// maxTargetBytes bounds what the gateway writes for a target.
	maxTargetBytes = 8 << 20
	// maxLogged bounds what of a target's text gets into one log line.
	maxLogged = 300
	// ownPrefix is that of the gateway's own metrics; a target's are not passed on.
	ownPrefix = "metricsgw_"
)

// scrapeBudget is how long the targets may take: a little less than the client waits, so
// that what did answer still reaches it.
func scrapeBudget(h http.Header) time.Duration {
	timeout := maxScrapeTimeout
	if sec, err := strconv.ParseFloat(h.Get("X-Prometheus-Scrape-Timeout-Seconds"), 64); err == nil && sec > 0 && sec < timeout.Seconds() {
		timeout = time.Duration(sec * float64(time.Second))
	}
	return timeout - min(scrapeMargin, timeout/2)
}

// scrape is the outcome of reading one target. Without err, families is not empty.
type scrape struct {
	target   string
	families map[string]*dto.MetricFamily
	err      error
	took     time.Duration
}

// scrapeTargets reads the targets side by side until ctx ends, and returns their outcomes
// in the order of targets.
func scrapeTargets(ctx context.Context, stats pb.StatsServiceClient, targets []string) []scrape {
	out := make([]scrape, len(targets))
	var g errgroup.Group
	g.SetLimit(maxTargetsAtOnce)
	for i, cn := range targets {
		g.Go(func() error {
			start := time.Now()
			fams, err := scrapeTarget(ctx, stats, cn)
			out[i] = scrape{target: cn, families: fams, err: err, took: time.Since(start)}
			return nil
		})
	}
	_ = g.Wait()
	return out
}

func scrapeTarget(ctx context.Context, stats pb.StatsServiceClient, cn string) (map[string]*dto.MetricFamily, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := stats.ScrapeMetrics(ctx, &pbaccess.ResourceStatsActionScrapeMetricsArgsDTO{CommonName: cn})
	if err != nil {
		return nil, err
	}
	if resp.Metrics == "" {
		// An older control plane answers so when it could not read the node.
		return nil, errors.New("no metrics in the answer")
	}
	return parseTarget(ctx, resp.Metrics)
}

// parseTarget parses what a target sent, which need not be well-formed or well-meant. The
// families it returns can be merged with those of other targets without spoiling them:
// they were read back from the text that the gateway writes for them.
func parseTarget(ctx context.Context, text string) (map[string]*dto.MetricFamily, error) {
	if err := checkLines(text); err != nil {
		return nil, err
	}
	fams, err := parse(ctx, text)
	if err != nil {
		return nil, err
	}
	if len(fams) == 0 {
		return nil, errors.New("no metrics in the answer")
	}
	for name, f := range fams {
		for _, m := range f.Metric {
			if m.GetTimestampMs() < 0 {
				return nil, fmt.Errorf("metric %q has a negative timestamp, which Prometheus does not parse", name)
			}
			for _, l := range m.Label {
				// The parser wants a number if a summary or histogram of another target has the
				// name of this one's series.
				if n := l.GetName(); (n == model.QuantileLabel || n == model.BucketLabel) && !isFloat(l.GetValue()) {
					return nil, fmt.Errorf("metric %q has a label %s that is not a number", name, n)
				}
			}
		}
	}
	written, failed := render(group(fams), maxTargetBytes)
	if len(failed) > 0 {
		return nil, fmt.Errorf("metric %q has a sample that is not of its type, or there is more than %d bytes", failed[0], maxTargetBytes)
	}
	if fams, err = parse(ctx, written); err != nil {
		return nil, fmt.Errorf("does not parse once written again: %w", err)
	}
	if again, _ := render(group(fams), maxTargetBytes); again != written {
		return nil, errors.New("reads differently once written again")
	}
	return fams, nil
}

// isFloat is whether the parser takes v as a number.
func isFloat(v string) bool {
	_, err := strconv.ParseFloat(v, 64)
	return err == nil && !strings.ContainsAny(v, "pP_")
}

// checkLines bounds the work of parsing text, and refuses sample lines without a metric
// name: the parser adds them to the sample before, from which a short text can make one
// that takes gigabytes to write. No quoted string can span lines.
func checkLines(text string) error {
	if strings.IndexByte(text, 0) >= 0 {
		// The parser here lets it pass in a label value or HELP, but Prometheus's own takes
		// it as the end of the whole scrape.
		return errors.New("a NUL byte in the metrics")
	}
	lines, labels := 0, 0
	for line := range strings.Lines(text) {
		if lines++; lines > maxTargetLines {
			return fmt.Errorf("more than %d lines of metrics", maxTargetLines)
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "{") {
			return fmt.Errorf("line %d has no metric name before the labels", lines)
		}
		n := strings.Count(line, `"`) / 2 // around each label's value, at least
		if n > maxLineLabels {
			return fmt.Errorf("line %d has more than %d labels", lines, maxLineLabels)
		}
		if labels += n; labels > maxTargetLabels {
			return fmt.Errorf("more than %d labels", maxTargetLabels)
		}
	}
	return nil
}

// parse parses text exposition of version 0.0.4, which is what the gateway serves: metric
// and label names are not quoted. It ends with ctx. The parser panics on some malformed
// text ("{} 1"), which must not end the process.
func parse(ctx context.Context, text string) (fams map[string]*dto.MetricFamily, err error) {
	defer func() {
		if r := recover(); r != nil {
			fams, err = nil, fmt.Errorf("the parser panicked: %v", r)
		}
	}()
	p := expfmt.NewTextParser(model.LegacyValidation)
	return p.TextToMetricFamilies(ctxReader{ctx, strings.NewReader(text)})
}

// ctxReader fails once ctx has ended.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// outcomeFamilies are the gateway's own metrics: how the scrape of each target went. The
// label is target and not instance, which stands for metrics that the node itself
// reported: nodewatch.CheckMetrics takes a node without any as missing.
func outcomeFamilies(scrapes []scrape) map[string]*dto.MetricFamily {
	gauge := func(name, help string, value func(scrape) float64) *dto.MetricFamily {
		f := &dto.MetricFamily{Name: &name, Help: &help, Type: dto.MetricType_GAUGE.Enum()}
		for _, s := range scrapes {
			label, v := "target", value(s)
			f.Metric = append(f.Metric, &dto.Metric{
				Label: []*dto.LabelPair{{Name: &label, Value: &s.target}},
				Gauge: &dto.Gauge{Value: &v},
			})
		}
		return f
	}
	up, took := ownPrefix+"target_up", ownPrefix+"target_scrape_duration_seconds"
	return map[string]*dto.MetricFamily{
		up: gauge(up, "1 if this scrape has the metrics of the target, 0 if they could not be read.", func(s scrape) float64 {
			if s.err != nil {
				return 0
			}
			return 1
		}),
		took: gauge(took, "How long this scrape took to read the target, or to give up on it.", func(s scrape) float64 {
			return s.took.Seconds()
		}),
	}
}

// group returns the families by name, as render takes them.
func group(targets ...map[string]*dto.MetricFamily) map[string][]*dto.MetricFamily {
	groups := map[string][]*dto.MetricFamily{}
	for _, fams := range targets {
		for name, f := range fams {
			groups[name] = append(groups[name], f)
		}
	}
	return groups
}

// mergeScrapes writes the metrics of all targets, each family once. A name that is the
// gateway's own is left out, and counted by target.
func mergeScrapes(scrapes []scrape) (text string, failed []string, reserved map[string]int) {
	reserved = map[string]int{}
	var targets []map[string]*dto.MetricFamily
	for _, s := range scrapes {
		for name := range s.families {
			if strings.HasPrefix(name, ownPrefix) {
				delete(s.families, name)
				reserved[s.target]++
			}
		}
		targets = append(targets, s.families)
	}
	text, failed = render(group(targets...), math.MaxInt)
	return text, failed, reserved
}

// render writes the families as text exposition, and returns the names of those that
// cannot be written, or not within limit bytes. Such a one is left out whole: a part of it
// would spoil the rest.
func render(groups map[string][]*dto.MetricFamily, limit int) (text string, failed []string) {
	// Backwards, so that a target's x_count comes before another's histogram x: the parser
	// takes an x_count after the histogram as part of it.
	names := slices.Sorted(maps.Keys(groups))
	slices.Reverse(names)
	var b bytes.Buffer
	for _, name := range names {
		n := b.Len()
		if err := renderFamily(&b, name, groups[name], limit); err != nil || b.Len() > limit {
			b.Truncate(n)
			failed = append(failed, name)
		}
	}
	return b.String(), failed
}

// renderFamily writes one family, of which each target has a part. If they disagree on the
// type it is untyped: every sample line stays, those of a histogram too, and to
// Prometheus the type is only a description.
func renderFamily(b *bytes.Buffer, name string, parts []*dto.MetricFamily, limit int) error {
	typ := parts[0].GetType()
	var help *string
	for _, p := range parts {
		if p.GetType() != typ {
			typ = dto.MetricType_UNTYPED
		}
		if help == nil {
			help = p.Help
		}
	}
	if help != nil {
		// The parser does not check it, and Prometheus wants UTF-8.
		fmt.Fprintf(b, "# HELP %s %s\n", name, helpEscaper.Replace(strings.ToValidUTF8(*help, "\uFFFD")))
	}
	fmt.Fprintf(b, "# TYPE %s %s\n", name, strings.ToLower(typ.String()))
	for _, p := range parts {
		var samples bytes.Buffer
		if _, err := expfmt.MetricFamilyToText(&cappedWriter{&samples, limit}, &dto.MetricFamily{Name: &name, Type: p.Type, Metric: p.Metric}); err != nil {
			return err
		}
		_, _ = samples.ReadBytes('\n') // its TYPE line
		_, _ = samples.WriteTo(b)
	}
	return nil
}

// cappedWriter fails instead of writing more than left bytes.
type cappedWriter struct {
	w    io.Writer
	left int
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if len(p) > c.left {
		return 0, errors.New("too long")
	}
	c.left -= len(p)
	return c.w.Write(p)
}

var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

// shorten cuts what a target may have made long, for the log.
func shorten(s string) string {
	if len(s) > maxLogged {
		return s[:maxLogged] + "..."
	}
	return s
}
