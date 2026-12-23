package stat

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func pressureDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadPressure(t *testing.T) {
	const zero = "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	got, err := readPressure(pressureDir(t, map[string]string{
		"cpu":    "some avg10=9.25 avg60=19.50 avg300=16.08 total=14000000\n" + zero,
		"memory": "some avg10=0.50 avg60=0.02 avg300=0.00 total=3\n" + zero,
		"io":     "some avg10=2.00 avg60=1.00 avg300=0.24 total=2000\nfull avg10=1.00 avg60=0.20 avg300=0.09 total=1000\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := []PressureStat{ // without "cpu full"
		{"cpu", "some", 9.25, 19.5, 14 * time.Second},
		{"memory", "some", 0.5, 0.02, 3 * time.Microsecond},
		{"memory", "full", 0, 0, 0},
		{"io", "some", 2, 1, 2 * time.Millisecond},
		{"io", "full", 1, 0.2, time.Millisecond},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestReadPressureCPUWithoutFull(t *testing.T) { // before Linux 5.13
	got, err := readPressure(pressureDir(t, map[string]string{"cpu": "some avg10=1.00 avg60=2.00 avg300=3.00 total=4\n"}))
	if err != nil || len(got) != 1 {
		t.Errorf("got %+v, %v", got, err)
	}
}

// No PSI is no entries, not entries of 0.
func TestReadPressureNone(t *testing.T) {
	if got, err := readPressure(filepath.Join(t.TempDir(), "none")); err != nil || len(got) != 0 {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestReadPressureMalformed(t *testing.T) {
	for _, text := range []string{"\n", "some\n", "some avg10=x avg60=0 total=0\n", "some avg10=1.00 avg60=1.00\n"} {
		if got, err := readPressure(pressureDir(t, map[string]string{"io": text})); err == nil {
			t.Errorf("%q: got %+v", text, got)
		}
	}
}

func TestPressureMetrics(t *testing.T) {
	series := func(ps []PressureStat) map[string]float64 {
		m := &PromMetrics{}
		m.UpdateHostRealtimeStat(&HostRealtimeStat{Pressure: ps})
		reg := prometheus.NewRegistry()
		reg.MustRegister(collectorFunc(m.Collect))
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, mf := range mfs {
			if mf.GetName() != "ksdk_pressure_stalled_seconds_total" {
				continue
			}
			for _, s := range mf.Metric {
				labels := map[string]string{}
				for _, l := range s.Label {
					labels[l.GetName()] = l.GetValue()
				}
				out[labels["resource"]+" "+labels["kind"]] = s.GetCounter().GetValue()
			}
		}
		return out
	}
	got := series([]PressureStat{
		{Resource: "cpu", Kind: "some", Total: 1500 * time.Millisecond},
		{Resource: "io", Kind: "full"},
	})
	if len(got) != 2 || got["cpu some"] != 1.5 {
		t.Errorf("got %v", got)
	}
	if got := series(nil); len(got) != 0 {
		t.Errorf("without PSI: %v", got)
	}
}

type collectorFunc func(chan<- prometheus.Metric)

func (collectorFunc) Describe(chan<- *prometheus.Desc)      {}
func (f collectorFunc) Collect(ch chan<- prometheus.Metric) { f(ch) }
