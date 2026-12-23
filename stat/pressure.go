package stat

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ReadPressure returns the host's pressure stall information (PSI): for how much of the time
// tasks waited for a CPU, memory or I/O, one entry per resource ("cpu", "memory", "io") and
// kind ("some": at least one task, "full": all tasks that were not idle). A kernel without
// PSI (not compiled in, or psi=0) gives no entries and no error: that is not a pressure of 0.
// "cpu full" is left out: for a whole host it is not defined, and the kernel reports 0.
// What could not be read is in the error; the rest is returned.
func ReadPressure() ([]PressureStat, error) { return readPressure("/proc/pressure") }

func readPressure(dir string) ([]PressureStat, error) {
	var out []PressureStat
	var errs []error
	for _, resource := range []string{"cpu", "memory", "io"} {
		text, err := os.ReadFile(filepath.Join(dir, resource))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EOPNOTSUPP) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("pressure: %w", err))
			continue
		}
		for line := range strings.Lines(string(text)) {
			p, err := parsePressure(line)
			if err != nil {
				errs = append(errs, fmt.Errorf("pressure %s: %w", resource, err))
				continue
			}
			if resource == "cpu" && p.Kind == "full" {
				continue
			}
			p.Resource = resource
			out = append(out, p)
		}
	}
	return out, errors.Join(errs...)
}

// parsePressure reads a line like "some avg10=0.12 avg60=0.05 avg300=0.01 total=123456"
// (percentages; the total in microseconds). Fields it does not know are skipped.
func parsePressure(line string) (PressureStat, error) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return PressureStat{}, errors.New("empty line")
	}
	p := PressureStat{Kind: fields[0]}
	seen := 0
	for _, f := range fields[1:] {
		name, value, _ := strings.Cut(f, "=")
		var err error
		switch name {
		case "avg10":
			p.Avg10, err = strconv.ParseFloat(value, 64)
		case "avg60":
			p.Avg60, err = strconv.ParseFloat(value, 64)
		case "total":
			var us int64
			us, err = strconv.ParseInt(value, 10, 64)
			p.Total = time.Duration(us) * time.Microsecond
		default:
			continue
		}
		if err != nil {
			return PressureStat{}, fmt.Errorf("line %q: %w", line, err)
		}
		seen++
	}
	if seen != 3 {
		return PressureStat{}, fmt.Errorf("line %q: want avg10, avg60 and total", line)
	}
	return p, nil
}
