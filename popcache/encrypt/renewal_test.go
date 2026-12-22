package encrypt

import (
	"testing"
	"time"
)

func TestRenewAt(t *testing.T) {
	const day = 24 * time.Hour
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return issued.Add(d) }
	for _, tc := range []struct {
		name     string
		lifetime time.Duration
		window   *Window
		fraction float64
		want     time.Duration // after issuance
	}{
		{"90 days", 90 * day, nil, 0, 60 * day},
		{"64 days", 64 * day, nil, 0, 1024 * time.Hour},
		{"45 days", 45 * day, nil, 0, 30 * day},
		{"6 days", 6 * day, nil, 0, 4 * day},
		{"window, its start", 90 * day, &Window{at(50 * day), at(52 * day)}, 0, 50 * day},
		{"window, inside it", 90 * day, &Window{at(50 * day), at(52 * day)}, 0.5, 51 * day},
		{"window already past (revocation)", 90 * day, &Window{at(-2 * day), at(-day)}, 0.5, -36 * time.Hour},
		{"window after two thirds", 6 * day, &Window{at(5 * day), at(5*day + 12*time.Hour)}, 0, 5 * day},
		{"window ends when it starts", 45 * day, &Window{at(day), at(day)}, 0.5, 30 * day},
		{"window ends before it starts", 45 * day, &Window{at(2 * day), at(day)}, 0.5, 30 * day},
		{"window empty", 45 * day, &Window{}, 0.5, 30 * day},
		{"window past the expiry", 45 * day, &Window{at(44 * day), at(46 * day)}, 0.5, 30 * day},
	} {
		if got := RenewAt(issued, at(tc.lifetime), tc.window, tc.fraction); !got.Equal(at(tc.want)) {
			t.Errorf("%s: %v after issuance, want %v", tc.name, got.Sub(issued), tc.want)
		}
	}
}
