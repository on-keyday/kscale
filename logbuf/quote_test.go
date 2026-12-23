package logbuf

import "testing"

func TestQuoteValue(t *testing.T) {
	for in, want := range map[string]string{
		"node1.dns":      "node1.dns",
		"203.0.113.1/32": "203.0.113.1/32",
		"":               `""`,
		"x outcome=ok":   `"x outcome=ok"`,
		"a=b":            `"a=b"`,
		"a\nb":           `"a\nb"`,
		"\x1b[2J":        `"\x1b[2J"`,
		`say"`:           `"say\""`,
	} {
		if got := QuoteValue(in); got != want {
			t.Errorf("QuoteValue(%q) = %s, want %s", in, got, want)
		}
	}
}
