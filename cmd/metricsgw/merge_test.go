package main

import (
	"strings"
	"testing"
)

// A target whose exposition does not parse (a node's metrics handler that hit an
// error writes its message into the body) is left out; the other targets still
// make a valid exposition, so one node cannot take the whole scrape down.
func TestMergeDropsUnparsableTarget(t *testing.T) {
	good := "# HELP up_x x\n# TYPE up_x gauge\nup_x{instance=\"a\"} 1\n"
	bad := "An error has occurred while serving metrics:\n\ncollected metric \"t\" was collected before\n"
	good2 := "# HELP up_x x\n# TYPE up_x gauge\nup_x{instance=\"b\"} 1\n"
	out, dropped := mergeValidExposition([]scrapedPart{{"a", good}, {"g1", bad}, {"b", good2}})
	if len(dropped) != 1 || dropped[0] != "g1" {
		t.Fatalf("dropped %v, want [g1]", dropped)
	}
	if strings.Contains(out, "An error") || !strings.Contains(out, `instance="a"`) || !strings.Contains(out, `instance="b"`) {
		t.Fatalf("merged:\n%s", out)
	}
	if _, err := parseExposition(out); err != nil {
		t.Fatalf("merged exposition does not parse: %v", err)
	}
}
