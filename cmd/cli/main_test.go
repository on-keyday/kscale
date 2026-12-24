package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/client"
)

// cliGlobalFlags mirrors the flags run() registers before the per-action arg
// flags. Keep in sync with run().
var cliGlobalFlags = map[string]bool{
	"addr": true, "data": true, "role": true, "apply": true, "apply-schema": true,
	"dump": true, "validate": true, "resource": true, "op": true, "arg": true,
	"ca-domain": true, "enroll-cn": true, "output": true,
}

// TestNoResourceArgShadowsGlobalFlag: every resource arg must keep its typed
// --<arg> flag — a collision with a cli global degrades it to --arg name=value
// (and, before the guard, paniced the whole cli with "flag redefined": the
// identity flag was --common-name while node get / stats get / dp-file send /
// expected-node apply all take a common_name arg). If this fails, rename the
// GLOBAL flag — the plain kebab name belongs to the resource arg.
func TestNoResourceArgShadowsGlobalFlag(t *testing.T) {
	for _, r := range client.ResourceSpecs {
		for _, act := range r.Actions {
			for _, a := range act.Args {
				if kebab := strings.ReplaceAll(a.Name, "_", "-"); cliGlobalFlags[kebab] {
					t.Errorf("%s %s: arg %q collides with the cli's global --%s flag", r.Command, act.Command, a.Name, kebab)
				}
			}
		}
	}
}

func TestCheckOutput(t *testing.T) {
	for _, c := range []struct {
		resource, op, output string
		ok                   bool
	}{
		{"cplane-file", "download", "f", true},
		{"cplane-file", "download", "", false},
		{"cplane-file", "get", "f", false},
		{"wasm", "download", "f", false},
		{"cplane-file", "get", "", true},
	} {
		if err := checkOutput(c.resource, c.op, c.output); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// A backup without some versions is saved and reported, and still told apart from both a
// whole one and a failure by the exit code.
func TestReportBackup(t *testing.T) {
	var out strings.Builder
	if err := reportBackup(&out, "b.age", client.SavedBackup{Size: 5, SHA256: "ab"}); err != nil {
		t.Errorf("a whole backup: %v", err)
	}
	out.Reset()
	err := reportBackup(&out, "b.age", client.SavedBackup{Size: 5, SHA256: "ab", LostVersions: 2})
	if err == nil || !strings.Contains(err.Error(), "without 2 version") || exitCode(fmt.Errorf("x: %w", err)) != exitIncompleteBackup {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(out.String(), "ab  b.age\n5 bytes") {
		t.Errorf("the saved file is not reported: %q", out.String())
	}
	if c := exitCode(errors.New("x")); c != 1 {
		t.Errorf("another failure exits with %d", c)
	}
}
