package nodewatch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCommandSinkPassesLevelTitleEnvAndTextOnStdin(t *testing.T) {
	out := filepath.Join(t.TempDir(), "got")
	hook := writeScript(t, `printf '%s|%s|' "$NODEWATCH_LEVEL" "$NODEWATCH_TITLE" > `+out+`; cat >> `+out+"\n")
	err := CommandSink{Path: hook}.Send(context.Background(), Notice{Level: "warn", Title: "nodewatch: 1 new", Text: "+ node s2 is NotConnected\nあ"})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	got, _ := os.ReadFile(out)
	if want := "warn|nodewatch: 1 new|+ node s2 is NotConnected\nあ"; string(got) != want {
		t.Fatalf("hook saw %q, want %q", got, want)
	}
}

func TestCommandSinkNonZeroExitIsErrorWithStderr(t *testing.T) {
	hook := writeScript(t, "echo 'server unreachable' >&2; exit 3\n")
	err := CommandSink{Path: hook}.Send(context.Background(), Notice{Level: "info", Title: "t", Text: "x"})
	if err == nil || !strings.Contains(err.Error(), "server unreachable") {
		t.Fatalf("want an error carrying stderr, got %v", err)
	}
}

func TestCommandSinkTimesOut(t *testing.T) {
	hook := writeScript(t, "exec sleep 10\n")
	start := time.Now()
	err := CommandSink{Path: hook, Timeout: 200 * time.Millisecond}.Send(context.Background(), Notice{Level: "info", Title: "t", Text: "x"})
	if err == nil {
		t.Fatal("want a timeout error")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Send took %v; the timeout did not stop the hook", d)
	}
}
