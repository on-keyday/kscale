package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckObjectRefuses(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "netdp.o")
	if err := os.WriteFile(bad, []byte("not an object"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{bad, bad + ".missing", ""} {
		var out, errOut bytes.Buffer
		if code := runCheckObject(&out, &errOut, path); code != 1 || errOut.Len() == 0 || out.Len() != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", path, code, out.String(), errOut.String())
		}
	}
}

func TestCheckObjectAccepts(t *testing.T) {
	path := "../../workload/netdp/c/netdp.o"
	if _, err := os.Stat(path); err != nil {
		t.Skip("run `make -C workload/netdp/c`")
	}
	var out, errOut bytes.Buffer
	if code := runCheckObject(&out, &errOut, path); code != 0 || !strings.HasPrefix(out.String(), "ok "+path+" sha256:") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}
