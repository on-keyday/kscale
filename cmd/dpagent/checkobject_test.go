package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckObjectRefuses(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "lb.o")
	if err := os.WriteFile(bad, []byte("not an object"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][2]string{{bad, ""}, {bad + ".missing", ""}, {bad, bad}, {"embedded", bad}} {
		var out, errOut bytes.Buffer
		if code := runCheckObject(&out, &errOut, args[0], args[1]); code != 1 || errOut.Len() == 0 || strings.Contains(out.String(), "ok") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out.String(), errOut.String())
		}
	}
}

func TestCheckObjectAccepts(t *testing.T) {
	lb, crypto := "../../l4lb/c/lb.o", "../../l4lb/c/init_crypto.o"
	if _, err := os.Stat(lb); err != nil {
		t.Skip("run `make -C l4lb/c`")
	}
	var out, errOut bytes.Buffer
	if code := runCheckObject(&out, &errOut, lb, crypto); code != 0 || strings.Count(out.String(), "ok ") != 2 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}
