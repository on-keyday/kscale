package netdp

import (
	"os"
	"testing"
)

// cannotRun skips a test for something this machine lacks: the object, a capability, a
// bpffs. Where KSCALE_BPF_TEST=1 says that nothing is lacking, the test fails instead: go
// test says "ok" of a package whose tests were all skipped.
func cannotRun(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("KSCALE_BPF_TEST") == "1" {
		t.Fatalf("KSCALE_BPF_TEST=1, but: "+format, args...)
	}
	t.Skipf(format, args...)
}
