package main

import (
	"fmt"
	"io"

	"github.com/on-keyday/kscale/internal/ebpfobj"
	"github.com/on-keyday/kscale/workload/netdp"
)

// runCheckObject is --check-object: 0 when this binary can drive the object, 1 when it
// cannot. A binary without the flag exits 2 (package flag's usage error), so a caller can
// tell "too old to ask" from "no". The output is dpagent's.
func runCheckObject(out, errOut io.Writer, path string) int {
	read := func() (ebpfobj.Object, error) { return ebpfobj.Read(path) }
	if path == netdp.EmbeddedName {
		read = netdp.EmbeddedObject
	}
	o, err := read()
	if err == nil {
		err = netdp.CheckObject(o)
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	fmt.Fprintf(out, "ok %s sha256:%s\n", o.Name, o.Sum())
	return 0
}
