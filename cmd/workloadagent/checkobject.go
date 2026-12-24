package main

import (
	"fmt"
	"io"

	"github.com/on-keyday/kscale/internal/ebpfobj"
	"github.com/on-keyday/kscale/workload/netdp"
)

// runCheckObject is --check-object: 0 when this binary can drive the object, 1 when it
// cannot; the embedded one must also be this source's (netdp.CheckEmbedded). A binary without the flag exits 2 (package flag's usage error), so a caller can
// tell "too old to ask" from "no". The output is dpagent's.
func runCheckObject(out, errOut io.Writer, path string) int {
	var o ebpfobj.Object
	var err error
	if path == netdp.EmbeddedName {
		o, err = netdp.CheckEmbedded()
	} else if o, err = ebpfobj.Read(path); err == nil {
		err = netdp.CheckObject(o)
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	fmt.Fprintf(out, "ok %s sha256:%s\n", o.Name, o.Sum())
	return 0
}
