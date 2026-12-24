# Object embedded in workloadagent

`make -C workload/netdp/c embed` puts `netdp.o` here, and `go build` embeds this directory
into workloadagent (`../object.go`). The object is not committed: without it workloadagent
still builds, but has nothing to run when the object selected through the control plane does
not load. Run `make -C workload/netdp/c embed` before building a workloadagent to deploy, and
check the result with `workloadagent --check-object embedded`.
