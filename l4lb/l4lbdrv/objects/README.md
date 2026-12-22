# Objects embedded in dpagent

`make -C l4lb/c embed` puts `lb.o` and `init_crypto.o` here, and `go build` embeds
this directory into dpagent (`../embedded.go`). The objects are not committed: without
them dpagent still builds, but can only run objects selected through the control plane
or its flags. Run `make -C l4lb/c embed` before building a dpagent to deploy, and check
the result with `dpagent --check-object embedded`.
