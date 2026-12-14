# Workload eBPF datapath object, loaded by workloadagent (--netdp-obj).
# -no-stack-slot-sharing: LLVM otherwise lets a 32-bit spill reuse the stack slot
# of a pointer spilled on another path, and kernels before 6.17 refuse that from
# a loader without CAP_PERFMON ("attempt to corrupt spilled pointer on stack").
# Which slots collide changes with any edit, so it is turned off for the whole
# object instead of worked around per variable. Check with e2e/verifier/run.sh.
CFLAGS=-O2 -g -Wall -Werror -target bpf -fno-stack-protector -mllvm -no-stack-slot-sharing

all: netdp.o

netdp.o: netdp.c
	clang ${CFLAGS} -c -o $@ $<

.PHONY: all clean
clean:
	rm -f *.o
