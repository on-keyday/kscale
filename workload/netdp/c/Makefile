# Workload eBPF datapath object, loaded by workloadagent (--netdp-obj).
# -no-stack-slot-sharing: LLVM otherwise lets a 32-bit spill reuse the stack slot
# of a pointer spilled on another path, and kernels before 6.17 refuse that from
# a loader without CAP_PERFMON ("attempt to corrupt spilled pointer on stack").
# Which slots collide changes with any edit, so it is turned off for the whole
# object instead of worked around per variable. Check with e2e/verifier/run.sh.
# -mcpu=v3: the default of clang 20 and later; an older one has no 32-bit compare and swap
# without it.
CFLAGS=-O2 -g -Wall -Werror -target bpf -mcpu=v3 -fno-stack-protector -mllvm -no-stack-slot-sharing

all: netdp.o

netdp.o: netdp.c
	clang ${CFLAGS} -c -o $@ $<

# embed puts this source's object where go build embeds it into workloadagent
# (workload/netdp/object.go). Run it before every go build of a workloadagent that is to be
# deployed: go build does not know the C source, and embeds whatever object is there. The
# one there goes first, so a failed build leaves none rather than an older one.
EMBED_DIR=../objects
embed:
	rm -f $(EMBED_DIR)/*.o
	$(MAKE) all
	cp netdp.o $(EMBED_DIR)/

.PHONY: all clean embed
clean:
	rm -f *.o $(EMBED_DIR)/*.o
