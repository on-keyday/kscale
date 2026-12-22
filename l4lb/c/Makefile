# l4lb eBPF objects, loaded by dpagent --driver l4lb (l4lb/l4lbdrv).
#
# Built like workload/netdp/c and observer/capture/c: clang -target bpf straight to
# an object. The sources use only the kernel uapi headers, libbpf's headers and
# clang's own stdbool.h and stddef.h, never glibc's: glibc's headers select a word
# size from the host architecture's macros, which a bpf target does not define
# (lb.h defines uint8_t and the like from the uapi's __u8 for the same reason).
#
# SYS_INCLUDES appends the host clang's default include directories with
# -idirafter, as libbpf-bootstrap and the kernel's BPF selftests do: for a bpf
# target clang leaves out the architecture directory (on Debian,
# /usr/include/x86_64-linux-gnu, which holds asm/types.h).
#
# Wants clang 15 or later and bpftool. Clang 14 compiles the objects but leaves the
# btf_type_tag("kptr") that __kptr puts on __crypto_ctx_value.ctx out of their BTF;
# the kernel then sees no kptr field in __crypto_ctx_map and refuses crypto_init's
# bpf_kptr_xchg ("R1 has no valid kptr"). check-kptr reads the objects' BTF:
#   - with bpftool, an object without the tag fails the build and is removed;
#   - without bpftool it warns and passes, so a build that already replaces
#     init_crypto.o with a checked one of its own (a clang 14 container without
#     bpftool, followed by a newer clang on the host) keeps working.
#     KPTR_CHECK=require makes a missing bpftool fail the build too. An empty
#     BPFTOOL (make BPFTOOL=) counts as no bpftool.
# A clang older than 15, or one whose version cannot be read, is also named in a
# warning, with or without bpftool.
CLANG ?= clang
# Debian puts bpftool in /usr/sbin, which a non-root PATH often leaves out.
BPFTOOL ?= $(firstword $(shell command -v bpftool 2>/dev/null) $(wildcard /usr/sbin/bpftool /sbin/bpftool))
KPTR_CHECK ?= auto

SYS_INCLUDES := $(shell $(CLANG) -v -E - </dev/null 2>&1 | \
	sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')
CLANG_MAJOR := $(firstword $(subst ., ,$(shell $(CLANG) -dumpversion 2>/dev/null)))

CFLAGS=-O2 -g -Wall -Werror -fno-stack-protector -fno-jump-tables -fno-builtin-bcmp
CFLAGS+=-Wno-unused-value -Wno-pointer-sign -Wno-compare-distinct-pointer-types -Wno-address-of-packed-member

# The objects whose BTF must carry the kptr tag: every one that defines
# __crypto_ctx_map (lb.h).
KPTR_OBJS=lb.o init_crypto.o

all: lb.o dummy.o init_crypto.o check-kptr

.PHONY: all clean check-kptr embed

lb.o: lb.c lb.h xdpcap.h
init_crypto.o: init_crypto.c lb.h

%.o: %.c
	$(CLANG) -target bpf $(CFLAGS) $(SYS_INCLUDES) -c -o $@ $<

# The dump is read whole before grep, so grep -q quitting early cannot cut
# bpftool's output short. An object without the tag is removed, so a later make
# rebuilds and checks it again instead of taking it as up to date.
check-kptr: $(KPTR_OBJS)
	@case "$(KPTR_CHECK)" in auto|require) ;; *) echo "KPTR_CHECK=$(KPTR_CHECK): want auto or require" >&2; exit 1;; esac
	@case "$(CLANG_MAJOR)" in \
	''|*[!0-9]*) echo "warning: cannot read the version of $(CLANG); clang older than 15 leaves out the kptr tag" >&2;; \
	*) if [ "$(CLANG_MAJOR)" -lt 15 ]; then \
		echo "warning: $(CLANG) $(CLANG_MAJOR) is older than 15: $(KPTR_OBJS) have no kptr tag, and crypto_init will fail the verifier with such an init_crypto.o" >&2; \
	fi;; \
	esac
	@if [ -z "$(BPFTOOL)" ]; then \
		if [ "$(KPTR_CHECK)" = require ]; then \
			echo "no bpftool (KPTR_CHECK=require): cannot check the kptr tag in $(KPTR_OBJS)" >&2; exit 1; \
		fi; \
		echo "warning: no bpftool: the kptr tag in $(KPTR_OBJS) is not checked" >&2; exit 0; \
	fi; \
	bad=0; for o in $(KPTR_OBJS); do \
		btf=$$($(BPFTOOL) btf dump file $$o) || exit 1; \
		if ! printf '%s\n' "$$btf" | grep -qF "TYPE_TAG 'kptr'"; then \
			echo "$$o: its BTF has no TYPE_TAG 'kptr' (clang older than 15?); crypto_init would fail the verifier" >&2; \
			rm -f $$o; bad=1; \
		fi; \
	done; exit $$bad

# embed puts this source's checked objects where go build embeds them into dpagent
# (l4lb/l4lbdrv/embedded.go). Run it before every go build of a dpagent that is to be
# deployed: go build does not know the C sources, and embeds whatever objects are there.
# The ones there go first, so a failed build leaves none rather than older ones.
EMBED_DIR=../l4lbdrv/objects
embed:
	rm -f $(EMBED_DIR)/*.o
	$(MAKE) all
	cp lb.o init_crypto.o $(EMBED_DIR)/

# *.ll: left behind by the clang -emit-llvm | llc build this Makefile used before.
clean:
	rm -f *.o *.ll $(EMBED_DIR)/*.o
