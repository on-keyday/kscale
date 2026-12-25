#!/usr/bin/env bash
# Load eBPF objects under another kernel's verifier, in a throwaway qemu VM.
#
#   e2e/verifier/run.sh KERNEL_IMAGE [--l4lb DIR] [OBJECT.o ...]
#
# OBJECT.o is loaded by itself, with the workload agent's capabilities (netdp.o).
# --l4lb DIR loads DIR's lb.o and init_crypto.o as the l4lb agent does: its driver, its
# order, its capabilities (e.g. l4lb/l4lbdrv/objects after `make -C l4lb/c embed`).
# KERNEL_IMAGE is a bzImage with BPF built in, and ecb(aes) for --l4lb, e.g. a node's
# /boot/vmlinuz-<release> copied here (distribution kernels have it). Exits 0 only
# if every object loads. Needs qemu-system-x86_64 and cpio; uses KVM when /dev/kvm is
# usable. Builds e2e/verifier with go, unless VERIFIER_INIT names one built
# elsewhere from the same checkout (CGO_ENABLED=0 go build ./e2e/verifier).
# VERBOSE=1 also prints the end of the console.
set -euo pipefail
usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[ $# -ge 2 ] || usage
kernel=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/objs"
while [ $# -gt 0 ]; do
  case $1 in
  --l4lb)
    [ $# -ge 2 ] || usage
    mkdir -p "$work/root/l4lb"; cp "$2/lb.o" "$2/init_crypto.o" "$work/root/l4lb/"; shift 2 ;;
  -*) usage ;;
  *) cp "$1" "$work/root/objs/"; shift ;;
  esac
done
if [ -n "${VERIFIER_INIT:-}" ]; then cp "$VERIFIER_INIT" "$work/root/init"
else (cd "$here/../.." && CGO_ENABLED=0 go build -o "$work/root/init" ./e2e/verifier); fi
chmod -R u=rwX,go=rX "$work/root" # the loads do not run as root
(cd "$work/root" && find . | cpio -o -H newc --quiet) > "$work/initrd"

accel=()
[ -w /dev/kvm ] && accel=(-enable-kvm -cpu host)
rc=0
out=$(timeout 300 qemu-system-x86_64 "${accel[@]}" -m 1024 -nographic -no-reboot \
  -kernel "$kernel" -initrd "$work/initrd" \
  -append "console=ttyS0 panic=-1 quiet rdinit=/init" 2>&1 | tr -d '\r') || rc=$?
[ -n "${VERBOSE:-}" ] && printf "%s\n" "$out" | tail -60
grep -v -E '^\s*$' <<<"$out" | sed -n '/kernel [0-9]/,/VERIFIER RESULT/p' | sed 's/^.*\(kernel [0-9]\)/\1/'
[ "$rc" = 0 ] || echo "qemu ended with $rc (124: not done in 300 seconds); VERBOSE=1 shows the console" >&2
grep -q 'VERIFIER RESULT: PASS' <<<"$out"
