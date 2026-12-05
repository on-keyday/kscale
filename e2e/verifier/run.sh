#!/usr/bin/env bash
# Load eBPF objects under another kernel's verifier, in a throwaway qemu VM.
#
#   e2e/verifier/run.sh KERNEL_IMAGE OBJECT.o [OBJECT.o ...]
#
# KERNEL_IMAGE is a bzImage with BPF built in, e.g. a node's
# /boot/vmlinuz-<release> copied here (distribution kernels have it). Exits 0 only
# if every object loads. Needs qemu-system-x86_64; uses KVM when /dev/kvm is usable.
set -euo pipefail
[ $# -ge 2 ] || { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
kernel=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/objs"
for o in "$@"; do cp "$o" "$work/root/objs/"; done
(cd "$here/../.." && CGO_ENABLED=0 go build -o "$work/root/init" ./e2e/verifier)
(cd "$work/root" && find . | cpio -o -H newc --quiet) > "$work/initrd"

accel=()
[ -w /dev/kvm ] && accel=(-enable-kvm -cpu host)
out=$(timeout 300 qemu-system-x86_64 "${accel[@]}" -m 512 -nographic -no-reboot \
  -kernel "$kernel" -initrd "$work/initrd" \
  -append "console=ttyS0 panic=-1 quiet rdinit=/init" 2>&1 | tr -d '\r')
[ -n "${VERBOSE:-}" ] && printf "%s\n" "$out" | tail -60
grep -v -E '^\s*$' <<<"$out" | sed -n '/kernel [0-9]/,/VERIFIER RESULT/p' | sed 's/^.*\(kernel [0-9]\)/\1/'
grep -q 'VERIFIER RESULT: PASS' <<<"$out"
