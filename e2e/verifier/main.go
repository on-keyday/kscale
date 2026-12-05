// Command verifier is the /init of a throwaway VM: it loads every eBPF object in
// /objs into the VM's kernel, prints one line per object (with the verifier log
// on failure) and powers the VM off. run.sh boots it under a given kernel image,
// so an object can be checked against the verifier of the kernel the nodes run
// (2026-12-05: netdp.o loaded on the dev host's 7.3, privileged or not, but the
// nodes' 6.12 rejected it for the agent, so the BPF tests do not cover this).
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func main() {
	// capset changes only the calling thread: keep every load on the thread whose
	// capabilities were dropped.
	runtime.LockOSThread()
	failed := run()
	if failed {
		fmt.Println("VERIFIER RESULT: FAIL")
	} else {
		fmt.Println("VERIFIER RESULT: PASS")
	}
	unix.Sync()
	if os.Getpid() == 1 {
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}
}

func run() (failed bool) {
	_ = os.MkdirAll("/proc", 0o755)
	_ = unix.Mount("proc", "/proc", "proc", 0, "")
	_ = os.MkdirAll("/sys", 0o755)
	_ = unix.Mount("sysfs", "/sys", "sysfs", 0, "") // per-CPU maps read the possible CPUs
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	fmt.Printf("kernel %s\n", unix.ByteSliceToString(uts.Release[:]))

	// Load as the workload agent does: CAP_BPF + CAP_NET_ADMIN and nothing else.
	// Without CAP_PERFMON, kernels before 6.17 also verify speculatively executed
	// paths (Spectre v1) and reject what a fully privileged load accepts; 6.17+
	// inserts barriers instead, so a newer dev host cannot show the failure.
	if err := keepCaps(unix.CAP_BPF, unix.CAP_NET_ADMIN); err != nil {
		fmt.Printf("drop capabilities: %v\n", err)
		return true
	}
	fmt.Println("capabilities: CAP_BPF CAP_NET_ADMIN")

	objs, _ := filepath.Glob("/objs/*.o")
	sort.Strings(objs)
	if len(objs) == 0 {
		fmt.Println("no objects in /objs")
		return true
	}
	for _, path := range objs {
		if err := load(path); err != nil {
			failed = true
			fmt.Printf("FAIL %s: %v\n", filepath.Base(path), err)
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) {
				fmt.Printf("%+v\n", ve)
			}
			continue
		}
		fmt.Printf("OK   %s\n", filepath.Base(path))
	}
	return failed
}

// keepCaps reduces the effective, permitted and inheritable sets to caps.
func keepCaps(caps ...int) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	for _, c := range caps {
		data[c/32].Effective |= 1 << (uint(c) % 32)
		data[c/32].Permitted |= 1 << (uint(c) % 32)
	}
	return unix.Capset(&hdr, &data[0])
}

func load(path string) error {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return err
	}
	coll.Close()
	return nil
}
