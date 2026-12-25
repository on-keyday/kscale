// Command verifier is the /init of a throwaway VM: it loads eBPF objects into the
// VM's kernel the way the agents do, prints one line per load (with the verifier log
// on failure) and powers the VM off. run.sh boots it under a given kernel image,
// so an object can be checked against the verifier of the kernel the nodes run
// (2026-12-05: netdp.o loaded on the dev host's 7.3, privileged or not, but the
// nodes' 6.12 rejected it for the agent, so the BPF tests do not cover this).
//
// Every load runs in a process of its own, as a user other than root whose only
// privilege is the agent's ambient capabilities, which is how systemd starts it.
package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

const (
	agentUID = 1000
	l4lbDir  = "/l4lb"             // lb.o and init_crypto.o
	pinDir   = "/sys/fs/bpf/agent" // the agent's, on bpffs
)

type capability struct {
	name string
	bit  uintptr
}

// What each agent's unit grants (AmbientCapabilities=). Keep them equal to the units:
// without CAP_PERFMON, kernels before 6.17 also verify speculatively executed paths
// (Spectre v1) and reject what a loader that has it gets accepted; 6.17+ inserts
// barriers instead, so a newer dev host cannot show the failure.
var (
	workloadCaps = []capability{{"CAP_BPF", unix.CAP_BPF}, {"CAP_NET_ADMIN", unix.CAP_NET_ADMIN}}
	l4lbCaps     = []capability{{"CAP_BPF", unix.CAP_BPF}, {"CAP_NET_ADMIN", unix.CAP_NET_ADMIN},
		{"CAP_SYS_RESOURCE", unix.CAP_SYS_RESOURCE}, {"CAP_PERFMON", unix.CAP_PERFMON}, {"CAP_NET_RAW", unix.CAP_NET_RAW}}
)

func main() {
	if len(os.Args) == 3 { // a child of run
		err := errors.New("unknown kind of load")
		switch os.Args[1] {
		case "object":
			err = loadObject(os.Args[2])
		case "l4lb":
			err = loadL4LB(os.Args[2])
		}
		if err != nil {
			fmt.Printf("FAIL %s: %v\n", filepath.Base(os.Args[2]), err)
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) {
				fmt.Printf("%+v\n", ve)
			}
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Println(err)
		fmt.Println("VERIFIER RESULT: FAIL")
	} else {
		fmt.Println("VERIFIER RESULT: PASS")
	}
	unix.Sync()
	if os.Getpid() == 1 {
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}
}

func run() error {
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	fmt.Printf("kernel %s\n", unix.ByteSliceToString(uts.Release[:]))
	for _, m := range []struct{ fstype, dir string }{
		{"proc", "/proc"},
		{"sysfs", "/sys"}, // per-CPU maps read the possible CPUs, kfuncs the kernel's BTF
		{"bpf", "/sys/fs/bpf"},
	} {
		_ = os.MkdirAll(m.dir, 0o755)
		if err := unix.Mount(m.fstype, m.dir, m.fstype, 0, ""); err != nil {
			return fmt.Errorf("mount %s: %w", m.dir, err)
		}
	}
	if err := errors.Join(os.Mkdir(pinDir, 0o755), os.Chown(pinDir, agentUID, agentUID)); err != nil {
		return err
	}

	var errs []error
	objs, _ := filepath.Glob("/objs/*.o")
	sort.Strings(objs)
	for _, path := range objs {
		errs = append(errs, asAgent(workloadCaps, "object", path))
	}
	if _, err := os.Stat(l4lbDir); err == nil {
		errs = append(errs, asAgent(l4lbCaps, "l4lb", l4lbDir))
	}
	if len(errs) == 0 {
		return errors.New("nothing to load")
	}
	return errors.Join(errs...)
}

// asAgent runs this binary again for one load, with caps and nothing else.
func asAgent(caps []capability, kind, path string) error {
	cmd := exec.Command("/proc/self/exe", kind, path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr // there is no /dev/null
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: agentUID, Gid: agentUID}}
	var names []string
	for _, c := range caps {
		cmd.SysProcAttr.AmbientCaps = append(cmd.SysProcAttr.AmbientCaps, c.bit)
		names = append(names, c.name)
	}
	fmt.Printf("%s as uid %d with %s\n", path, agentUID, strings.Join(names, " "))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func loadObject(path string) error {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return err
	}
	coll.Close()
	fmt.Printf("OK   %s\n", filepath.Base(path))
	return nil
}

// loadL4LB drives the pair in dir with the l4lb agent's own driver, because neither
// object loads by itself as the agent loads it: init_crypto.o creates and pins the
// crypto context map and runs, and lb.o loads against that pin. The three steps are
// the driver's three orders of loading: with no pins, over a running balancer, and
// over the pins that an agent leaves when it exits.
//
// It says that the objects load and that init_crypto.o created the crypto context, not
// that the balancer forwards. There are no modules here, so a kernel that has ecb(aes)
// only as one fails.
func loadL4LB(dir string) error {
	// The driver sends the verifier's log to slog.Default a line at a time; main prints it.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn}))
	fix := &l4lbdrv.FixedConfig{BinPath: filepath.Join(dir, "lb.o"), CryptoBin: filepath.Join(dir, "init_crypto.o"), EBPFPinDir: pinDir}
	cfg := &l4lbdrv.DynamicConfig{
		InterfaceName: "lo", // the only interface there is without modules
		VIP:           netip.MustParseAddr("192.0.2.10"),
		VIPv6:         netip.MustParseAddr("2001:db8::10"),
		SharedKey:     []byte("0123456789abcdef"),
		MTU:           1500,
		Dests: l4lbdrv.DestinationEntries{
			{IPAddr: netip.MustParseAddr("198.51.100.1"), HardwareAddr: []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}},
		},
	}

	first, err := l4lbdrv.New(logger, fix, cfg)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	fmt.Println("OK   l4lb: start")
	second, err := l4lbdrv.Replace(logger, fix, cfg, first)
	if err != nil {
		return fmt.Errorf("replace the running objects: %w", err)
	}
	if err := errors.Join(first.Release(), second.Release()); err != nil {
		return fmt.Errorf("release: %w", err)
	}
	fmt.Println("OK   l4lb: replace the running objects")
	third, err := l4lbdrv.New(logger, fix, cfg)
	if err != nil {
		return fmt.Errorf("start over the pins of an earlier agent: %w", err)
	}
	fmt.Println("OK   l4lb: start over the pins of an earlier agent")
	return third.Close()
}
