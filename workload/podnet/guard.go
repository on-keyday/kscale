package podnet

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// GuardTable is the nftables table (family inet) that fences every pod on the
// node independently of workloadagent: the CNI plugin installs it on each ADD,
// before the pod's host veth exists, and nothing removes it.
//
// The agent's netdp_egress program (tcx on each host veth) is the real filter,
// but it lives only as long as the agent's process and attaches only on the
// agent's next sync. Without this table, a pod's packets reach the node's own
// addresses, and are routed on to the LAN where forwarding is on, between
// sandbox creation and the attach, while the agent is down or restarting, and
// on a node with no datapath object.
//
// The rules match the host veths by name prefix (HostVethPrefix), not one by
// one, so there is nothing per pod to add or to remove on DEL, and a pod whose
// ADD ran while the table was missing is covered again once any later ADD puts
// it back. The prefix is therefore reserved on the node: any other interface
// named "ksc..." gets the same treatment (nftables can match a name prefix,
// not IsHostVethName's exact shape).
//
//   - prerouting, at priority -450 (before IPv4 reassembly and conntrack): from
//     a pod, only unfragmented IPv4 TCP with ACK or RST set and a source in the
//     pod subnet passes, which is what a local_ports relay's connection gets
//     back from the pod (SYN-ACK, ACKs, data, FIN, RST). A pure SYN, UDP, ICMP,
//     IPv6 and fragments are dropped, so a pod can open nothing on the node and
//     cannot fill the node's reassembly memory. Stateless on purpose: a
//     conntrack match would turn conntrack on for every connection of the
//     node's netns, which the node may not otherwise track. A segment with ACK
//     but no connection only draws a RST; netdp_egress's local_out path makes
//     the same allowance, narrowed further to the declared ports and the node's
//     own addresses while the agent runs.
//   - forward: nothing a pod sends is routed, and nothing is routed to a pod. The
//     datapath never uses the forward path (VIP steering is bpf_redirect_peer,
//     replies are bpf_redirect_neigh), so this costs nothing.
//
// A drop in any base chain is final whatever other tables (or iptables) say,
// so the node's own firewall cannot reopen what this closes. tcx runs before
// netfilter, so with the agent up every packet meets netdp_egress first.
const GuardTable = "kscale_pod_guard"

// guardRuleset is the nft script for a pod subnet. It replaces the table
// atomically: one nft transaction declares it (so the delete never fails),
// deletes it and recreates it, so repeated ADDs never stack rules and the
// guard is never absent in between. The counters restart with each ADD.
func guardRuleset(subnet netip.Prefix) string {
	return strings.NewReplacer(
		"{table}", GuardTable,
		"{veths}", HostVethPrefix+"*",
		"{subnet}", subnet.Masked().String(),
	).Replace(`table inet {table}
delete table inet {table}
table inet {table} {
	chain prerouting {
		type filter hook prerouting priority -450; policy accept;
		iifname "{veths}" ip saddr {subnet} ip frag-off & 0x3fff == 0 tcp flags & (ack | rst) != 0 counter accept
		iifname "{veths}" counter drop
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname "{veths}" counter drop
		oifname "{veths}" counter drop
	}
}
`)
}

// nftCandidates are tried in order when nft is not on PATH (the CNI plugin
// inherits containerd's environment, which may not include sbin).
var nftCandidates = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}

func findNft() (string, error) {
	if p, err := exec.LookPath("nft"); err == nil {
		return p, nil
	}
	for _, p := range nftCandidates {
		if _, err := exec.LookPath(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("nft not found on PATH or in %v: the pod guard needs nftables", nftCandidates)
}

const nftTimeout = 10 * time.Second

func runNft(nft, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", nft, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// EnsureGuard installs (or reinstalls) GuardTable for the pod subnet (IPv4).
// Needs CAP_NET_ADMIN in the node's netns (the CNI plugin runs as root). One
// subnet per node: an ADD with another subnet replaces the first one's.
func EnsureGuard(subnet netip.Prefix) error {
	if !subnet.Addr().Is4() {
		return fmt.Errorf("pod guard: subnet %v is not IPv4", subnet)
	}
	nft, err := findNft()
	if err != nil {
		return err
	}
	return ensureGuardWith(nft, subnet)
}

func ensureGuardWith(nft string, subnet netip.Prefix) error {
	_, err := runNft(nft, guardRuleset(subnet), "-f", "-")
	return err
}

// CheckGuard reports whether GuardTable is installed (CNI CHECK). It checks
// the table exists, not its rules.
func CheckGuard() error {
	nft, err := findNft()
	if err != nil {
		return err
	}
	if _, err := runNft(nft, "", "list", "table", "inet", GuardTable); err != nil {
		return fmt.Errorf("pod guard table inet %s: %w", GuardTable, err)
	}
	return nil
}
