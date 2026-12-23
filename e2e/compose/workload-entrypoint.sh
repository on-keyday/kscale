#!/bin/sh
# Workload node entrypoint: containerd (CRI) + workloadagent in one privileged
# container. Args are passed through to workloadagent.
set -e

# cgroup v2 nesting (same trick as docker's dind): a cgroup with member processes
# cannot delegate controllers to children, so move every process in the (private
# cgroupns) root into a leaf first, then enable the controllers for the subtree
# runc will create pod/container cgroups in.
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
	mkdir -p /sys/fs/cgroup/init
	xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
	sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
fi

# /var/lib/containerd is a docker volume (a real host fs), so the overlayfs
# snapshotter works — overlay-on-overlay (the container rootfs) would not.
mkdir -p /etc/containerd /var/lib/containerd /run/containerd
RUNTIME="${E2E_OCI_RUNTIME:-runc}"
cat > /etc/containerd/config.toml <<EOF
version = 3
disabled_plugins = ["io.containerd.nri.v1.nri"]
[grpc]
  address = "/run/containerd/containerd.sock"
# CDI device injection (container devices, phase 8). On by default in 2.x;
# stated so a default change cannot silently drop it.
[plugins.'io.containerd.cri.v1.runtime']
  enable_cdi = true
  cdi_spec_dirs = ["/etc/cdi", "/var/run/cdi"]
# Pod-network sandboxes are wired by the kscale CNI plugin (see below).
[plugins.'io.containerd.cri.v1.runtime'.cni]
  conf_dir = "/etc/cni/net.d"
  bin_dir = "/opt/cni/bin"
[plugins.'io.containerd.cri.v1.runtime'.containerd]
  default_runtime_name = "$RUNTIME"
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc]
    runtime_type = "io.containerd.runc.v2"
    [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc.options]
      # No systemd in this container: plain cgroupfs.
      SystemdCgroup = false
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.youki]
    runtime_type = "io.containerd.runc.v2"
    [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.youki.options]
      BinaryName = "/usr/local/bin/youki"
      SystemdCgroup = false
EOF

# A test CDI spec standing in for a GPU (phase 8): kscale.test/null=dev0 maps the
# node's /dev/null to /dev/kscale-null and sets an env var, and the spec carries a
# createContainer hook — the hook kind nvidia-ctk's generated spec relies on
# (update-ldcache / create-symlinks), so the runtime's hook support is exercised
# too. The hook only appends to a file in this (node) filesystem.
mkdir -p /etc/cdi
cat > /etc/cdi/kscale-test.yaml <<'CDI'
cdiVersion: "0.6.0"
kind: kscale.test/null
devices:
  - name: dev0
    containerEdits:
      deviceNodes:
        - path: /dev/kscale-null
          hostPath: /dev/null
      env:
        - KSCALE_CDI_DEVICE=dev0
containerEdits:
  hooks:
    - hookName: createContainer
      path: /bin/sh
      args: ["sh", "-c", "echo ran >> /tmp/kscale-cdi-hook"]
CDI

# The kscale CNI plugin pins each pod's guard under /sys/fs/bpf (a node mounts
# its bpffs there at boot); this container has none of its own until mounted.
mkdir -p /sys/fs/bpf
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

# secret_files are only written to a tmpfs, which a node's /run is; here it is not.
mkdir -p /run/kscale-workload-secrets
mountpoint -q /run/kscale-workload-secrets || mount -t tmpfs -o mode=0700 tmpfs /run/kscale-workload-secrets

# kscale CNI plugin + its network config (root-owned, as on a real node).
mkdir -p /etc/cni/net.d /opt/cni/bin
install -m 0755 /usr/local/bin/kscale-cni /opt/cni/bin/kscale-cni
# containerd also runs a "loopback" network per sandbox; kscale-cni serves it too.
ln -sf kscale-cni /opt/cni/bin/loopback
cat > /etc/cni/net.d/10-kscale.conflist <<'CONF'
{
  "cniVersion": "1.0.0",
  "name": "kscale",
  "plugins": [{"type": "kscale-cni", "subnet": "10.200.0.0/24"}]
}
CONF

containerd --config /etc/containerd/config.toml > /var/log/containerd.log 2>&1 &
i=0
until [ -S /run/containerd/containerd.sock ]; do
	i=$((i+1)); [ $i -gt 50 ] && { echo "containerd did not come up" >&2; cat /var/log/containerd.log >&2; exit 1; }
	sleep 0.2
done
echo "containerd up"

# workloadagent runs as a child, not as PID 1, so a test can kill -9 the agent
# alone and leave containerd and the pods running (phase 12). If it exits while
# /run/e2e-agent-hold exists, it is started again once the file is removed;
# otherwise its exit ends the container, as an exec'd agent's would.
# docker stop's SIGTERM is passed on, so the agent's shutdown cleanup still runs.
# Not under set -e: a killed agent makes wait return non-zero, and so does a
# trapped signal interrupting it; either would end this shell (and the agent
# with it) before the code below looks at why.
set +e
stopping=0
agent=
trap 'stopping=1; [ -n "$agent" ] && kill -TERM "$agent" 2>/dev/null' TERM INT
while :; do
	# Unquoted: it is a list of flags.
	workloadagent --cri-socket /run/containerd/containerd.sock "$@" $E2E_WORKLOAD_FLAGS &
	agent=$!
	# A TERM that came before $agent was set was not passed on.
	[ "$stopping" = 1 ] && kill -TERM "$agent" 2>/dev/null
	# wait returns early when a trapped signal arrives: wait again until the
	# agent itself has exited.
	while :; do
		wait "$agent"; rc=$?
		kill -0 "$agent" 2>/dev/null || break
	done
	[ "$stopping" = 1 ] && exit "$rc"
	[ -e /run/e2e-agent-hold ] || exit "$rc"
	echo "e2e: workloadagent exited ($rc); held until /run/e2e-agent-hold is removed"
	while [ -e /run/e2e-agent-hold ] && [ "$stopping" = 0 ]; do sleep 1; done
	[ "$stopping" = 1 ] && exit 0
	echo "e2e: workloadagent restarting"
done
