package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/peer"
	"github.com/on-keyday/kscale/remoteexec"
	"github.com/on-keyday/kscale/service"
	execlib "github.com/on-keyday/objtrsf/exec"
	"github.com/on-keyday/objtrsf/trsf"
)

// handleExecStream is the control-plane end of a remote-shell EXEC stream (the
// magic was already consumed by rpc.DecodeMagic). It reads the ExecCommand
// preamble, runs the remote_shell ABAC check against the authenticated caller,
// then either runs the command on the CP (cplane_execute_command, no address) or
// relays the stream transparently to the target dataplane peer (dp_execute_command).
// The session is recorded as a change, as the generated gates do: a shell can change
// anything. The record names the command, not its arguments. "allowed" says that the session
// was run or handed to the node, not how the command ended: the session's own log does.
func handleExecStream(ctx context.Context, logger *slog.Logger, gd service.GateDeps, broker *dpbroker.Broker, stream trsf.BidirectionalStream) {
	cmd, err := remoteexec.ReadCommand(stream)
	if err != nil {
		logger.Warn("exec: read command", "error", err)
		stream.CloseBoth()
		return
	}

	action := "dp_execute_command"
	if cmd.Address == "" {
		action = "cplane_execute_command"
	}
	attrs := []access.Attribute{
		access.NewAttribute("dp_type", cmd.DpType),
		access.NewAttribute("address", cmd.Address),
		access.NewAttribute("command", cmd.Cmd),
	}
	change := audit.ChangeRecord{Resource: "remote_shell", Action: action, Key: cmd.Cmd, Outcome: audit.ChangeDenied}
	if cmd.Address != "" {
		change.Key = cmd.DpType + "/" + cmd.Address + "/" + cmd.Cmd
	}
	if p := peer.GetPeer(ctx); p != nil {
		change.Caller = p.CommonName()
	}
	defer func() { gd.Audit.RecordChange(&change) }()
	if err := authorizeExec(ctx, gd, action, attrs); err != nil {
		change.Err = err
		logger.Warn("exec: authorization denied", "action", action, "error", err)
		stream.CloseBoth()
		return
	}

	started := change
	started.Outcome = audit.ChangeStarted
	gd.Audit.RecordChange(&started)
	change.Outcome = audit.ChangeFailed // unless the session is run to its end
	// logger keeps its lines with what any peer can cause (logbuf.FromPeers). The lines that
	// tell of a session the gate let through are kept with the changes: until it ends, they
	// are all that the memory has of it.
	sessionLogger := logbuf.Changes(logger)

	if cmd.Address == "" {
		// cplane_execute_command: run on the control plane itself. The preamble is
		// already consumed, so call objtrsf/exec directly (not remoteexec.ServeDp).
		// The CP knows the caller here, so the audit record carries the identity.
		session := remoteexec.NewLogAuditor(sessionLogger, "cplane cn="+callerCN(ctx)+" cmd="+cmd.Cmd)
		if err := execlib.ExecuteCommandWithOption(ctx, stream, logger, cmd.Cmd, cmd.Args, "", cmd.Pty, nil,
			execlib.ExecuteOption{Audit: session}); err != nil {
			logger.Warn("exec: control-plane shell", "error", err)
			// A command that ran and exited with a status, or was ended with its session, is
			// no failure of the operation.
			if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) {
				change.Err = err
				return
			}
		}
		change.Outcome = audit.ChangeAllowed
		return
	}

	// dp_execute_command: resolve the target peer by its transport ConnectionID
	// (== the connection resource's connection_id) and relay.
	target, ok := resolveByAddress(broker, cmd.DpType, cmd.Address)
	if !ok {
		change.Err = errors.New("target dataplane not connected")
		logger.Warn("exec: target dataplane not connected", "dp_type", cmd.DpType, "address", cmd.Address)
		stream.CloseBoth()
		return
	}
	dpStream := target.Streams().CreateBidirectionalStream()
	if err := remoteexec.WriteMagic(dpStream); err != nil {
		change.Err = err
		logger.Warn("exec: relay magic", "error", err)
		stream.CloseBoth()
		dpStream.CloseBoth()
		return
	}
	if err := remoteexec.WriteCommand(dpStream, cmd); err != nil {
		change.Err = err
		logger.Warn("exec: relay command", "error", err)
		stream.CloseBoth()
		dpStream.CloseBoth()
		return
	}
	// Audit record for the dp session's who/what/where: the CP is the ABAC
	// gatekeeper and knows the caller. The session content (stdin/stdout) is
	// audited on the dp that runs the command (remoteexec.ServeDp), correlatable
	// by target + time — the CP relays the frames opaquely.
	sessionLogger.Info("remote-shell relay to dataplane", "caller", callerCN(ctx),
		"target", target.CommonName(), "dp_type", cmd.DpType, "address", cmd.Address,
		"command", cmd.Cmd, "args", cmd.Args)
	remoteexec.Relay(stream, dpStream)
	change.Outcome = audit.ChangeAllowed
}

// callerCN returns the authenticated caller's certificate CommonName for the exec
// stream's context, or "?" if unauthenticated (should not happen past the gate).
func callerCN(ctx context.Context) string {
	if p := peer.GetPeer(ctx); p != nil {
		if cn := p.CommonName(); cn != "" {
			return cn
		}
	}
	return "?"
}

// authorizeExec runs the remote_shell ABAC check for the authenticated caller,
// mirroring the generated *Gated.authorize (EXEC is a raw stream, not a gated RPC).
func authorizeExec(ctx context.Context, gd service.GateDeps, action string, args []access.Attribute) error {
	p := peer.GetPeer(ctx)
	if p == nil || p.Policy() == nil || p.Policy().User == nil {
		return fmt.Errorf("unauthenticated caller")
	}
	res, ok := gd.Resources["remote_shell"]
	if !ok {
		return fmt.Errorf("remote_shell resource not registered")
	}
	envAttrs := []access.Attribute{access.NewAuthorityAttributeMapper(gd.Root)}
	if len(args) > 0 {
		envAttrs = append(envAttrs, access.NewAttributeManager("args", args))
	}
	policyCtx := p.Policy().
		CollectResource(res).
		CollectEnvironment(access.NewEnvironment(envAttrs)).
		CollectAction(access.NewAction(action, nil)).
		Build(ctx, gd.Audit)
	if err := gd.Controller.CanAccess(policyCtx); err != nil {
		return fmt.Errorf("permission denied: %w", err)
	}
	return nil
}

// resolveByAddress finds the connected dataplane peer whose transport ConnectionID
// matches address (and dp_type, when given).
func resolveByAddress(broker *dpbroker.Broker, dpType, address string) (*peer.Peer, bool) {
	for _, n := range broker.Nodes() {
		if n.ConnID == address && (dpType == "" || n.DpType == dpType) {
			return broker.Find(n.CommonName)
		}
	}
	return nil, false
}
