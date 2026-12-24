// Command cli is the kscale admin client. It enrolls (kubelet-style) as a demo
// role, mTLS-handshakes with the control plane (cmd/controlplane), and dispatches
// a resource action — admin is allowed, viewer is denied by policy:
//
//	cli [--addr host:port] [--data DIR] [--role admin|viewer]
//	    --resource R --op ACTION [--<arg> value ...]
//
// The selected resource/op determine the available typed --<arg> flags (e.g.
// `cli --resource popcache-config --op apply --name default --origin http://x`);
// `cli --resource R --op A -h` lists them. The resource router + per-action
// bind/call/render is generated from resource.yaml (the client package).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/objtrsf/objproto"
)

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	if err := run(context.Background(), logger, os.Args[1:]); err != nil {
		logger.Error("cli failed", "error", err)
		os.Exit(exitCode(err))
	}
}

// exitIncompleteBackup is the exit code of a --backup that saved the file without some
// versions of cplane files, which the control plane's disk lost. Not 0: a scheduled backup
// that only checks the exit code would never tell anyone. Not 1: the file is there, it
// restores, and taking it again does not make it better.
const exitIncompleteBackup = 3

type incompleteBackupError struct {
	path string
	lost int
}

func (e incompleteBackupError) Error() string {
	return fmt.Sprintf("%s was saved, but without %d version(s) of cplane files that are lost on the control plane's disk (its log and `controlplane restore --check` say which)", e.path, e.lost)
}

func exitCode(err error) int {
	var incomplete incompleteBackupError
	if errors.As(err, &incomplete) {
		return exitIncompleteBackup
	}
	return 1
}

// checkOutput: cplane-file download answers with a file's content, which goes to --output
// and not to the screen; no other operation has one.
func checkOutput(resource, op, output string) error {
	download := resource == "cplane-file" && op == "download"
	if download && output == "" {
		return errors.New("cplane-file download needs --output FILE, a new file to save the content to")
	}
	if !download && output != "" {
		return errors.New("--output is only for --resource cplane-file --op download")
	}
	return nil
}

// reportBackup prints what was saved.
func reportBackup(w io.Writer, path string, b client.SavedBackup) error {
	fmt.Fprintf(w, "%s  %s\n%d bytes\n", b.SHA256, path, b.Size)
	if b.LostVersions > 0 {
		return incompleteBackupError{path, b.LostVersions}
	}
	return nil
}

func run(ctx context.Context, logger *slog.Logger, args []string) error {
	// Pre-scan resource/op so we can expose the selected action's args as typed
	// --<arg> flags (discoverable in -h) rather than a generic --arg name=value.
	resourceName := scanFlag(args, "resource", "authority")
	op := scanFlag(args, "op", "list")

	fs := flag.NewFlagSet("cli", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control plane address: host:port (udp), or a connection id <transport>:<host>:<port>-<id> e.g. ws:127.0.0.1:9444-* to reach the CP over an SSH-forwarded WebSocket port")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding bootstrap tokens / saved certs")
	role := fs.String("role", "admin", "identity role: admin | viewer")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	applyFile := fs.String("apply", "", "apply a yaml config of declarative resources (kubectl-apply style); ignores --resource/--op")
	planFile := fs.String("plan", "", "show what --apply of this yaml config would create, update and (with --set) delete, changing nothing")
	setName := fs.String("set", "", "with --apply/--plan: treat the config as this named set; an apply deletes the set's members the config no longer holds (only those: nothing another writer or set made)")
	applySchema := fs.Bool("apply-schema", false, "print a yaml-apply config skeleton for the declarative resources, then exit (no connection)")
	dump := fs.Bool("dump", false, "dump the live desired state of every declarative resource as a yaml-apply config (re-appliable with --apply); sensitive fields are blanked; re-applying keeps the values the CP already stores")
	backupFile := fs.String("backup", "", "save an encrypted backup of the control plane's state (CA, desired state, cplane files) to this new file; only `controlplane restore` with the key for the control plane's --backup-recipients reads it")
	outputFile := fs.String("output", "", "with --resource cplane-file --op download: save the content to this new file")
	validateFile := fs.String("validate", "", "validate a yaml-apply config offline (no connection) and report problems, then exit")
	fs.String("resource", "authority", "resource command_name (see the list below)")
	fs.String("op", "list", "action command_name (see the list below)")
	// Identity flags come BEFORE the per-action arg flags so a collision is
	// detectable below. The enroll CN override is --enroll-cn (NOT --common-name:
	// many resources have a common_name ARG — node get, stats get, dp-file send,
	// expected-node apply — and registering both paniced with "flag redefined";
	// the plain kebab name always belongs to the resource arg).
	domainFlag := fs.String("ca-domain", demo.Domain, "CA domain — must match the control plane's --ca-domain")
	commonNameFlag := fs.String("enroll-cn", "", "cert CommonName to enroll as (default <role>.manager.ca.admin.<ca-domain>)")
	// One typed flag per arg the selected resource/op accepts. Flags are
	// registered under the kebab-case spelling (--module-id); the snake_case
	// resource.yaml spelling (--module_id) keeps working via normalizeFlagNames
	// below. The map recovers the snake_case args-map key the dispatch expects.
	argFlagSet := map[string]string{} // kebab flag name -> resource arg name
	if specs, ok := client.ActionArgs(resourceName, op); ok {
		for _, a := range specs {
			usage := client.ArgTypeHint(a.Type)
			if a.Default != "" {
				usage += "; default " + a.Default
			}
			flagName := strings.ReplaceAll(a.Name, "_", "-")
			if fs.Lookup(flagName) != nil {
				// A resource arg shadowing a global cli flag would panic the flag
				// package; keep the cli usable and route the arg through --arg.
				fmt.Fprintf(os.Stderr, "warning: arg --%s collides with a cli flag; pass it as --arg %s=<value>\n", flagName, a.Name)
				continue
			}
			fs.String(flagName, "", usage)
			argFlagSet[flagName] = a.Name
		}
	}
	var rawArgs multiFlag
	fs.Var(&rawArgs, "arg", "extra request arg as name=value (repeatable; the typed --<arg> flags are preferred)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: cli --resource <name> --op <action> [--<arg> value ...]\n\n")
		fs.PrintDefaults()
		fmt.Fprint(os.Stderr, "\n"+client.Usage())
	}
	_ = fs.Parse(normalizeFlagNames(args))
	demo.Domain = *domainFlag

	reqArgs, err := parseArgs(rawArgs)
	if err != nil {
		return err
	}
	// Collect the typed arg flags that were explicitly set (an unset flag must not
	// override its resource.yaml default, so only Visit'd flags are sent).
	fs.Visit(func(f *flag.Flag) {
		if argName, ok := argFlagSet[f.Name]; ok {
			reqArgs[argName] = f.Value.String()
		}
	})

	if resourceName == "cplane" && op == "backup" {
		return fmt.Errorf("use --backup FILE to take a backup of the control plane")
	}
	if err := checkOutput(resourceName, op, *outputFile); err != nil {
		return err
	}
	if *setName != "" && *applyFile == "" && *planFile == "" {
		return fmt.Errorf("--set names the set of an --apply or --plan document")
	}
	if *applyFile != "" && *planFile != "" {
		return fmt.Errorf("--plan shows what --apply would do: give one of them")
	}
	// --apply-schema is offline: emit the yaml-apply skeleton and exit.
	if *applySchema {
		fmt.Print(client.ApplyExample())
		return nil
	}
	// --validate is offline: check a yaml-apply config and report problems, exit.
	if *validateFile != "" {
		data, err := os.ReadFile(*validateFile)
		if err != nil {
			return err
		}
		problems := client.ValidateConfig(data)
		if len(problems) == 0 {
			fmt.Println("OK: config is valid")
			return nil
		}
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "INVALID:", p)
		}
		return fmt.Errorf("%d problem(s) found", len(problems))
	}

	// --addr is a connection ID ("<transport>:<host>:<port>-<id>", e.g.
	// "ws:127.0.0.1:9444-*") or a bare "host:port" (defaults to udp). ws lets the CLI
	// reach a CP over an SSH-forwarded TCP port when the UDP port isn't routable.
	cid, ep, err := client.Endpoint(logger, *addr)
	if err != nil {
		return err
	}

	boot, err := enroll(ctx, ep, cid, *dataDir, *role, *commonNameFlag, *requireCAPin, *keyStore)
	if err != nil {
		return err
	}
	p, src, err := client.Connect(ctx, ep, cid, *role, boot, demo.PingInterval, logger)
	if err != nil {
		return err
	}
	defer p.Close()

	// --backup: save the control plane's encrypted state. A refusal is an error here (a
	// script must not take it for a backup), unlike a denied --resource/--op below.
	if *backupFile != "" {
		saved, err := client.SaveBackup(ctx, src, *backupFile)
		if err != nil {
			return fmt.Errorf("backup: %w", err)
		}
		return reportBackup(os.Stdout, *backupFile, saved)
	}

	// --dump: render the live desired state of every declarative resource as a
	// yaml-apply config (the inverse of --apply). Sensitive fields are blanked.
	if *dump {
		out, err := client.DumpDesired(ctx, src)
		if err != nil {
			return err
		}
		fmt.Print(out)
		return nil
	}

	// --plan: compare the config with the CP's declared state (and, with --set,
	// the set's inventory) and print the changes; nothing is written.
	if *planFile != "" {
		data, err := os.ReadFile(*planFile)
		if err != nil {
			return err
		}
		plan, err := client.PlanConfig(ctx, src, *setName, data)
		if err != nil {
			return err
		}
		fmt.Print(plan.String())
		return nil
	}

	// --apply --set: plan, apply, then prune the set's dropped members.
	if *applyFile != "" && *setName != "" {
		data, err := os.ReadFile(*applyFile)
		if err != nil {
			return err
		}
		res, applyErr := client.ApplySetConfig(ctx, src, *setName, data)
		if res != nil {
			fmt.Print(res.Plan.String())
			for _, r := range res.Applied {
				printOutcome("apply", r)
			}
			for _, r := range res.Deleted {
				printOutcome("delete", r)
			}
			if res.Members != nil {
				fmt.Printf("set %s: %d members\n", *setName, len(res.Members))
			}
		}
		return applyErr
	}

	// kubectl-apply style: apply a yaml config of declarative resources via the
	// generated ResourceSpecs (driven entirely by metadata, no per-resource code).
	if *applyFile != "" {
		data, err := os.ReadFile(*applyFile)
		if err != nil {
			return err
		}
		results, applyErr := client.ApplyConfig(ctx, src, data)
		for _, r := range results {
			printOutcome("apply", r)
		}
		return applyErr
	}

	// cplane-file download: like --backup, a refusal is an error, or a script would go on
	// without the file.
	if *outputFile != "" {
		saved, err := client.SaveCplaneFile(ctx, src, reqArgs["file_name"], reqArgs["sha256"], *outputFile)
		if err != nil {
			return fmt.Errorf("cplane-file download: %w", err)
		}
		fmt.Printf("%s  %s\n%d bytes\n", saved.Digest, *outputFile, saved.Size)
		return nil
	}

	// The resource router (generated from resource.yaml) builds the right typed
	// client and runs the per-action bind + call + render.
	out, err := client.DispatchResource(ctx, src, resourceName, op, reqArgs)
	if err != nil {
		// A policy denial is an expected outcome (e.g. viewer, or a disallowed
		// authority_name prefix).
		fmt.Printf("DENIED  (resource=%s op=%s role=%s): %v\n", resourceName, op, *role, err)
		return nil
	}
	if out == "" {
		fmt.Printf("ALLOWED (resource=%s op=%s role=%s)\n", resourceName, op, *role)
	} else {
		fmt.Printf("ALLOWED (resource=%s op=%s role=%s):\n%s\n", resourceName, op, *role, out)
	}
	return nil
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// scanFlag finds a flag's value in args before the real flagset is built — the
// selected --resource/--op decide which typed --<arg> flags to register, so they
// must be read first. Handles "--name v", "-name v", "--name=v", "-name=v".
func scanFlag(args []string, name, def string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(a, "-"+name+"="); ok {
			return v
		}
		if (a == "--"+name || a == "-"+name) && i+1 < len(args) {
			return args[i+1]
		}
	}
	return def
}

// parseArgs turns repeated name=value items into the args map the generated
// dispatch binds the request DTO from.
func parseArgs(items []string) (map[string]string, error) {
	args := map[string]string{}
	for _, it := range items {
		k, v, ok := strings.Cut(it, "=")
		if !ok {
			return nil, fmt.Errorf("bad --arg %q, want name=value", it)
		}
		// The dispatch layer keys the args map by the resource.yaml snake_case
		// name; accept the kebab spelling here too (values are never touched).
		args[strings.ReplaceAll(k, "-", "_")] = v
	}
	return args, nil
}

// normalizeFlagNames rewrites snake_case flag names to the kebab-case form the
// flagset registers (--module_id -> --module-id) so both spellings work. Only
// the name part of a flag token is rewritten — values ("--path=/a_b" or the
// following token) are never touched, and rewriting stops at the "--"
// terminator. No built-in flag contains an underscore, so this is unambiguous.
func normalizeFlagNames(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = a
		if a == "--" {
			copy(out[i+1:], args[i+1:])
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, val, hasVal := strings.Cut(a, "=")
		if !strings.Contains(name, "_") {
			continue
		}
		name = strings.ReplaceAll(name, "_", "-")
		if hasVal {
			out[i] = name + "=" + val
		} else {
			out[i] = name
		}
	}
	return out
}

// enroll resolves the demo identity for role (its CommonName, bootstrap-token
// file, and cached-cert path) and delegates the transport plumbing to
// client.Enroll. The token is only read when no cached cert exists.
func enroll(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, dataDir, role, commonName string, requireCAPin bool, keys ca.KeyStore) (*ca.BootstrapInfo, error) {
	cn := commonName
	if cn == "" {
		cn = demo.ClientCN(role)
	}
	return client.EnrollFromDataDir(ctx, ep, cid, dataDir, role, cn, requireCAPin, keys)
}

func printOutcome(verb string, r client.ApplyResult) {
	if r.Err != nil {
		fmt.Printf("%s %s: FAILED: %v\n", verb, r.Resource, r.Err)
	} else if pushed, pending, ok := r.Delivery(); ok && len(pending) > 0 {
		// Stored, and not a failure: these nodes are declared but not connected,
		// and get the change when they connect.
		fmt.Printf("%s %s: OK, pending on %d node(s) not connected: %s\n", verb, r.Resource, len(pending), strings.Join(pending, ", "))
	} else if ok && len(pushed) == 0 {
		// A group selector ("*") with no node in it yet: stored, sent nowhere.
		fmt.Printf("%s %s: OK, no declared or connected node is targeted yet\n", verb, r.Resource)
	} else {
		fmt.Printf("%s %s: OK\n", verb, r.Resource)
	}
	if s := r.SecretStatus(); s != "" {
		// kept: the entry left it empty and the stored one stays; none: nothing is stored.
		fmt.Printf("  secrets: %s\n", s)
	}
	for _, n := range r.Warnings() {
		fmt.Printf("  warning: %s\n", n)
	}
	for _, n := range r.CapacityNotes() {
		fmt.Printf("  capacity: %s\n", n)
	}
	if n := r.DeleteNote(); n != "" {
		fmt.Printf("  %s\n", n)
	}
	if out := r.OutsideContainers(); len(out) > 0 {
		fmt.Printf("  allowed by no image policy, but left running: %s\n", strings.Join(out, ", "))
	}
}
