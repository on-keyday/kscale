package container

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/workload"
)

const (
	logsDefaultBytes = 64 << 10
	// logsTimeout bounds the one node call, so a wedged node fails the request
	// instead of holding it.
	logsTimeout = 10 * time.Second
)

// Logs returns the end of one declared container's stdout / stderr from the
// node that runs it (WorkloadService.ReadContainerLog): the lines oldest first,
// in the CRI log format the runtime wrote them in, which keeps what an
// investigation of a crash loop needs (the time of each line, to tell the runs
// of a recreated container apart, and stdout from stderr). Read-only.
//
// The container must be declared, and exactly one connected workload node
// must match both its declaration and req.Node ("" = any): with several the
// error lists them, and the caller names one.
func (s *Service) Logs(ctx context.Context, req *pbaccess.ResourceContainerActionLogsArgsDTO) (*pbaccess.ResourceContainerActionLogsResponseDTO, error) {
	var selector string
	declared := false
	for _, item := range s.Handlers.Desired() {
		if item.Name == req.Name {
			selector, declared = item.Node, true
			break
		}
	}
	if !declared {
		return nil, fmt.Errorf("container %q is not declared", req.Name)
	}
	var nodes []*peer.Peer
	for _, p := range s.Broker.List("workload") {
		if s.Broker.MatchSpecificity(selector, "workload", p) <= 0 {
			continue
		}
		if req.Node != "" && s.Broker.MatchSpecificity(req.Node, "workload", p) <= 0 {
			continue
		}
		nodes = append(nodes, p)
	}
	switch {
	case len(nodes) == 0 && req.Node != "":
		return nil, fmt.Errorf("container %q (node selector %q): no connected workload node matches both it and %q", req.Name, selector, req.Node)
	case len(nodes) == 0:
		return nil, fmt.Errorf("container %q (node selector %q): no connected workload node matches", req.Name, selector)
	case len(nodes) > 1:
		names := make([]string, 0, len(nodes))
		for _, p := range nodes {
			names = append(names, p.CommonName())
		}
		return nil, fmt.Errorf("container %q runs on %d connected nodes; name one with node: %s", req.Name, len(nodes), strings.Join(names, ", "))
	}
	p := nodes[0]
	maxBytes := req.Bytes
	if maxBytes == 0 {
		maxBytes = logsDefaultBytes
	}
	maxBytes = min(maxBytes, workload.MaxLogTail)
	ctx, cancel := context.WithTimeout(ctx, logsTimeout)
	defer cancel()
	c := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger))
	resp, err := c.ReadContainerLog(ctx, &pb.WorkloadServiceReadContainerLogRequest{Name: req.Name, MaxBytes: maxBytes})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.CommonName(), err)
	}
	entries := logLines(resp.Data)
	note := fmt.Sprintf("%s: %d line(s), %d bytes, oldest first", p.CommonName(), len(entries), len(resp.Data))
	if resp.More {
		note += fmt.Sprintf("; older output exists and is not shown (bytes=%d, at most %d)", maxBytes, workload.MaxLogTail)
	} else {
		note += "; this is all the node keeps"
	}
	return &pbaccess.ResourceContainerActionLogsResponseDTO{Note: note, Entries: entries}, nil
}

// logLines splits a log into its lines and makes each safe to print: the
// content is whatever the container wrote, so a byte that is not printable
// text (an escape sequence that would drive the reader's terminal, invalid
// UTF-8) is shown as \xNN. Tabs stay.
func logLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for i, l := range lines {
		lines[i] = printable(l)
	}
	return lines
}

func printable(s string) string {
	clean := true
	for _, r := range s {
		if r == utf8.RuneError || (r != '\t' && !unicode.IsPrint(r)) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size <= 1) || (r != '\t' && !unicode.IsPrint(r)) {
			for _, b := range []byte(s[i : i+size]) {
				sb.WriteString(`\x` + strconv.FormatUint(uint64(b)>>4, 16) + strconv.FormatUint(uint64(b)&0xf, 16))
			}
		} else {
			sb.WriteString(s[i : i+size])
		}
		i += size
	}
	return sb.String()
}
