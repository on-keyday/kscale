package nodewatch

// The attack catalog (notes/ai/2026_12_03_edge_catalog.md) as model tools: the
// edge pass reads the targets still to annotate and writes its hypothesis on
// them; chat can list the catalog. The matcher columns are not writable here.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/on-keyday/kscale/edgecat"
)

// escapeBytes renders attacker bytes the way Postgres' encode(..., 'escape')
// does (what the dashboards and the request log tools show): NUL and bytes with
// the high bit as \ooo, backslash doubled, the rest as is.
func escapeBytes(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '\\':
			sb.WriteString(`\\`)
		case c == 0 || c >= 0x80:
			fmt.Fprintf(&sb, `\%03o`, c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

const maxExpected = 2000

func targetView(t edgecat.Target) map[string]any {
	v := map[string]any{
		"id": t.ID, "kind": t.Kind, "hits": t.Hits, "sources": t.Sources,
		"first_seen": t.FirstSeen.Format(time.RFC3339), "last_seen": t.LastSeen.Format(time.RFC3339),
		"protocol": t.Protocol, "status": t.Status,
	}
	if t.Kind == "http" {
		v["request"] = t.Method + " " + t.Path
	} else {
		v["layer"], v["head"] = t.Layer, escapeBytes(t.Head)
	}
	if t.RefSource != "" {
		v["reference"] = t.RefSource
		v["reference_ids"] = t.RefIDs
		v["expected"] = clip(string(t.Expected), maxExpected)
	}
	if t.Hypothesis != "" {
		v["hypothesis"] = t.Hypothesis
	}
	return v
}

// EdgeCatalogTools are the edge pass's tools over s; model names the annotator.
func EdgeCatalogTools(s *edgecat.Store, model string) []Tool {
	return []Tool{
		&reqlogTool{name: "edge_targets_pending", schema: props(map[string]any{
			"limit": map[string]any{"type": "integer", "description": "at most this many targets (default 20)"},
		}), desc: "Attack catalog: the targets not annotated yet — what attackers sent (an HTTP request, or the first line of a non-HTTP probe, escaped), how often and from how many sources, which reference matched (nuclei template / Recog fingerprints, with what a hit looks like) and the networks it came from.",
			run: func(ctx context.Context, args map[string]any) (map[string]any, error) {
				ts, err := s.Pending(ctx, clampInt(intArg(args, "limit"), 20, 1, 100))
				if err != nil {
					return nil, err
				}
				views := make([]map[string]any, len(ts))
				for i, t := range ts {
					views[i] = targetView(t)
					if orgs, err := s.SampleOrgs(ctx, t.SampleIDs); err == nil && len(orgs) > 0 {
						views[i]["networks"] = orgs
					}
				}
				return map[string]any{"targets": views}, nil
			}},
		&reqlogTool{name: "annotate_target", schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":         map[string]any{"type": "string", "description": "the target's id from edge_targets_pending"},
				"protocol":   map[string]any{"type": "string", "description": "only if the target has none: the protocol the bytes speak (ssh, rtsp, smb, ...)"},
				"hypothesis": map[string]any{"type": "string", "description": "1-3 sentences: what the attacker looks for (product, vulnerability) and what answer it expects; say when it is a guess without a reference"},
			},
			"required": []string{"id", "hypothesis"},
		}, desc: "Attack catalog: write your hypothesis on one target. It cannot change which requests the target matches.",
			run: func(ctx context.Context, args map[string]any) (map[string]any, error) {
				id, hyp := strArg(args, "id"), strings.TrimSpace(strArg(args, "hypothesis"))
				if id == "" || hyp == "" {
					return nil, &RetryableError{Msg: "id and hypothesis are required"}
				}
				err := s.Annotate(ctx, id, strArg(args, "protocol"), clip(hyp, 1000), model)
				if errors.Is(err, edgecat.ErrNoTarget) {
					return nil, &RetryableError{Msg: "no target " + id + ": use an id from edge_targets_pending"}
				}
				if err != nil {
					return nil, err
				}
				return map[string]any{"annotated": id}, nil
			}},
	}
}

// EdgeCatalogReadTools let chat read the catalog.
func EdgeCatalogReadTools(s *edgecat.Store) []Tool {
	return []Tool{&reqlogTool{name: "edge_targets", schema: props(map[string]any{
		"limit": map[string]any{"type": "integer", "description": "at most this many targets, most recently seen first (default 30)"},
	}), desc: "Attack catalog: what attackers have been looking for, one row per target (HTTP request or non-HTTP probe), with counts, the matched reference (nuclei / Recog) and the annotation.",
		run: func(ctx context.Context, args map[string]any) (map[string]any, error) {
			ts, err := s.List(ctx, clampInt(intArg(args, "limit"), 30, 1, 200))
			if err != nil {
				return nil, err
			}
			views := make([]map[string]any, len(ts))
			for i, t := range ts {
				views[i] = targetView(t)
			}
			return map[string]any{"targets": views}, nil
		}}}
}
