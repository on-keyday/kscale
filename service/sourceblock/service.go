package sourceblock

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service composes the generated store with apply-time validation and the Diff
// action. The control plane registers it in place of the bare store; the inner
// *Handlers is used directly by the reconcile loop, persistence and
// ConfirmPush.
type Service struct {
	*Handlers
	// Protected is what no block may cut off: --source-block-protect (the router, the
	// administrators' addresses, the out-of-band path) and the l4_routes' allow_sources.
	Protected ProtectedFunc
	// FromNodes are the blocks the popcache nodes asked for; nil = none.
	FromNodes *Verdicts
	// PushError reports the last SetSourceBlocks push failures (reconcile status).
	PushError func() error
	Logger    *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	// applyMu makes check-then-store one step: two applies validated against
	// the same set could otherwise both pass and store an overlapping pair (or
	// one past MaxBlocks).
	applyMu sync.Mutex
}

var _ pb.SourceBlockServiceServer = (*Service)(nil)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Apply refuses a block that is malformed, too wide, overlaps a non-global range or
// another block, cuts off something protected, or would exceed MaxBlocks; otherwise it
// stores it with the prefix in canonical form and the expiry as an RFC 3339
// time. Re-applying a prefix replaces its expiry and reason. With no
// --source-block-protect, apply_warnings says what the block may cut off.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceSourceBlockActionApplyArgsDTO) (*pbaccess.ResourceSourceBlockActionApplyResponseDTO, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	now := s.now()
	p, err := ParsePrefix(req.Prefix)
	if err != nil {
		return nil, fmt.Errorf("source_block: %w", err)
	}
	protected := s.Protected.Now()
	if err := CheckPrefix(p, protected); err != nil {
		return nil, fmt.Errorf("source_block: %w", err)
	}
	expires, err := ParseExpiry(req.ExpiresAt, now)
	if err != nil {
		return nil, fmt.Errorf("source_block %s: %w", p, err)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, fmt.Errorf("source_block %s: reason is required", p)
	}
	if len(reason) > MaxReasonLen {
		return nil, fmt.Errorf("source_block %s: reason is longer than %d bytes", p, MaxReasonLen)
	}
	// The set it joins: the live blocks other than this prefix. Expired ones
	// are on their way out (the reconcile deletes them) and are not pushed, so
	// they do not count against the limit or for overlap.
	live, _ := Live(s.Handlers.Desired(), now)
	next := []Block{{Prefix: p, Expires: expires}}
	for _, b := range live {
		if b.Prefix != p {
			next = append(next, b)
		}
	}
	if err := ValidateSet(next); err != nil {
		return nil, err
	}
	stored := *req
	stored.Prefix = p.String()
	stored.ExpiresAt = expires.Format(time.RFC3339)
	stored.Reason = reason
	if stored.Prefix != req.Prefix {
		// The store is keyed by the canonical form: carry a precondition over
		// to it only when the caller named that same entry.
		if req.ExpectRevision != 0 || req.ExpectAbsent {
			return nil, fmt.Errorf("source_block %q: write the prefix as %s to use expect_revision / expect_absent", req.Prefix, p)
		}
	}
	// An expired entry of the same prefix may still be stored: replace it.
	resp, err := s.Handlers.Apply(ctx, &stored)
	if resp == nil {
		return resp, err
	}
	resp.ApplyWarnings = protected.warnings(p)
	if err != nil {
		// Stored, and in force where the push did not fail. A client drops the response of
		// a failed apply, and with it the warnings.
		for _, w := range resp.ApplyWarnings {
			err = fmt.Errorf("%w; %s", err, w)
		}
	}
	return resp, err
}

// Get and Delete take the prefix in any spelling ParsePrefix reads (a bare
// address, an unmasked CIDR): the store is keyed by the canonical form.
func (s *Service) Get(ctx context.Context, req *pbaccess.ResourceSourceBlockActionGetArgsDTO) (*pbaccess.ResourceSourceBlockActionGetResponseDTO, error) {
	r := *req
	if p, err := ParsePrefix(req.Prefix); err == nil {
		r.Prefix = p.String()
	}
	return s.Handlers.Get(ctx, &r)
}

func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceSourceBlockActionDeleteArgsDTO) (*pbaccess.ResourceSourceBlockActionDeleteResponseDTO, error) {
	r := *req
	if p, err := ParsePrefix(req.Prefix); err == nil {
		r.Prefix = p.String()
	}
	resp, err := s.Handlers.Delete(ctx, &r)
	if err != nil {
		return resp, err
	}
	// "Let this address through" also when what blocks it is a verdict.
	if p, err := ParsePrefix(r.Prefix); err == nil {
		s.FromNodes.Release(p, s.now())
	}
	return resp, nil
}

// Verdicts lists the addresses blocked on a popcache wasm verdict, and the
// verdicts that are not applied and why.
func (s *Service) Verdicts(context.Context, *pbaccess.ResourceSourceBlockActionVerdictsArgsDTO) (*pbaccess.ResourceSourceBlockActionVerdictsResponseDTO, error) {
	now := s.now()
	declared, _ := Pushable(s.Handlers.Desired(), now, s.Protected.Now().Ranges)
	entries, refused := s.FromNodes.describe(s.FromNodes.AddTo(declared, now), now)
	return &pbaccess.ResourceSourceBlockActionVerdictsResponseDTO{Entries: entries, Refused: refused}, nil
}

// Diff reports what keeps the declared blocks from being exactly what the l4lbs
// drop, one line per problem:
//
//	<prefix>: expired at <time>, not yet removed   (the l4lbs no longer drop it; deleted within seconds)
//	<prefix>: not pushed: <why>                     (unreadable, overlaps a protected range or another block, or past MaxBlocks)
//	<prefix>: in force: <prefix>: covers <source>, which l4_route <name> admits   (admitted after the block was declared)
//	l4lb push: <error>                              (the last SetSourceBlocks push failed)
//
// Empty means every stored block is live and pushed, and the l4lbs took the
// set. Read-only.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceSourceBlockActionDiffArgsDTO) (*pbaccess.ResourceSourceBlockActionDiffResponseDTO, error) {
	now := s.now()
	var entries []string
	for _, it := range s.Handlers.Desired() {
		if b, err := Read(it); err == nil && !b.Expires.After(now) {
			entries = append(entries, fmt.Sprintf("%s: expired at %s, not yet removed", it.Prefix, it.ExpiresAt))
		}
	}
	protected := s.Protected.Now()
	push, skipped := Pushable(s.Handlers.Desired(), now, protected.Ranges)
	for _, b := range push {
		if err := protected.checkAdmitted(b.Prefix); err != nil {
			entries = append(entries, fmt.Sprintf("%s: in force: %v", b.Prefix, err))
		}
	}
	for _, why := range skipped {
		entries = append(entries, why)
	}
	sort.Strings(entries)
	if s.PushError != nil {
		if err := s.PushError(); err != nil {
			entries = append(entries, fmt.Sprintf("l4lb push: %v", err))
		}
	}
	return &pbaccess.ResourceSourceBlockActionDiffResponseDTO{Entries: entries}, nil
}

// RemoveExpired deletes the stored blocks that have expired at now, each only
// if it is still the version that expired (a concurrent re-apply wins). It
// returns the prefixes it removed. An unreadable entry (Diff shows it as not
// pushed) is left for an administrator to delete.
func RemoveExpired(ctx context.Context, h *Handlers, now time.Time) []string {
	var removed []string
	for _, it := range h.Desired() {
		b, err := Read(it)
		if err != nil || b.Expires.After(now) {
			continue
		}
		if _, err := h.Delete(ctx, &pbaccess.ResourceSourceBlockActionDeleteArgsDTO{Prefix: it.Prefix, ExpectRevision: it.Revision}); err == nil {
			removed = append(removed, it.Prefix)
		}
	}
	sort.Strings(removed)
	return removed
}
