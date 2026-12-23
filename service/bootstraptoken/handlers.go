// Package bootstraptoken holds the hand-written business behind
// BootstrapTokenService. issue mints a token and returns the secret (base64), once.
// list and get show the tokens by their public id, without the secret, and what became
// of them. revoke makes one unusable. The CA keeps the records (ca/bootstrap_token.go).
// Kept separate from the generated gate (service.BootstrapTokenGated).
package bootstraptoken

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/on-keyday/kscale/ca"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type Handlers struct {
	pb.UnimplementedBootstrapTokenServiceServer
	Generate    func(duration time.Duration, app, commonNameSuffix string, certExp time.Duration) ([]byte, error) // ca.GenerateBootstrapToken
	Tokens      func() []ca.BootstrapTokenInfo                                                                    // ca.ListBootstrapTokens
	Token       func(id string) (ca.BootstrapTokenInfo, bool)                                                     // ca.BootstrapToken
	RevokeToken func(id string) (ca.BootstrapTokenInfo, error)                                                    // ca.RevokeBootstrapToken
	Domain      string                                                                                            // CA root domain, e.g. "kscale.local"
	// CAPin returns the root CA's current pin (ca.CAPin), returned with every
	// token so that the operator hands both to the enrolling node. Nil: no pin.
	CAPin func() string
}

var _ pb.BootstrapTokenServiceServer = (*Handlers)(nil)

func (h *Handlers) Issue(ctx context.Context, req *pbaccess.ResourceBootstrapTokenActionIssueArgsDTO) (*pbaccess.ResourceBootstrapTokenActionIssueResponseDTO, error) {
	// After the domain-last unification req.Domain is already the DNS / authority full_name
	// form (e.g. "popcache.dp.system.kscale.local", "manager.ca.admin.kscale.local") — the
	// same order as the cert CN an agent presents ("s1.popcache.dp.system.kscale.local").
	// The CA's bootstrap handshake requires the token's commonNameSuffix to be a suffix of
	// that CN, so we just prepend a dot to anchor it at a label boundary (no reverse /
	// re-append needed anymore — that was for the old domain-first req.Domain).
	suffix := "." + req.Domain
	tok, err := h.Generate(req.Duration, req.AppName, suffix, req.ExpiresPeriod)
	if err != nil {
		return nil, err
	}
	resp := &pbaccess.ResourceBootstrapTokenActionIssueResponseDTO{Token: base64.StdEncoding.EncodeToString(tok), Id: ca.BootstrapTokenID(tok)}
	if h.CAPin != nil {
		resp.CaPin = h.CAPin()
	}
	return resp, nil
}

func optionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func toObject(t ca.BootstrapTokenInfo) *pbaccess.ResourceBootstrapTokenActionGetResponseDTO {
	return &pbaccess.ResourceBootstrapTokenActionGetResponseDTO{
		Id:               t.ID,
		State:            string(t.State),
		AppName:          t.App,
		CommonNameSuffix: t.CommonNameSuffix,
		IssuedAt:         t.IssuedAt,
		ExpiresAt:        t.ExpiresAt,
		UsedBy:           t.UsedBy,
		UsedAt:           optionalTime(t.UsedAt),
		UsedFrom:         t.UsedFrom,
		Certificates:     uint32(t.Certificates),
		ConfirmedAt:      optionalTime(t.ConfirmedAt),
		RevokedAt:        optionalTime(t.RevokedAt),
		FailedAttempts:   t.FailedAttempts,
		LastFailure:      t.LastFailure,
		LastFailureAt:    optionalTime(t.LastFailureAt),
	}
}

func (h *Handlers) List(ctx context.Context, _ *pbaccess.ResourceBootstrapTokenActionListArgsDTO) (*pbaccess.ResourceBootstrapTokenActionListResponseDTO, error) {
	resp := &pbaccess.ResourceBootstrapTokenActionListResponseDTO{}
	for _, t := range h.Tokens() {
		resp.Items = append(resp.Items, toObject(t))
	}
	return resp, nil
}

func (h *Handlers) Get(ctx context.Context, req *pbaccess.ResourceBootstrapTokenActionGetArgsDTO) (*pbaccess.ResourceBootstrapTokenActionGetResponseDTO, error) {
	if !ca.IsBootstrapTokenID(req.Id) {
		return nil, errNotAnID
	}
	t, ok := h.Token(req.Id)
	if !ok {
		return nil, fmt.Errorf("no bootstrap token with id %q", req.Id)
	}
	return toObject(t), nil
}

// errNotAnID does not repeat what was given: it may be the token, and errors are logged.
var errNotAnID = errors.New("not a bootstrap token id (16 hex digits); only revoke also takes the token itself, as --token")

// revokeID is the id of the token req asks to revoke.
func revokeID(req *pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO) (string, error) {
	if (req.Id == "") == (req.Token == "") {
		return "", errors.New("give either the token's id or the token")
	}
	if req.Id != "" {
		if !ca.IsBootstrapTokenID(req.Id) {
			return "", errNotAnID
		}
		return req.Id, nil
	}
	tok, err := base64.StdEncoding.DecodeString(req.Token)
	if err != nil {
		return "", fmt.Errorf("invalid token encoding: %w", err)
	}
	return ca.BootstrapTokenID(tok), nil
}

// RevokeAuditKey is the key of a revoke's change record: the token's id, also when the
// request has the token, and "" for a request that Revoke refuses because it does not name one
// token. It runs before the caller is authorized.
func RevokeAuditKey(req *pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO) string {
	id, _ := revokeID(req)
	return id
}

func (h *Handlers) Revoke(ctx context.Context, req *pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO) (*pbaccess.ResourceBootstrapTokenActionRevokeResponseDTO, error) {
	id, err := revokeID(req)
	if err != nil {
		return nil, err
	}
	t, err := h.RevokeToken(id)
	if err != nil {
		return nil, err
	}
	return &pbaccess.ResourceBootstrapTokenActionRevokeResponseDTO{Token: req.Token, Id: id, UsedBy: t.UsedBy}, nil
}
