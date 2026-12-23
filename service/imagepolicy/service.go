// Package imagepolicy is the image_policy resource: which images containers may be
// declared with. The control plane alone uses it. container apply asks Check before it
// stores a declaration, so no node gets one that is refused.
//
// The rules are about names and digests. A name says where an image is pulled from, not
// who built it: a registry that is taken over can serve something else under an allowed
// name. Only a rule with a digest rules that out, as the runtime checks what it pulled
// against it (docs/image-policy.md).
package imagepolicy

import (
	"context"
	_ "crypto/sha256" // the digest library knows an algorithm only if it is linked in
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/distribution/reference"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service composes the generated store with apply-time validation. The control plane
// registers it in place of the bare store; the inner *Handlers is persisted.
type Service struct {
	*Handlers
	// Containers returns the declared containers, for apply's outside. nil = none.
	Containers func() []*pbaccess.ResourceContainerActionGetResponseDTO
}

var _ pb.ImagePolicyServiceServer = (*Service)(nil)

// Apply refuses an entry that allows nothing, and a rule that is not in the form
// parseRule wants. It answers with the declared containers that no policy allows now;
// nothing happens to those.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceImagePolicyActionApplyArgsDTO) (*pbaccess.ResourceImagePolicyActionApplyResponseDTO, error) {
	if req.Name == "" {
		return nil, errors.New("image_policy: name is empty")
	}
	if len(req.Allow) == 0 {
		return nil, fmt.Errorf("image_policy %q: allow is empty (to allow every image again, delete all image policies)", req.Name)
	}
	for _, a := range req.Allow {
		if _, err := parseRule(a); err != nil {
			return nil, fmt.Errorf("image_policy %q: allow %q: %w", req.Name, a, err)
		}
	}
	resp, err := s.Handlers.Apply(ctx, req)
	if err != nil || s.Containers == nil {
		return resp, err
	}
	for _, c := range s.Containers() {
		if s.Check(c.Image) != nil {
			resp.Outside = append(resp.Outside, c.Name)
		}
	}
	slices.Sort(resp.Outside)
	return resp, nil
}

// Delete says in note when no policy is left: the limit is gone then, which the name of
// the deleted one does not tell.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceImagePolicyActionDeleteArgsDTO) (*pbaccess.ResourceImagePolicyActionDeleteResponseDTO, error) {
	resp, err := s.Handlers.Delete(ctx, req)
	if err == nil && len(s.policies()) == 0 {
		resp.Note = "no image_policy is left: containers may be declared with every image"
	}
	return resp, err
}

// Check returns why a container may not be declared with image, nil if it may: some
// policy allows it, or there is no policy.
func (h *Handlers) Check(image string) error {
	policies := h.policies()
	if len(policies) == 0 {
		return nil
	}
	ref, err := parseImage(image)
	if err != nil {
		return fmt.Errorf("image %q cannot be checked against the image policies: %w", image, err)
	}
	for _, p := range policies {
		for _, a := range p.Allow {
			// A stored rule that does not parse (written by another version) allows nothing.
			if r, err := parseRule(a); err == nil && r.allows(ref) {
				return nil
			}
		}
	}
	return fmt.Errorf("image %s is not allowed by any image_policy", ref)
}

func (h *Handlers) policies() []*pbaccess.ResourceImagePolicyActionGetResponseDTO {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Collect(maps.Values(h.store)) // apply replaces an entry, it does not change it
}

// imageID matches what containerd may take for the ID of an image that the node has, or
// the beginning of one, when it knows no image by that name: "cafe" as well as
// "sha256:cafe". The name such a reference also is says nothing about what then runs.
var imageID = regexp.MustCompile(`^(sha[0-9]+:)?[0-9a-f]+$`)

// parseImage is image as containerd's CRI plugin reads it, by the same library: with the
// registry, "library/" and "latest" filled in, and without the tag if there is a digest
// too (the digest is what is pulled then).
func parseImage(image string) (reference.Named, error) {
	if imageID.MatchString(image) {
		return nil, errors.New("it can also be the ID of an image on the node; write the name with its registry, such as docker.io/library/<name>")
	}
	return reference.ParseDockerRef(image)
}

// rule is one parsed entry of allow.
type rule struct {
	prefix string // "registry.example/team/": every repository below it; or
	name   string // this repository, and
	digest string // only this content of it ("" = any)
}

// parseRule reads "<repository>", "<repository>@<digest>" or "<prefix>/*", each written in
// full. A short name is refused, not completed: the rule should show which registry it
// means. A tag is refused because it names whatever the registry says at the time of the pull.
func parseRule(s string) (rule, error) {
	if prefix, ok := strings.CutSuffix(s, "/*"); ok {
		// Two more parts: with one, the library fills in "library/" after docker.io.
		probe := prefix + "/x/x"
		if ref, err := reference.ParseNormalizedNamed(probe); err != nil || ref.Name() != probe {
			return rule{}, errors.New(`want a registry, or a registry and the beginning of a repository, before "/*", such as registry.example/team/* or docker.io/library/*`)
		}
		return rule{prefix: prefix + "/"}, nil
	}
	if strings.Contains(s, "*") {
		return rule{}, errors.New(`"*" can only be the last part, after a "/"`)
	}
	ref, err := reference.ParseNormalizedNamed(s)
	if err != nil {
		return rule{}, err
	}
	if _, ok := ref.(reference.Tagged); ok {
		return rule{}, errors.New("a tag cannot be allowed, as the registry can point it at another image; leave it out, or name a digest")
	}
	if ref.String() != s {
		return rule{}, fmt.Errorf("write it in full: %s", ref)
	}
	r := rule{name: ref.Name()}
	if d, ok := ref.(reference.Digested); ok {
		if d.Digest().Algorithm() != "sha256" {
			return rule{}, errors.New("want a sha256 digest")
		}
		r.digest = d.Digest().String()
	}
	return r, nil
}

func (r rule) allows(ref reference.Named) bool {
	if r.prefix != "" {
		return strings.HasPrefix(ref.Name(), r.prefix)
	}
	if r.name != ref.Name() {
		return false
	}
	if r.digest == "" {
		return true
	}
	d, ok := ref.(reference.Digested)
	return ok && d.Digest().String() == r.digest
}
