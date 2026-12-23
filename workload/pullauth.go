package workload

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Registry logins (Spec.ImagePullSecret). The workload_secret holds a docker
// config.json, what `docker login` writes and a Kubernetes dockerconfigjson secret
// holds:
//
//	{"auths": {"registry.example": {"auth": "<base64 of user:password>"}}}
//
// The registry is part of the value on purpose. A bare "user:password" would go to
// whatever registry an image names, so a typo in the image would hand it to a
// stranger. The agent takes the entry of the image's registry and no other, and tells
// the runtime which host it is for (AuthConfig.server_address): containerd then does not
// send it to a mirror from the node's own configuration.
//
// A secret that is missing, or has no login for the registry, is an error and not an
// anonymous pull: that would fail with a message about the registry instead of the
// secret, or count against the rate limit the login was meant to lift.
//
// Not covered: an image pulled with a login is then on the node for every container
// there that names it, with or without that login (Kubernetes' KEP-2535).
// Whoever may declare such a container may also name the secret itself.

// dockerHub is the registry of an image that names none, and dockerHubHost the host
// it is served from, which is what the runtime compares server_address with.
const (
	dockerHub     = "docker.io"
	dockerHubHost = "registry-1.docker.io"
)

func validateImagePullSecret(name string) error {
	if name != "" && !secretName.MatchString(name) {
		return fmt.Errorf("image pull secret %q: want the name of a workload_secret, matching %s", name, secretName)
	}
	return nil
}

// imageRegistry is the registry (host, with the port if it names one) that image is
// pulled from, by the rule of docker's reference format: the first part of the name
// is a registry only if it looks like a host.
func imageRegistry(image string) string {
	first, _, ok := strings.Cut(image, "/")
	if !ok || first != "localhost" && !strings.ContainsAny(first, ".:") && strings.ToLower(first) == first {
		return dockerHub
	}
	if r := canonicalRegistry(first); r == dockerHub {
		return r
	}
	return first // as spelled: the runtime compares server_address with it by case
}

// imageRepository is image without its tag and digest.
func imageRepository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndexByte(image, ':'); i > strings.LastIndexByte(image, '/') {
		image = image[:i]
	}
	return image
}

// canonicalRegistry folds the names of Docker Hub into one.
func canonicalRegistry(host string) string {
	host = strings.ToLower(host)
	if host == "index.docker.io" || host == dockerHubHost {
		return dockerHub
	}
	return host
}

// authsKeyRegistry is the registry a key of "auths" is for: a host, or a URL as docker
// login writes it ("https://index.docker.io/v1/"). ok is false for one with any other
// path: that login is for a part of the registry, or not for the registry at all.
func authsKeyRegistry(key string) (registry string, ok bool) {
	if _, rest, found := strings.Cut(key, "://"); found {
		key = rest
	}
	host, path, _ := strings.Cut(key, "/")
	switch strings.TrimSuffix(path, "/") {
	case "", "v1", "v2":
		return canonicalRegistry(host), host != ""
	}
	return "", false
}

type dockerConfig struct {
	Auths map[string]dockerAuth `json:"auths"`
}

type dockerAuth struct {
	Auth          string `json:"auth"` // base64 of user:password
	Username      string `json:"username"`
	Password      string `json:"password"`
	IdentityToken string `json:"identitytoken"`
	RegistryToken string `json:"registrytoken"`
}

// pullAuth is the login spec's image is pulled with, nil if it declares none. Its
// errors are stepErrors and hold nothing of the secret's value.
func pullAuth(spec Spec) (*criapi.AuthConfig, error) {
	name := spec.ImagePullSecret
	if name == "" {
		return nil, nil
	}
	sec, ok := spec.Secrets[name]
	if !ok {
		return nil, failedStep(ReasonSecretMissing, fmt.Errorf("image pull secret: workload_secret %q does not exist", name))
	}
	auth, err := registryLogin(sec.Value, imageRegistry(spec.Image))
	if err != nil {
		return nil, failedStep(ReasonPullSecretInvalid, fmt.Errorf("image pull secret: workload_secret %q: %w", name, err))
	}
	return auth, nil
}

// registryLogin takes registry's login out of a docker config.json.
func registryLogin(config, registry string) (*criapi.AuthConfig, error) {
	var cfg dockerConfig
	// The decoder's own error may quote the value.
	if err := json.Unmarshal([]byte(config), &cfg); err != nil || cfg.Auths == nil {
		return nil, errors.New(`not a docker config.json (want {"auths": {"<registry>": {"auth": "<base64 of user:password>"}}})`)
	}
	err := fmt.Errorf(`no entry for the registry %s in "auths"`, registry)
	for _, key := range slices.Sorted(maps.Keys(cfg.Auths)) { // sorted: the same one every time
		if r, ok := authsKeyRegistry(key); !ok || r != canonicalRegistry(registry) {
			continue
		}
		auth, why := cfg.Auths[key].login()
		if why == nil {
			host := registry
			if host == dockerHub {
				host = dockerHubHost
			}
			// A URL: containerd compares its host, and finds none in a bare name.
			auth.ServerAddress = "https://" + host
			return auth, nil
		}
		err = fmt.Errorf("the entry for the registry %s %w", registry, why)
	}
	return nil, err
}

func (a dockerAuth) login() (*criapi.AuthConfig, error) {
	if a.IdentityToken != "" {
		// Alone: docker keeps a user without a password beside it, which containerd
		// would take instead.
		return &criapi.AuthConfig{IdentityToken: a.IdentityToken}, nil
	}
	user, password := a.Username, a.Password
	if a.Auth != "" {
		b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(a.Auth), "="))
		if err != nil {
			return nil, errors.New(`has an "auth" that is not base64`)
		}
		var ok bool
		if user, password, ok = strings.Cut(string(b), ":"); !ok {
			return nil, errors.New(`has an "auth" that is not user:password in base64`)
		}
		password = strings.TrimRight(password, "\x00") // docker pads with it
	}
	switch {
	case user != "" && password != "":
		return &criapi.AuthConfig{Username: user, Password: password}, nil
	case a.RegistryToken != "":
		return nil, errors.New("has only a registrytoken, which containerd does not support")
	}
	return nil, errors.New("has no user and password (docker login keeps them elsewhere if a credential helper is configured)")
}

// authValues are the forms in which auth may turn up in an error of the runtime, for
// hideValues.
func authValues(auth *criapi.AuthConfig) []string {
	if auth == nil {
		return nil
	}
	out := []string{auth.Username, auth.Password, auth.IdentityToken}
	for _, v := range out {
		out = append(out, url.QueryEscape(v), url.PathEscape(v))
	}
	return append(out, base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Password)))
}
