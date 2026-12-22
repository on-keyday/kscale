package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

// Site is one declared host name (resource edge_site) with a certificate of its
// own. The paths are relative to Config.FileDir.
type Site struct {
	Hostname string
	CertPath string
	KeyPath  string
}

// siteCerts holds the certificates of the declared sites, by lower-case host
// name. A TLS handshake reads the current map; a change replaces it whole.
type siteCerts struct {
	mu  sync.Mutex // serializes the writers
	cur atomic.Pointer[map[string]siteCert]
}

type siteCert struct {
	Site
	cert *tls.Certificate // nil: none has loaded yet
}

func (c *siteCerts) load() map[string]siteCert {
	if m := c.cur.Load(); m != nil {
		return *m
	}
	return nil
}

// hasDefaultCertPath reports whether the default certificate is configured,
// without which startServer opens no HTTPS or HTTP/3 listener.
func (s *Server) hasDefaultCertPath() bool {
	return s.serverCertFilePath.Load().(string) != "" && s.serverKeyFilePath.Load().(string) != ""
}

// SetSites makes sites the whole set of declared sites, live, re-reading their
// files, and returns by host name why a site is not served with its certificate. A failure stays with its own site:
// that one keeps the certificate it had (a renewal whose files are half
// delivered), or is answered with the default one if it had none.
func (s *Server) SetSites(sites []Site) map[string]error {
	s.sites.mu.Lock()
	defer s.sites.mu.Unlock()
	prev := s.sites.load()
	next := make(map[string]siteCert, len(sites))
	failed := map[string]error{}
	for _, site := range sites {
		site.Hostname = strings.ToLower(site.Hostname)
		sc, err := s.loadSite(site, prev[site.Hostname].cert)
		if err == nil && !s.hasDefaultCertPath() {
			err = errors.New("HTTPS is not served: popcache_config sets no default certificate (cert_path, key_path)")
		}
		if err != nil {
			failed[site.Hostname] = err
		}
		next[site.Hostname] = sc
	}
	s.sites.cur.Store(&next)
	return failed
}

// reloadSites re-reads the certificates of the sites that use fileName ("" =
// all sites).
func (s *Server) reloadSites(fileName string) error {
	s.sites.mu.Lock()
	defer s.sites.mu.Unlock()
	prev := s.sites.load()
	next := make(map[string]siteCert, len(prev))
	var errs []error
	for name, sc := range prev {
		if fileName == "" || fileName == sc.CertPath || fileName == sc.KeyPath {
			var err error
			if sc, err = s.loadSite(sc.Site, sc.cert); err != nil {
				errs = append(errs, fmt.Errorf("site %s: %w", name, err))
			}
		}
		next[name] = sc
	}
	s.sites.cur.Store(&next)
	return errors.Join(errs...)
}

// loadSite reads site's certificate, which must be valid for its host name. On
// an error the site is returned with prev.
func (s *Server) loadSite(site Site, prev *tls.Certificate) (siteCert, error) {
	cert, err := s.loadKeyPair(site.CertPath, site.KeyPath)
	if err == nil {
		err = cert.Leaf.VerifyHostname(site.Hostname)
	}
	if err != nil {
		s.logger.Warn("Site certificate not loaded", "site", site.Hostname, "keeps_previous", prev != nil, "error", err)
		return siteCert{Site: site, cert: prev}, err
	}
	return siteCert{Site: site, cert: cert}, nil
}

// certificateFor picks the certificate for a TLS server name (SNI): the
// declared site's, otherwise the default one. A client that sends no name, or
// one nobody declared, is answered and not refused: the edge serves and records
// such requests.
func (s *Server) certificateFor(serverName string) (*tls.Certificate, error) {
	if cert := s.sites.load()[strings.ToLower(serverName)].cert; cert != nil {
		return cert, nil
	}
	if cert := s.storedCert.Load(); cert != nil {
		return cert, nil
	}
	return nil, errors.New("no TLS certificate available")
}
