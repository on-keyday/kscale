package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"

	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/popcache/cache"
)

// cacheStateHeader tells how the cache answered, next to X-KScale-PoPCache-Hit:
// true: fresh, revalidated (the origin said it is still current),
// stale-while-revalidate or stale-if-error.
const cacheStateHeader = "X-KScale-PoPCache-State"

const (
	// How long the origin may take while there is a stored response to serve in its
	// place. A host that is down does not refuse a connection, it does not answer.
	// One that is only slow gets revalidationTime, in the background.
	impatientDial   = 3 * time.Second
	impatientHeader = 10 * time.Second

	// maxRevalidations is how many background revalidations run at once, and
	// revalidationTime how long one may take, body included.
	maxRevalidations = 64
	revalidationTime = time.Minute
)

func newImpatientOrigin() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: impatientDial, KeepAlive: 30 * time.Second}).DialContext
	t.ResponseHeaderTimeout = impatientHeader
	return t
}

func timedOut(err error) bool {
	var t net.Error
	return errors.As(err, &t) && t.Timeout()
}

// originFailed: the errors of RFC 5861 section 4.
func originFailed(status int) bool {
	switch status {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// rewriteToOrigin makes the request to the origin out of a client's. If stored has
// a validator, it asks whether stored is still current; that is what it reports.
// Without stored the client's own conditions go to the origin.
func (s *Server) rewriteToOrigin(r *httputil.ProxyRequest, originURL *url.URL, stored *cache.Candidate) (conditional bool) {
	r.SetXForwarded()
	r.Out.Header.Set("X-KScale-PoPCache-NodeId", s.NodeID)
	r.SetURL(originURL)
	return stored != nil && stored.SetConditions(r.Out.Header)
}

// answerCondition turns a response from the cache into a 304 if the client's
// condition says that it has the response already.
func answerCondition(r *http.Request, resp *http.Response) {
	if resp.StatusCode != http.StatusOK || !cache.NotModified(r, resp.Header) {
		return
	}
	resp.StatusCode = http.StatusNotModified
	resp.Body, resp.ContentLength = http.NoBody, 0
	for _, name := range []string{"Content-Length", "Content-Type", "Content-Encoding"} {
		resp.Header.Del(name)
	}
}

// revalidations are the background revalidations that are running, by
// cache.Candidate.ID.
type revalidations struct {
	mu      sync.Mutex
	running map[string]struct{}
}

func (v *revalidations) start(id string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.running[id]; ok || len(v.running) >= maxRevalidations {
		return false
	}
	if v.running == nil {
		v.running = make(map[string]struct{})
	}
	v.running[id] = struct{}{}
	return true
}

func (v *revalidations) end(id string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.running, id)
}

// revalidateInBackground asks the origin for r again, with stored's validator, and
// updates the cache, unless that is under way or too many are. r is a GET that no
// module handles: this runs no response phase.
func (s *Server) revalidateInBackground(r *http.Request, originURL *url.URL, key string, stored *cache.Candidate) {
	id := stored.ID()
	if !s.revalidating.start(id) {
		return
	}
	// Nothing of r's context: it ends with the client's request, and its values
	// (request log, body guard) are that request's.
	ctx := context.Background()
	if run := s.runCtx.Load(); run != nil {
		ctx = *run
	}
	ctx, cancel := context.WithTimeout(ctx, revalidationTime)
	req := r.Clone(ctx)
	req.Body, req.ContentLength, req.TransferEncoding = http.NoBody, 0, nil
	for _, name := range []string{
		"Content-Length", "Connection", "Upgrade",
		// The whole response is wanted, whatever this client has of it.
		"Range", "If-Range", "If-Match", "If-Unmodified-Since", "If-None-Match", "If-Modified-Since",
	} {
		req.Header.Del(name)
	}
	failed := func(why any) {
		s.connStat.IncrementCacheBackgroundFailuresTotal()
		s.logger.Error("Background revalidation failed", "key", key, "error", why)
	}
	conditional := false
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			conditional = s.rewriteToOrigin(p, originURL, stored)
		},
		ModifyResponse: func(resp *http.Response) error {
			switch {
			case conditional && resp.StatusCode == http.StatusNotModified:
				stored.Revalidated(req, resp.Header)
				s.connStat.IncrementCacheRevalidatedTotal()
			case originFailed(resp.StatusCode):
				failed(resp.Status)
			default:
				resp.Header.Del(cacheStateHeader)
				if !s.cache.Store(key, req, resp, cache.StoreOptions{}) {
					stored.Superseded(resp.StatusCode, resp.Header)
				} else if _, err := io.Copy(io.Discard, resp.Body); err != nil { // stored at its end
					failed(err)
				}
			}
			resp.Body.Close() // what was not stored is of no use, however long
			resp.Body = http.NoBody
			return nil
		},
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) { failed(err) },
	}
	safe.Go(s.logger, "popcache-revalidate", func() {
		defer s.revalidating.end(id)
		defer cancel()
		proxy.ServeHTTP(&discardResponse{header: make(http.Header)}, req)
	})
}

// discardResponse is the client of a background revalidation.
type discardResponse struct{ header http.Header }

func (w *discardResponse) Header() http.Header         { return w.header }
func (w *discardResponse) WriteHeader(int)             {}
func (w *discardResponse) Write(p []byte) (int, error) { return io.Discard.Write(p) }
