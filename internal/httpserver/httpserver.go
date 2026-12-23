// Package httpserver makes the http.Server of kscale's own plain HTTP listeners (the control
// plane's WebSocket transport, metricsgw), which http.ListenAndServe would run without any
// timeout: a client that never finishes its request would hold its connection forever.
package httpserver

import (
	"net/http"
	"time"
)

const (
	readHeaderTimeout = 10 * time.Second
	// idleTimeout outlasts a one-minute scrape interval, so a scraper keeps its connection.
	idleTimeout = 2 * time.Minute
	// maxHeaderBytes is well above a browser's request with cookies; net/http's default is 1 MiB.
	maxHeaderBytes = 32 << 10
)

// New returns a server for handler on addr. A request's header, and then its body if it has
// one, must each arrive within ReadHeaderTimeout. ReadTimeout would cover the body too, but
// for a request without one it would cut off a slow response: net/http cancels a request's
// context when the read deadline passes. The timeouts end when a handler hijacks its
// connection.
func New(addr string, handler http.Handler) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Even when the handler ignores the body, net/http reads it before it answers.
		if r.ContentLength != 0 {
			if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(srv.ReadHeaderTimeout)); err != nil {
				http.Error(w, "cannot limit the time to read the body", http.StatusInternalServerError)
				return
			}
		}
		handler.ServeHTTP(w, r)
	})
	return srv
}
