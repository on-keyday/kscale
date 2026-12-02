package main

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/on-keyday/kscale/popcache/reqlog"
)

// DefaultASNURL is iptoasn.com's combined IPv4+IPv6 table (public domain,
// refreshed hourly upstream).
const DefaultASNURL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"

// asnLoop reloads the request log database's ASN table now and every interval.
// A failed fetch or load leaves the previous table in place.
func (g *gateway) asnLoop(ctx context.Context, ins *reqlog.PgInserter, url string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if n, err := g.reloadASN(ctx, ins, url); err != nil {
			g.logger.Warn("metricsgw: ASN table not refreshed; the previous one stays", "url", url, "error", err)
		} else {
			g.logger.Info("metricsgw: ASN table refreshed", "ranges", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (g *gateway) reloadASN(ctx context.Context, ins *reqlog.PgInserter, url string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	rc, err := fetchASN(ctx, url)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	return ins.ReloadASN(ctx, rc)
}

// fetchASN GETs a gzipped TSV and returns it decompressed.
func fetchASN(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kscale-metricsgw")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{zr, resp.Body}, nil
}
