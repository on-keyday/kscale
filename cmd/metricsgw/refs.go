package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/on-keyday/kscale/edgecat"
)

// The reference data of the attack catalog (notes/ai/2026_12_03_edge_catalog.md),
// as GitHub tarballs of the upstream repositories.
const (
	DefaultNucleiURL = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz" // MIT
	DefaultRecogURL  = "https://github.com/rapid7/recog/archive/refs/heads/main.tar.gz"                      // BSD-2-Clause
)

// refsLoop reloads the catalog's reference tables now and every interval; an
// empty URL leaves that table alone. A failed fetch or load keeps the previous
// table.
func (g *gateway) refsLoop(ctx context.Context, store *edgecat.Store, nucleiURL, recogURL string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if nucleiURL != "" {
			if n, skipped, err := g.reloadNuclei(ctx, store, nucleiURL); err != nil {
				g.logger.Warn("metricsgw: nuclei references not refreshed; the previous ones stay", "url", nucleiURL, "error", err)
			} else {
				g.logger.Info("metricsgw: nuclei references refreshed", "paths", n, "skipped", skipped)
			}
		}
		if recogURL != "" {
			if n, err := g.reloadRecog(ctx, store, recogURL); err != nil {
				g.logger.Warn("metricsgw: Recog references not refreshed; the previous ones stay", "url", recogURL, "error", err)
			} else {
				g.logger.Info("metricsgw: Recog references refreshed", "fingerprints", n)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (g *gateway) reloadNuclei(ctx context.Context, store *edgecat.Store, url string) (int, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	body, err := fetchRefs(ctx, url)
	if err != nil {
		return 0, 0, err
	}
	defer body.Close()
	refs, skipped, err := edgecat.ParseNucleiTarball(body)
	if err != nil {
		return 0, 0, err
	}
	if len(refs) == 0 {
		return 0, skipped, fmt.Errorf("no templates in %s", url)
	}
	return len(refs), skipped, store.ReloadNuclei(ctx, refs)
}

func (g *gateway) reloadRecog(ctx context.Context, store *edgecat.Store, url string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	body, err := fetchRefs(ctx, url)
	if err != nil {
		return 0, err
	}
	defer body.Close()
	refs, err := edgecat.ParseRecogTarball(body)
	if err != nil {
		return 0, err
	}
	if len(refs) == 0 {
		return 0, fmt.Errorf("no fingerprints in %s", url)
	}
	return len(refs), store.ReloadRecog(ctx, refs)
}

// fetchRefs GETs a reference archive (the parsers read the gzip themselves).
func fetchRefs(ctx context.Context, url string) (io.ReadCloser, error) {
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
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}
