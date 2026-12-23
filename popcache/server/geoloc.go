package server

import (
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/geoip2-golang/v2"

	"github.com/on-keyday/kscale/geoloc"
	"github.com/on-keyday/kscale/popcache/edge"
)

// The geoip databases' names in the node-local file store. No directory: the
// file plane stores a file under the last element of the name it is sent as.
const (
	geolocASNFile  = "GeoLite2-ASN.mmdb"
	geolocCityFile = "GeoLite2-City.mmdb"
)

// geoLocator is the edge.GeoLocator over the geoip databases in the node's file
// store. Whoever puts them there (node_file, docs/geoloc.md) decides when they
// change. Each database is optional, and lookups answer from those that are loaded.
type geoLocator struct {
	asn  geoDatabase[geoip2.ASN]
	city geoDatabase[geoip2.City]
}

func newGeoLocator(fileDir *os.Root, logger *slog.Logger) *geoLocator {
	g := &geoLocator{
		asn:  geoDatabase[geoip2.ASN]{file: geolocASNFile, open: geoloc.OpenASN, dir: fileDir, logger: logger},
		city: geoDatabase[geoip2.City]{file: geolocCityFile, open: geoloc.OpenCity, dir: fileDir, logger: logger},
	}
	g.asn.reload()
	g.city.reload()
	return g
}

// fileReceived loads the database that arrived in the file store as name, if it is one.
func (g *geoLocator) fileReceived(name string) {
	switch name {
	case geolocASNFile:
		g.asn.reload()
	case geolocCityFile:
		g.city.reload()
	}
}

// Lookup returns nil without an error when no loaded database knows the address,
// and an error only when none of the loaded ones could be read.
func (g *geoLocator) Lookup(ip netip.Addr) (*edge.GeoInfo, error) {
	var loc geoloc.Location
	var errs []error
	if db := g.asn.current.Load(); db != nil {
		rec, err := db.Lookup(ip)
		if err != nil {
			errs = append(errs, err)
		} else {
			loc.ASN = rec
		}
	}
	if db := g.city.current.Load(); db != nil {
		rec, err := db.Lookup(ip)
		if err != nil {
			errs = append(errs, err)
		} else {
			loc.City = rec
		}
	}
	if loc.ASN == nil && loc.City == nil {
		return nil, errors.Join(errs...)
	}
	info := geoInfoFrom(&loc)
	if *info == (edge.GeoInfo{}) {
		return nil, nil
	}
	return info, nil
}

// geoDatabase is one database file and what is loaded from it.
type geoDatabase[T any] struct {
	file   string
	open   func([]byte) (*geoloc.Database[T], error)
	dir    *os.Root
	logger *slog.Logger

	mu      sync.Mutex // one reload at a time
	current atomic.Pointer[geoloc.Database[T]]
}

// reload replaces the loaded database with the file's content. Without a file, or
// with one that does not open, the loaded one stays.
func (d *geoDatabase[T]) reload() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dir == nil {
		return
	}
	old := d.current.Load()
	// An older control plane sends every file again on each reconnect.
	if old != nil {
		if digest, err := d.fileDigest(); err == nil && digest == old.Digest() {
			return
		}
	}
	data, err := d.dir.ReadFile(d.file)
	if errors.Is(err, fs.ErrNotExist) && old == nil {
		d.logger.Info("geoloc: no database, lookups go without it", "file", d.file)
		return
	}
	var db *geoloc.Database[T]
	if err == nil {
		db, err = d.open(data)
	}
	if err != nil {
		d.logger.Error("geoloc: the database does not load; keeping the loaded one, if any", "file", d.file, "loaded", old != nil, "error", err)
		return
	}
	d.current.Store(db)
	d.logger.Info("geoloc: database loaded", "file", d.file, "bytes", len(data), "built", db.BuildTime().UTC().Format(time.RFC3339))
}

// fileDigest hashes the file without holding it in memory.
func (d *geoDatabase[T]) fileDigest() (digest geoloc.Digest, err error) {
	f, err := d.dir.Open(d.file)
	if err != nil {
		return digest, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return digest, err
	}
	h.Sum(digest[:0])
	return digest, nil
}

// buildEpoch is when the loaded database was built (Unix seconds), 0 without one.
func (d *geoDatabase[T]) buildEpoch() uint64 {
	db := d.current.Load()
	if db == nil {
		return 0
	}
	return uint64(max(0, db.BuildTime().Unix()))
}

// geoInfoFrom maps a geoloc.Location to the edge.GeoInfo carried over the
// wasm ABI (ASN number/org, country ISO code, English city name).
func geoInfoFrom(loc *geoloc.Location) *edge.GeoInfo {
	info := &edge.GeoInfo{}
	if loc.ASN != nil {
		info.ASN = uint32(loc.ASN.AutonomousSystemNumber)
		info.ASNOrg = loc.ASN.AutonomousSystemOrganization
	}
	if loc.City != nil {
		info.Country = loc.City.Country.ISOCode
		info.City = loc.City.City.Names.English
	}
	return info
}
