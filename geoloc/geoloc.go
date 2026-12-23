// Package geoloc reads the geoip databases (MaxMind DB format) popcache looks
// source addresses up in. It does not obtain them: docs/geoloc.md.
package geoloc

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/oschwald/geoip2-golang/v2"
	"github.com/oschwald/maxminddb-golang/v2"
)

// Location is what the databases say about an address. A field is nil when its
// database gave no answer.
type Location struct {
	ASN  *geoip2.ASN
	City *geoip2.City
}

// Digest identifies a database's content.
type Digest [sha256.Size]byte

// Database is one opened database whose records are of type T. It lives in
// memory only and needs no Close: a lookup still running on a database that was
// replaced keeps it alive, and the garbage collector takes it afterwards.
type Database[T any] struct {
	reader *geoip2.Reader
	lookup func(*geoip2.Reader, netip.Addr) (*T, error)
	digest Digest
}

// OpenASN opens an ASN database, OpenCity a City one. Both read the whole
// database first and refuse one with a record a lookup could not decode, so a
// damaged file is found here and not by requests. data must not change afterwards.
func OpenASN(data []byte) (*Database[geoip2.ASN], error) {
	return open(data, (*geoip2.Reader).ASN)
}

func OpenCity(data []byte) (*Database[geoip2.City], error) {
	return open(data, (*geoip2.Reader).City)
}

func open[T any](data []byte, lookup func(*geoip2.Reader, netip.Addr) (*T, error)) (db *Database[T], err error) {
	// The file comes from outside: a panic it causes in the parser becomes an error.
	// (Not running out of memory: a record can declare a huge array.)
	defer func() {
		if r := recover(); r != nil {
			db, err = nil, fmt.Errorf("reading the database panicked: %v", r)
		}
	}()
	reader, err := geoip2.OpenBytes(data)
	if err != nil {
		return nil, err
	}
	// Refuses a database of another type (a City file under the ASN file's name).
	if _, err := lookup(reader, netip.IPv4Unspecified()); err != nil {
		return nil, err
	}
	if err := checkRecords[T](data); err != nil {
		return nil, err
	}
	return &Database[T]{reader: reader, lookup: lookup, digest: sha256.Sum256(data)}, nil
}

// checkRecords decodes every record the search tree leads to, each one once
// (many networks share a record). maxminddb's Verify is not used: it is documented
// to refuse some databases that lookups can read.
//
// The walk follows paths, not nodes, so a small file whose nodes share subtrees could
// keep it busy forever. It is therefore bounded, and it asks for every leaf, also
// the empty and aliased ones, because the walk would pass over those without
// returning here. A tree of n nodes has n+1 leaves; the usual three aliases of the
// IPv4 subtree make that at most four times as many.
func checkRecords[T any](data []byte) error {
	r, err := maxminddb.OpenBytes(data)
	if err != nil {
		return err
	}
	seen := map[uintptr]struct{}{}
	leaves, maxLeaves := uint(0), 8*(r.Metadata.NodeCount+1)
	for res := range r.Networks(maxminddb.IncludeAliasedNetworks(), maxminddb.IncludeNetworksWithoutData()) {
		if leaves++; leaves > maxLeaves {
			return fmt.Errorf("search tree: more than %d networks in %d nodes", maxLeaves, r.Metadata.NodeCount)
		}
		if err := res.Err(); err != nil {
			return fmt.Errorf("search tree: %w", err)
		}
		if !res.Found() {
			continue
		}
		if _, ok := seen[res.Offset()]; ok {
			continue
		}
		seen[res.Offset()] = struct{}{}
		var rec T
		if err := res.Decode(&rec); err != nil {
			return fmt.Errorf("record of %s: %w", res.Prefix(), err)
		}
	}
	if len(seen) == 0 {
		return errors.New("the database has no records")
	}
	return nil
}

// Lookup returns the record of ip, an empty one if the database has none.
func (d *Database[T]) Lookup(ip netip.Addr) (*T, error) { return d.lookup(d.reader, ip) }

// Digest is the SHA-256 of the file the database was opened from.
func (d *Database[T]) Digest() Digest { return d.digest }

// BuildTime is when the publisher built the database.
func (d *Database[T]) BuildTime() time.Time { return d.reader.Metadata().BuildTime() }
