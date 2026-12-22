package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// runCheckObject is --check-object: 0 when this binary can drive the object(s), 1
// when it cannot. A binary without the flag exits 2 (package flag's usage error), so
// a caller can tell "too old to ask" from "no".
func runCheckObject(out, errOut io.Writer, lbPath, cryptoPath string) int {
	objects, err := checkObjects(lbPath, cryptoPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	for _, o := range objects {
		fmt.Fprintf(out, "ok %s sha256:%s\n", o.Name, o.Sum())
	}
	return 0
}

func checkObjects(lbPath, cryptoPath string) ([]l4lbdrv.Object, error) {
	if lbPath == l4lbdrv.EmbeddedName {
		if cryptoPath != "" {
			return nil, errors.New("--check-object embedded checks the embedded pair: no --crypto-bin")
		}
		p, err := l4lbdrv.EmbeddedObjects()
		if err != nil {
			return nil, err
		}
		return []l4lbdrv.Object{p.LB, p.Crypto}, p.Check()
	}
	lb, err := l4lbdrv.ReadObject(lbPath)
	if err != nil {
		return nil, err
	}
	objects, err := []l4lbdrv.Object{lb}, lb.CheckBalancer()
	if cryptoPath != "" {
		crypto, cerr := l4lbdrv.ReadObject(cryptoPath)
		if cerr == nil {
			objects, cerr = append(objects, crypto), crypto.CheckCrypto()
		}
		err = errors.Join(err, cerr)
	}
	return objects, err
}
