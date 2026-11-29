// quicecho is the e2e QUIC echo (phase10): a server that returns every stream's
// bytes, and a client that sends N random bytes and checks they come back.
//
//	quicecho -listen :4433
//	quicecho -dial 192.0.2.10:4433 -bytes 65536   # prints "quic-ok" and exits 0
//
// The server's certificate is self-signed and the client does not verify it: the
// test is about the datapath, not about TLS.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

const alpn = "kscale-e2e"

func main() {
	listen := flag.String("listen", "", "serve on this UDP address")
	dial := flag.String("dial", "", "connect to this address and run one echo")
	n := flag.Int("bytes", 65536, "bytes to send with -dial")
	timeout := flag.Duration("timeout", 10*time.Second, "overall deadline for -dial")
	flag.Parse()
	switch {
	case *listen != "":
		if err := serve(*listen); err != nil {
			log.Fatal(err)
		}
	case *dial != "":
		if err := echo(*dial, *n, *timeout); err != nil {
			fmt.Fprintln(os.Stderr, "quic-fail:", err)
			os.Exit(1)
		}
		fmt.Println("quic-ok")
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func serve(addr string) error {
	cert, err := selfSigned()
	if err != nil {
		return err
	}
	ln, err := quic.ListenAddr(addr, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}, nil)
	if err != nil {
		return err
	}
	log.Printf("quicecho: listening on %s", addr)
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		go func() {
			for {
				st, err := conn.AcceptStream(conn.Context())
				if err != nil {
					return
				}
				go func() {
					n, err := io.Copy(st, st)
					st.Close()
					log.Printf("quicecho: %v echoed %d bytes (err %v)", conn.RemoteAddr(), n, err)
				}()
			}
		}()
	}
}

func echo(addr string, n int, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}, nil)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.CloseWithError(0, "done")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		st.SetDeadline(dl)
	}
	want := make([]byte, n)
	rand.Read(want)
	errc := make(chan error, 1)
	go func() {
		_, err := st.Write(want)
		if err == nil {
			err = st.Close() // our send side only: the server sees EOF
		}
		errc <- err
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		return fmt.Errorf("read after %d bytes: %w", len(got), err)
	}
	if err := <-errc; err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("echo mismatch: sent %d bytes, got %d", len(want), len(got))
	}
	return nil
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "quicecho"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
