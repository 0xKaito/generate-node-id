package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/joho/godotenv"
	"github.com/mr-tron/base58/base58"

	//nolint:staticcheck // RIPEMD-160 required to match odysseygo NodeID derivation
	"golang.org/x/crypto/ripemd160"
)

const nodeIDPrefix = "NodeID-"

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s <staking-cert.pem|der>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	_ = godotenv.Load()
	path := os.Getenv("NODE_ID_CERT")
	if path == "" {
		if flag.NArg() != 1 {
			flag.Usage()
			fmt.Fprintln(os.Stderr, "Either set NODE_ID_CERT env var or pass a file path argument.")
			os.Exit(2)
		}
		path = flag.Arg(0)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		fatalf("failed to read certificate: %v", err)
	}

	rawDER, err := loadLeafCertRaw(data)
	if err != nil {
		fatalf("failed to parse certificate: %v", err)
	}

	sha := sha256.Sum256(rawDER)
	ripe := ripemd160.New()
	if _, err := ripe.Write(sha[:]); err != nil {
		fatalf("ripemd160 write failed: %v", err)
	}
	h160 := ripe.Sum(nil)

	// cb58 encode (base58 + 4-byte checksum of SHA256)
	checksum := sha256.Sum256(h160)
	payload := append([]byte{}, h160...)
	payload = append(payload, checksum[len(checksum)-4:]...)
	cb58 := base58.Encode(payload)

	fmt.Println(nodeIDPrefix + cb58)
}

func fatalf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func loadLeafCertRaw(input []byte) ([]byte, error) {
	// Try PEM decode first
	var firstDER []byte
	rest := input
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		firstDER = blk.Bytes
		break
	}
	if len(firstDER) > 0 {
		cert, err := x509.ParseCertificate(firstDER)
		if err != nil {
			return nil, fmt.Errorf("invalid PEM certificate: %w", err)
		}
		return cert.Raw, nil
	}

	cert, err := x509.ParseCertificate(input)
	if err != nil {
		return nil, errors.New("input is neither PEM nor parseable DER certificate")
	}
	return cert.Raw, nil
}
