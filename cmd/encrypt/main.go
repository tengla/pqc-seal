// Command encrypt encrypts a file to an ML-KEM or hybrid ML-KEM-768 + X25519
// public key, optionally signing it with an ML-DSA private key.
package main

import (
	"crypto/mldsa"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/tengla/pqs-safe/internal/pqs"
)

func main() {
	keyPath := flag.String("key", "", "recipient's public key, PEM: ML-KEM, or ML-KEM-768 and X25519 together for hybrid (required)")
	signPath := flag.String("sign", "", "your ML-DSA private key, PEM, to sign the file with")
	inPath := flag.String("in", "-", "file to encrypt, or - for stdin")
	outPath := flag.String("out", "-", "where to write the encrypted file, or - for stdout")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: encrypt -key kem-public.pem [-sign my-private.pem] [-in FILE] [-out FILE]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *keyPath == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*keyPath, *signPath, *inPath, *outPath); err != nil {
		fmt.Fprintln(os.Stderr, "encrypt:", err)
		os.Exit(1)
	}
}

func run(keyPath, signPath, inPath, outPath string) error {
	if outPath == "-" && isTerminal(os.Stdout) {
		return errors.New("refusing to write binary output to the terminal; use -out FILE or redirect stdout")
	}
	pk, err := pqs.LoadEncryptionKey(keyPath)
	if err != nil {
		return err
	}
	var signer *mldsa.PrivateKey
	if signPath != "" {
		if signer, err = pqs.LoadSigningKey(signPath); err != nil {
			return err
		}
	}
	plaintext, err := pqs.ReadInput(inPath)
	if err != nil {
		return err
	}
	ciphertext, err := pqs.Encrypt(pk, signer, plaintext)
	if err != nil {
		return err
	}
	return pqs.WriteOutput(outPath, ciphertext, 0o644)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
