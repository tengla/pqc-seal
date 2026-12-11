// Command decrypt decrypts a file produced by encrypt, using the matching
// private key, and optionally checks the sender's ML-DSA signature.
package main

import (
	"crypto/mldsa"
	"flag"
	"fmt"
	"os"

	"github.com/tengla/pqs-safe/internal/pqs"
)

func main() {
	keyPath := flag.String("key", "", "your private key, PEM: ML-KEM, or ML-KEM-768 and X25519 together for hybrid (required)")
	verifyPath := flag.String("verify", "", "sender's ML-DSA public key, PEM; fail unless the file is signed by it")
	inPath := flag.String("in", "-", "file to decrypt, or - for stdin")
	outPath := flag.String("out", "-", "where to write the decrypted file, or - for stdout")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: decrypt -key kem-private.pem [-verify my-public.pem] [-in FILE] [-out FILE]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *keyPath == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*keyPath, *verifyPath, *inPath, *outPath); err != nil {
		fmt.Fprintln(os.Stderr, "decrypt:", err)
		os.Exit(1)
	}
}

func run(keyPath, verifyPath, inPath, outPath string) error {
	sk, err := pqs.LoadDecryptionKey(keyPath)
	if err != nil {
		return err
	}
	var verifier *mldsa.PublicKey
	if verifyPath != "" {
		if verifier, err = pqs.LoadVerificationKey(verifyPath); err != nil {
			return err
		}
	}
	ciphertext, err := pqs.ReadInput(inPath)
	if err != nil {
		return err
	}
	// Nothing is written unless the whole file authenticates and, with
	// -verify, the signature checks out.
	plaintext, signed, err := pqs.Decrypt(sk, verifier, ciphertext)
	if err != nil {
		return err
	}
	if signed && verifier == nil {
		fmt.Fprintln(os.Stderr, "decrypt: warning: the file is signed, but the signature was not checked; pass -verify with the sender's public key")
	}
	return pqs.WriteOutput(outPath, plaintext, 0o600)
}
