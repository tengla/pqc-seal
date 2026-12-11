// Command attack-at-dawn is the Go counterpart of attack-at-dawn.mjs: it
// encrypts and signs a short message, decrypts and verifies it again, and
// prints the result. It exists for benchmarking the two side by side.
package main

import (
	"fmt"
	"os"

	"github.com/tengla/pqs-safe/internal/pqs"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "attack-at-dawn:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := parse("hybrid-public.pem", pqs.ParseEncryptionKey)
	if err != nil {
		return err
	}
	sign, err := parse("signing-private.pem", pqs.ParseSigningKey)
	if err != nil {
		return err
	}
	sealed, err := pqs.Encrypt(key, sign, []byte("attack at dawn"))
	if err != nil {
		return err
	}

	priv, err := parse("hybrid-private.pem", pqs.ParseDecryptionKey)
	if err != nil {
		return err
	}
	verify, err := parse("signing-public.pem", pqs.ParseVerificationKey)
	if err != nil {
		return err
	}
	plaintext, signed, err := pqs.Decrypt(priv, verify, sealed)
	if err != nil {
		return err
	}

	fmt.Println(string(plaintext))
	// Decrypt only succeeds with a verification key if the signature checked out.
	fmt.Println(signed, signed && verify != nil)
	return nil
}

func parse[K any](path string, parseKey func([]byte) (K, error)) (K, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		var zero K
		return zero, err
	}
	return parseKey(pem)
}
