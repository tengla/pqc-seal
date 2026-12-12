// Command attack-at-dawn is the Go counterpart of attack-at-dawn.mjs: it
// encrypts and signs a short message, decrypts and verifies it again, and
// prints the result. It exists for benchmarking the two side by side.
package main

import (
	"fmt"
	"os"

	"github.com/tengla/pqc-seal/internal/pqc"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "attack-at-dawn:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := parse("hybrid-public.pem", pqc.ParseEncryptionKey)
	if err != nil {
		return err
	}
	sign, err := parse("signing-private.pem", pqc.ParseSigningKey)
	if err != nil {
		return err
	}
	sealed, err := pqc.Encrypt(key, sign, []byte("attack at dawn"))
	if err != nil {
		return err
	}

	priv, err := parse("hybrid-private.pem", pqc.ParseDecryptionKey)
	if err != nil {
		return err
	}
	verify, err := parse("signing-public.pem", pqc.ParseVerificationKey)
	if err != nil {
		return err
	}
	plaintext, signed, err := pqc.Decrypt(priv, verify, sealed)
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
