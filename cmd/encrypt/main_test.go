package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tengla/pqs-safe/internal/pqs"
)

// Keys written by OpenSSL; see the README.md there.
const testdata = "../../internal/pqs/testdata/"

func TestEncrypt(t *testing.T) {
	sk, err := pqs.LoadDecryptionKey(testdata + "hybrid-private.pem")
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := pqs.LoadVerificationKey(testdata + "signing-public.pem")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	in := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(in, []byte("attack at dawn\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name, sign string
	}{
		{"unsigned", ""},
		{"signed", testdata + "signing-private.pem"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := filepath.Join(dir, tt.name+".pqs")
			if err := run(testdata+"hybrid-public.pem", tt.sign, in, out); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}

			signed := tt.sign != ""
			if signed {
				// Fails unless the signature is there and valid.
				if _, _, err := pqs.Decrypt(sk, verifier, data); err != nil {
					t.Fatal(err)
				}
			}
			got, gotSigned, err := pqs.Decrypt(sk, nil, data)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "attack at dawn\n" {
				t.Errorf("the file decrypts to %q", got)
			}
			if gotSigned != signed {
				t.Errorf("signed = %v, want %v", gotSigned, signed)
			}
		})
	}
}

func TestEncryptErrors(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(in, []byte("attack at dawn\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name, key, sign, in string
		want                string
	}{
		{"missing key file", filepath.Join(dir, "none.pem"), "", in, "no such file"},
		{"private key as recipient", testdata + "hybrid-private.pem", "", in, `expected a "PUBLIC KEY" PEM block`},
		{"signing key as recipient", testdata + "signing-public.pem", "", in, "cannot be used for encryption"},
		{"public key to sign with", testdata + "hybrid-public.pem", testdata + "signing-public.pem", in, `expected a "PRIVATE KEY" PEM block`},
		{"encryption key to sign with", testdata + "hybrid-public.pem", testdata + "mlkem768-private.pem", in, "cannot be used for signatures"},
		{"missing input", testdata + "hybrid-public.pem", "", filepath.Join(dir, "none.txt"), "no such file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := filepath.Join(dir, "out.pqs")
			err := run(tt.key, tt.sign, tt.in, out)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one containing %q", err, tt.want)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Error("an output file was written despite the error")
			}
		})
	}
}
