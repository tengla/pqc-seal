package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tengla/pqs-safe/internal/pqs"
)

// Keys written by OpenSSL, and files encrypted to them; see the README.md there.
const testdata = "../../internal/pqs/testdata/"

func TestDecrypt(t *testing.T) {
	for _, tt := range []struct {
		name, key, verify, in string
	}{
		{"ML-KEM-768", "mlkem768-private.pem", "", "mlkem768.pqs"},
		{"ML-KEM-1024", "mlkem1024-private.pem", "", "mlkem1024.pqs"},
		{"hybrid", "hybrid-private.pem", "", "hybrid.pqs"},
		{"signed and verified", "hybrid-private.pem", "signing-public.pem", "hybrid-signed.pqs"},
		{"signed, not verified", "hybrid-private.pem", "", "hybrid-signed.pqs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			verify := tt.verify
			if verify != "" {
				verify = testdata + verify
			}
			out := filepath.Join(t.TempDir(), "secret.txt")
			if err := run(testdata+tt.key, verify, testdata+tt.in, out); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "attack at dawn\n" {
				t.Errorf("decrypted %q", got)
			}
			// The plaintext is for its owner only.
			info, err := os.Stat(out)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("the output was created with mode %o, want 600", perm)
			}
		})
	}
}

// When decryption or verification fails, nothing is written.
func TestDecryptErrors(t *testing.T) {
	dir := t.TempDir()

	// A valid signature, but by a key other than the one in testdata.
	otherSigner := filepath.Join(dir, "other-signing-public.pem")
	writeOtherVerificationKey(t, otherSigner)

	modified := filepath.Join(dir, "modified.pqs")
	data, err := os.ReadFile(testdata + "hybrid-signed.pqs")
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(modified, data, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name, key, verify, in string
		want                  string
	}{
		{"unsigned file with -verify", testdata + "hybrid-private.pem", testdata + "signing-public.pem", testdata + "hybrid.pqs", "the file is not signed"},
		{"signed by another key", testdata + "hybrid-private.pem", otherSigner, testdata + "hybrid-signed.pqs", "signature verification failed"},
		{"modified file", testdata + "hybrid-private.pem", testdata + "signing-public.pem", modified, "decryption failed"},
		{"ML-KEM-768 key for a hybrid file", testdata + "mlkem768-private.pem", "", testdata + "hybrid.pqs", "different kind of key"},
		{"key of another kind", testdata + "mlkem1024-private.pem", "", testdata + "mlkem768.pqs", "different kind of key"},
		{"not an encrypted file", testdata + "hybrid-private.pem", "", testdata + "hybrid-public.pem", "not a pqs-safe encrypted file"},
		{"public key to decrypt with", testdata + "hybrid-public.pem", "", testdata + "hybrid.pqs", `expected a "PRIVATE KEY" PEM block`},
		{"private key to verify with", testdata + "hybrid-private.pem", testdata + "signing-private.pem", testdata + "hybrid-signed.pqs", `expected a "PUBLIC KEY" PEM block`},
		{"key without its seed", testdata + "mlkem768-private-expanded-only.pem", "", testdata + "mlkem768.pqs", "without its seed"},
		{"missing input", testdata + "hybrid-private.pem", "", filepath.Join(dir, "none.pqs"), "no such file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := filepath.Join(dir, "out.txt")
			err := run(tt.key, tt.verify, tt.in, out)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one containing %q", err, tt.want)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Error("an output file was written despite the error")
			}
		})
	}
}

// writeOtherVerificationKey writes an ML-DSA-65 public key other than the one
// in testdata, made by changing one letter of that key's base64. Every
// encoding of the right length is a well-formed ML-DSA public key.
func writeOtherVerificationKey(t *testing.T, path string) {
	t.Helper()
	pemData, err := os.ReadFile(testdata + "signing-public.pem")
	if err != nil {
		t.Fatal(err)
	}
	i := len(pemData) / 2
	for pemData[i] == '\n' {
		i++
	}
	if pemData[i] == 'A' {
		pemData[i] = 'B'
	} else {
		pemData[i] = 'A'
	}
	if _, err := pqs.ParseVerificationKey(pemData); err != nil {
		t.Fatalf("the changed key does not parse: %v", err)
	}
	if err := os.WriteFile(path, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
}
