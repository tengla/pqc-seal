package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tengla/pqc-seal/internal/pqc"
)

var names = []string{"hybrid-private.pem", "hybrid-public.pem", "signing-private.pem", "signing-public.pem"}

// The keys genkeys writes load as the keys the other commands take, and
// work together.
func TestGenkeys(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, false); err != nil {
		t.Fatal(err)
	}

	pk, err := pqc.LoadEncryptionKey(filepath.Join(dir, "hybrid-public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := pqc.LoadDecryptionKey(filepath.Join(dir, "hybrid-private.pem"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pqc.LoadSigningKey(filepath.Join(dir, "signing-private.pem"))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := pqc.LoadVerificationKey(filepath.Join(dir, "signing-public.pem"))
	if err != nil {
		t.Fatal(err)
	}

	ciphertext, err := pqc.Encrypt(pk, signer, []byte("attack at dawn\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, signed, err := pqc.Decrypt(sk, verifier, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "attack at dawn\n" || !signed {
		t.Errorf("the file decrypts to %q, signed = %v", got, signed)
	}

	if runtime.GOOS != "windows" {
		for _, name := range names {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			want := os.FileMode(0o644)
			if strings.Contains(name, "private") {
				want = 0o600
			}
			if fi.Mode().Perm() != want {
				t.Errorf("%s has mode %v, want %v", name, fi.Mode().Perm(), want)
			}
		}
	}
}

func TestGenkeysKeepsExistingKeys(t *testing.T) {
	dir := t.TempDir()
	// The last file to be written, so that a check made file by file would
	// have replaced the other three by the time it got here.
	existing := filepath.Join(dir, "signing-public.pem")
	if err := os.WriteFile(existing, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := run(dir, false)
	if err == nil || !strings.Contains(err.Error(), "already there") {
		t.Fatalf("error = %v, want one saying the file is already there", err)
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		switch {
		case name == "signing-public.pem":
			if string(data) != "mine\n" {
				t.Errorf("%s was replaced", name)
			}
		case err == nil:
			t.Errorf("%s was written", name)
		}
	}
}

func TestGenkeysForce(t *testing.T) {
	dir := t.TempDir()
	// Readable by all, as a private key must not stay.
	private := filepath.Join(dir, "hybrid-private.pem")
	if err := os.WriteFile(private, bytes.Repeat([]byte("old key\n"), 1000), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := run(dir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := pqc.LoadDecryptionKey(private); err != nil {
		t.Error(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(private)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("the replaced private key has mode %v, want -rw-------", fi.Mode().Perm())
		}
	}
}
