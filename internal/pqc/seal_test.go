package pqc

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// kems are the three kinds of recipient key, with the size of what each adds
// to a file: its KEM ciphertext.
var kems = []struct {
	name   string
	kem    hpke.KEM
	encLen int
}{
	{"ML-KEM-768", hpke.MLKEM768(), 1088},
	{"ML-KEM-1024", hpke.MLKEM1024(), 1568},
	{"hybrid", hpke.MLKEM768X25519(), 1120},
}

var signatureParams = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}

const (
	headerLen = magicLen + 2
	tagLen    = 16 // AES-256-GCM
)

var message = []byte("attack at dawn")

func newKey(t testing.TB, kem hpke.KEM) hpke.PrivateKey {
	t.Helper()
	sk, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func newSigner(t testing.TB, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func mustEncrypt(t testing.TB, pk hpke.PublicKey, signer *mldsa.PrivateKey, plaintext []byte) []byte {
	t.Helper()
	data, err := Encrypt(pk, signer, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// wantError checks that Decrypt failed with an error containing want, and
// that it returned no plaintext.
func wantError(t testing.TB, plaintext []byte, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q, want one containing %q", err, want)
	}
	if plaintext != nil {
		t.Errorf("plaintext returned along with error %q", err)
	}
}

// sealRaw encrypts payload as the contents of a file with the given magic,
// without the checks or the signing of Encrypt.
func sealRaw(t testing.TB, magic string, pk hpke.PublicKey, payload []byte) []byte {
	t.Helper()
	h := header(magic, pk.KEM())
	sealed, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), h, payload)
	if err != nil {
		t.Fatal(err)
	}
	return append(h, sealed...)
}

// signedPayload is the contents of a signed file.
func signedPayload(sig, plaintext []byte) []byte {
	return slices.Concat(binary.BigEndian.AppendUint16(nil, uint16(len(sig))), sig, plaintext)
}

func TestRoundTrip(t *testing.T) {
	for _, k := range kems {
		for _, size := range []int{0, 1, 14, 1 << 16} {
			t.Run(fmt.Sprintf("%s/%d bytes", k.name, size), func(t *testing.T) {
				sk := newKey(t, k.kem)
				plaintext := bytes.Repeat([]byte{'x'}, size)
				data := mustEncrypt(t, sk.PublicKey(), nil, plaintext)

				if want := header(magicPlain, k.kem); !bytes.HasPrefix(data, want) {
					t.Errorf("file starts with % x, want % x", data[:headerLen], want)
				}
				if want := headerLen + k.encLen + size + tagLen; len(data) != want {
					t.Errorf("file is %d bytes, want %d", len(data), want)
				}

				got, signed, err := Decrypt(sk, nil, data)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, plaintext) {
					t.Error("decrypted plaintext differs from the original")
				}
				if signed {
					t.Error("an unsigned file was reported as signed")
				}
			})
		}
	}
}

func TestSignedRoundTrip(t *testing.T) {
	for _, k := range kems {
		for _, params := range signatureParams {
			t.Run(k.name+"/"+params.String(), func(t *testing.T) {
				sk, signer := newKey(t, k.kem), newSigner(t, params)
				data := mustEncrypt(t, sk.PublicKey(), signer, message)

				if want := header(magicSigned, k.kem); !bytes.HasPrefix(data, want) {
					t.Errorf("file starts with % x, want % x", data[:headerLen], want)
				}
				if want := headerLen + k.encLen + 2 + params.SignatureSize() + len(message) + tagLen; len(data) != want {
					t.Errorf("file is %d bytes, want %d", len(data), want)
				}

				// With and without checking the signature.
				for _, verifier := range []*mldsa.PublicKey{signer.PublicKey(), nil} {
					got, signed, err := Decrypt(sk, verifier, data)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, message) {
						t.Errorf("decrypted %q, want %q", got, message)
					}
					if !signed {
						t.Error("a signed file was reported as unsigned")
					}
				}
			})
		}
	}
}

func TestEncryptIsRandomized(t *testing.T) {
	sk := newKey(t, hpke.MLKEM768X25519())
	a := mustEncrypt(t, sk.PublicKey(), nil, message)
	b := mustEncrypt(t, sk.PublicKey(), nil, message)
	if bytes.Equal(a, b) {
		t.Error("encrypting the same message twice gave the same file")
	}
	if bytes.Contains(a, message) {
		t.Error("the file contains the plaintext")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	for _, k := range kems {
		t.Run(k.name, func(t *testing.T) {
			data := mustEncrypt(t, newKey(t, k.kem).PublicKey(), nil, message)

			got, _, err := Decrypt(newKey(t, k.kem), nil, data)
			wantError(t, got, err, "decryption failed")

			for _, other := range kems {
				if other.kem.ID() == k.kem.ID() {
					continue
				}
				got, _, err := Decrypt(newKey(t, other.kem), nil, data)
				wantError(t, got, err, "encrypted for a different kind of key")
			}
		})
	}
}

func TestDecryptNotAFile(t *testing.T) {
	sk := newKey(t, hpke.MLKEM768())
	for _, data := range [][]byte{nil, {}, []byte("PQC1"), []byte("PQC1\x00"), []byte("PQC3\x00\x41 and so on"), []byte("hello, world")} {
		got, _, err := Decrypt(sk, nil, data)
		wantError(t, got, err, "not a pqc-seal encrypted file")
	}
}

// A change to any byte of a file must make decryption fail.
func TestDecryptModified(t *testing.T) {
	sk, signer := newKey(t, hpke.MLKEM768X25519()), newSigner(t, mldsa.MLDSA44())
	for name, s := range map[string]*mldsa.PrivateKey{"unsigned": nil, "signed": signer} {
		t.Run(name, func(t *testing.T) {
			data := mustEncrypt(t, sk.PublicKey(), s, message)
			for i := range data {
				modified := bytes.Clone(data)
				modified[i] ^= 1 << (i % 8)
				if got, _, err := Decrypt(sk, nil, modified); err == nil || got != nil {
					t.Fatalf("a file with byte %d changed was decrypted", i)
				}
			}

			got, _, err := Decrypt(sk, nil, append(bytes.Clone(data), 0))
			wantError(t, got, err, "decryption failed")
		})
	}
}

// A file cut short at any point must fail to decrypt, not crash.
func TestDecryptTruncated(t *testing.T) {
	for _, k := range kems {
		t.Run(k.name, func(t *testing.T) {
			sk := newKey(t, k.kem)
			data := mustEncrypt(t, sk.PublicKey(), nil, message)
			for n := range data {
				if got, _, err := Decrypt(sk, nil, data[:n]); err == nil || got != nil {
					t.Fatalf("the first %d of %d bytes were decrypted", n, len(data))
				}
			}
		})
	}
}

// The magic is authenticated, so a signed file cannot be relabelled as an
// unsigned one, or the other way around.
func TestMagicIsAuthenticated(t *testing.T) {
	sk, signer := newKey(t, hpke.MLKEM768()), newSigner(t, mldsa.MLDSA65())

	signed := mustEncrypt(t, sk.PublicKey(), signer, message)
	copy(signed, magicPlain)
	got, _, err := Decrypt(sk, nil, signed)
	wantError(t, got, err, "decryption failed")

	plain := mustEncrypt(t, sk.PublicKey(), nil, message)
	copy(plain, magicSigned)
	got, _, err = Decrypt(sk, nil, plain)
	wantError(t, got, err, "decryption failed")
}

func TestVerifierRequiresSignature(t *testing.T) {
	sk, signer := newKey(t, hpke.MLKEM768X25519()), newSigner(t, mldsa.MLDSA65())
	data := mustEncrypt(t, sk.PublicKey(), nil, message)
	got, _, err := Decrypt(sk, signer.PublicKey(), data)
	wantError(t, got, err, "the file is not signed")
}

func TestVerifyWrongSigner(t *testing.T) {
	sk, signer := newKey(t, hpke.MLKEM768X25519()), newSigner(t, mldsa.MLDSA65())
	data := mustEncrypt(t, sk.PublicKey(), signer, message)

	for _, params := range signatureParams {
		got, _, err := Decrypt(sk, newSigner(t, params).PublicKey(), data)
		wantError(t, got, err, "signature verification failed")
	}
}

// The recipient of a signed file has the signature and the plaintext, and
// could encrypt both to someone else. The signature must not verify there,
// since it would look as if the signer had written to that person.
func TestSignatureIsBoundToRecipient(t *testing.T) {
	for _, k := range kems {
		t.Run(k.name, func(t *testing.T) {
			signer := newSigner(t, mldsa.MLDSA65())
			bob, carol := newKey(t, hpke.MLKEM768X25519()), newKey(t, k.kem)
			data := mustEncrypt(t, bob.PublicKey(), signer, message)

			// What Bob sees: the signature followed by the plaintext.
			h := header(magicSigned, bob.KEM())
			payload, err := hpke.Open(bob, hpke.HKDFSHA256(), hpke.AES256GCM(), h, data[len(h):])
			if err != nil {
				t.Fatal(err)
			}
			forwarded := sealRaw(t, magicSigned, carol.PublicKey(), payload)

			// Carol can decrypt it, but not as a message signed to her.
			got, signed, err := Decrypt(carol, nil, forwarded)
			if err != nil || !signed || !bytes.Equal(got, message) {
				t.Fatalf("forwarded file without verifying: %q, signed %v, error %v", got, signed, err)
			}
			got, _, err = Decrypt(carol, signer.PublicKey(), forwarded)
			wantError(t, got, err, "signature verification failed")
		})
	}
}

// The signature covers header, recipient's key and plaintext, under the
// context string "pqc-seal". Leaving any of them out must not verify.
func TestSignatureCoverage(t *testing.T) {
	sk, signer := newKey(t, hpke.MLKEM768()), newSigner(t, mldsa.MLDSA65())
	pk := sk.PublicKey()
	h := header(magicSigned, pk.KEM())
	full := signedMessage(h, pk, message)

	sign := func(msg []byte, opts *mldsa.Options) []byte {
		sig, err := signer.Sign(nil, msg, opts)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}

	// The real thing, built by hand, does verify.
	data := sealRaw(t, magicSigned, pk, signedPayload(sign(full, sigOptions), message))
	if _, _, err := Decrypt(sk, signer.PublicKey(), data); err != nil {
		t.Fatalf("a correctly signed file was refused: %v", err)
	}

	for name, sig := range map[string][]byte{
		"plaintext only":        sign(message, sigOptions),
		"no recipient key":      sign(slices.Concat(h, message), sigOptions),
		"no header":             sign(slices.Concat(pk.Bytes(), message), sigOptions),
		"header of plain file":  sign(signedMessage(header(magicPlain, pk.KEM()), pk, message), sigOptions),
		"no context string":     sign(full, &mldsa.Options{}),
		"another context":       sign(full, &mldsa.Options{Context: "something else"}),
		"another plaintext":     sign(signedMessage(h, pk, []byte("attack at dusk")), sigOptions),
		"signature bit flipped": flipBit(sign(full, sigOptions)),
		"empty":                 {},
	} {
		t.Run(name, func(t *testing.T) {
			data := sealRaw(t, magicSigned, pk, signedPayload(sig, message))
			got, _, err := Decrypt(sk, signer.PublicKey(), data)
			wantError(t, got, err, "signature verification failed")
		})
	}
}

func flipBit(b []byte) []byte {
	b = bytes.Clone(b)
	b[len(b)/2] ^= 1
	return b
}

// A signed file whose contents are too short to hold the signature it
// announces.
func TestMalformedSignedFile(t *testing.T) {
	sk, signer := newKey(t, hpke.MLKEM768()), newSigner(t, mldsa.MLDSA65())
	for _, payload := range [][]byte{
		{},
		{0},
		{0, 1},
		{0xff, 0xff},
		append([]byte{0, 10}, "too short"...),
	} {
		data := sealRaw(t, magicSigned, sk.PublicKey(), payload)
		for _, verifier := range []*mldsa.PublicKey{nil, signer.PublicKey()} {
			got, _, err := Decrypt(sk, verifier, data)
			wantError(t, got, err, "malformed signed file")
		}
	}
}

// Without a verifier a signature is not looked at: anything in its place is
// accepted, and reported as signed. Callers must not take signed to mean
// verified.
func TestSignatureUncheckedWithoutVerifier(t *testing.T) {
	sk := newKey(t, hpke.MLKEM768())
	data := sealRaw(t, magicSigned, sk.PublicKey(), signedPayload([]byte("not a signature"), message))
	got, signed, err := Decrypt(sk, nil, data)
	if err != nil {
		t.Fatal(err)
	}
	if !signed || !bytes.Equal(got, message) {
		t.Errorf("got %q, signed %v; want %q, signed true", got, signed, message)
	}
}
