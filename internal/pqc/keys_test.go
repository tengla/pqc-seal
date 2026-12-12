package pqc

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The tests build their PEM by hand from keys generated here, so that every
// encoding can be covered. testdata has keys written by OpenSSL, to check
// against the real thing; see TestOpenSSLKeys.

var oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

func publicPEM(t testing.TB, alg asn1.ObjectIdentifier, key []byte) []byte {
	t.Helper()
	return pemBlock(t, "PUBLIC KEY", struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: alg}, asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
}

// privatePEM takes the contents of the PKCS#8 privateKey field.
func privatePEM(t testing.TB, alg asn1.ObjectIdentifier, privateKey []byte) []byte {
	t.Helper()
	return pemBlock(t, "PRIVATE KEY", struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: alg}, privateKey})
}

func pemBlock(t testing.TB, pemType string, value any) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der(t, value)})
}

func der(t testing.TB, value any) []byte {
	t.Helper()
	b, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The three encodings of an ML-KEM or ML-DSA private key.
func seedOnly(t testing.TB, seed []byte) []byte {
	return der(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: seed})
}

func seedAndExpanded(t testing.TB, seed []byte) []byte {
	// The expanded key is not read, so anything will do.
	return der(t, struct{ Seed, Expanded []byte }{seed, []byte("expanded key")})
}

func expandedOnly(t testing.TB) []byte {
	return der(t, []byte("expanded key"))
}

// testKeys are freshly generated keys of every kind, as PEM and as the bytes
// they should parse to.
type testKeys struct {
	kem768Seed, kem768Public    []byte
	kem1024Seed, kem1024Public  []byte
	x25519Private, x25519Public []byte

	kem768PrivatePEM, kem768PublicPEM   []byte
	kem1024PrivatePEM, kem1024PublicPEM []byte
	x25519PrivatePEM, x25519PublicPEM   []byte
}

func newTestKeys(t testing.TB) *testKeys {
	t.Helper()
	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &testKeys{
		kem768Seed: dk768.Bytes(), kem768Public: dk768.EncapsulationKey().Bytes(),
		kem1024Seed: dk1024.Bytes(), kem1024Public: dk1024.EncapsulationKey().Bytes(),
		x25519Private: x.Bytes(), x25519Public: x.PublicKey().Bytes(),
	}
	k.kem768PrivatePEM = privatePEM(t, oidMLKEM768, seedOnly(t, k.kem768Seed))
	k.kem768PublicPEM = publicPEM(t, oidMLKEM768, k.kem768Public)
	k.kem1024PrivatePEM = privatePEM(t, oidMLKEM1024, seedOnly(t, k.kem1024Seed))
	k.kem1024PublicPEM = publicPEM(t, oidMLKEM1024, k.kem1024Public)
	// An X25519 private key is an OCTET STRING inside the privateKey field.
	k.x25519PrivatePEM = privatePEM(t, oidX25519, der(t, k.x25519Private))
	k.x25519PublicPEM = publicPEM(t, oidX25519, k.x25519Public)
	return k
}

// checkKeyPair checks that the two PEM files parse to the given public key,
// and that they work together.
func checkKeyPair(t *testing.T, publicPEM, privatePEM, wantPublic []byte, wantKEM hpke.KEM) {
	t.Helper()
	pk, err := ParseEncryptionKey(publicPEM)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	sk, err := ParseDecryptionKey(privatePEM)
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	if pk.KEM().ID() != wantKEM.ID() || sk.KEM().ID() != wantKEM.ID() {
		t.Errorf("KEM 0x%04x (public), 0x%04x (private), want 0x%04x", pk.KEM().ID(), sk.KEM().ID(), wantKEM.ID())
	}
	if !bytes.Equal(pk.Bytes(), wantPublic) {
		t.Error("the public key file did not parse to the public key")
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), wantPublic) {
		t.Error("the private key file did not parse to the private key of the public key")
	}
	got, _, err := Decrypt(sk, nil, mustEncrypt(t, pk, nil, message))
	if err != nil || !bytes.Equal(got, message) {
		t.Errorf("round trip: %q, %v", got, err)
	}
}

func TestParseEncryptionKeys(t *testing.T) {
	k := newTestKeys(t)
	hybridPublic := slices.Concat(k.kem768Public, k.x25519Public)

	t.Run("ML-KEM-768", func(t *testing.T) {
		checkKeyPair(t, k.kem768PublicPEM, k.kem768PrivatePEM, k.kem768Public, hpke.MLKEM768())
	})
	t.Run("ML-KEM-1024", func(t *testing.T) {
		checkKeyPair(t, k.kem1024PublicPEM, k.kem1024PrivatePEM, k.kem1024Public, hpke.MLKEM1024())
	})
	t.Run("hybrid", func(t *testing.T) {
		checkKeyPair(t,
			slices.Concat(k.kem768PublicPEM, k.x25519PublicPEM),
			slices.Concat(k.kem768PrivatePEM, k.x25519PrivatePEM),
			hybridPublic, hpke.MLKEM768X25519())
	})
	t.Run("hybrid, X25519 first", func(t *testing.T) {
		checkKeyPair(t,
			slices.Concat(k.x25519PublicPEM, k.kem768PublicPEM),
			slices.Concat(k.x25519PrivatePEM, k.kem768PrivatePEM),
			hybridPublic, hpke.MLKEM768X25519())
	})
	t.Run("text around the PEM blocks", func(t *testing.T) {
		checkKeyPair(t,
			slices.Concat([]byte("my key\n\n"), k.kem768PublicPEM, []byte("\n")),
			slices.Concat([]byte("keep this safe\n"), k.kem768PrivatePEM),
			k.kem768Public, hpke.MLKEM768())
	})
}

func TestParseSigningKeys(t *testing.T) {
	oids := map[string]asn1.ObjectIdentifier{"ML-DSA-44": oidMLDSA44, "ML-DSA-65": oidMLDSA65, "ML-DSA-87": oidMLDSA87}
	for _, params := range signatureParams {
		t.Run(params.String(), func(t *testing.T) {
			want := newSigner(t, params)
			oid, ok := oids[params.String()]
			if !ok {
				t.Fatalf("no OID for %s", params)
			}

			sk, err := ParseSigningKey(privatePEM(t, oid, seedOnly(t, want.Bytes())))
			if err != nil {
				t.Fatal(err)
			}
			if !sk.Equal(want) {
				t.Error("the private key file did not parse to the private key")
			}
			pk, err := ParseVerificationKey(publicPEM(t, oid, want.PublicKey().Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if !pk.Equal(want.PublicKey()) {
				t.Error("the public key file did not parse to the public key")
			}
		})
	}
}

func TestPrivateKeyEncodings(t *testing.T) {
	k := newTestKeys(t)
	signer := newSigner(t, mldsa.MLDSA65())

	t.Run("seed and expanded key", func(t *testing.T) {
		sk, err := ParseDecryptionKey(privatePEM(t, oidMLKEM768, seedAndExpanded(t, k.kem768Seed)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), k.kem768Public) {
			t.Error("parsed to another key")
		}

		s, err := ParseSigningKey(privatePEM(t, oidMLDSA65, seedAndExpanded(t, signer.Bytes())))
		if err != nil {
			t.Fatal(err)
		}
		if !s.Equal(signer) {
			t.Error("parsed to another signing key")
		}
	})

	t.Run("expanded key only", func(t *testing.T) {
		_, err := ParseDecryptionKey(privatePEM(t, oidMLKEM768, expandedOnly(t)))
		wantParseError(t, err, "without its seed")
		_, err = ParseSigningKey(privatePEM(t, oidMLDSA65, expandedOnly(t)))
		wantParseError(t, err, "without its seed")
		_, err = ParseDecryptionKey(slices.Concat(privatePEM(t, oidMLKEM768, expandedOnly(t)), k.x25519PrivatePEM))
		wantParseError(t, err, "without its seed")
	})

	t.Run("malformed", func(t *testing.T) {
		for name, privateKey := range map[string][]byte{
			"empty":              {},
			"not DER":            []byte("seed"),
			"trailing data":      append(seedOnly(t, k.kem768Seed), 0),
			"another type":       der(t, 42),
			"seed of wrong size": seedOnly(t, k.kem768Seed[:31]),
			"empty seed":         seedOnly(t, nil),
		} {
			if _, err := ParseDecryptionKey(privatePEM(t, oidMLKEM768, privateKey)); err == nil {
				t.Errorf("%s: accepted as an ML-KEM-768 private key", name)
			}
			if _, err := ParseSigningKey(privatePEM(t, oidMLDSA65, privateKey)); err == nil {
				t.Errorf("%s: accepted as an ML-DSA-65 private key", name)
			}
		}

		// X25519: the scalar must be a nested OCTET STRING of 32 bytes.
		for name, privateKey := range map[string][]byte{
			"not nested": k.x25519Private,
			"too short":  der(t, k.x25519Private[:31]),
			"trailing":   append(der(t, k.x25519Private), 0),
		} {
			pemData := slices.Concat(k.kem768PrivatePEM, privatePEM(t, oidX25519, privateKey))
			if _, err := ParseDecryptionKey(pemData); err == nil {
				t.Errorf("X25519 %s: accepted in a hybrid private key", name)
			}
		}
	})
}

func wantParseError(t testing.TB, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q, want one containing %q", err, want)
	}
}

func TestParseKeyErrors(t *testing.T) {
	k := newTestKeys(t)
	signer := newSigner(t, mldsa.MLDSA65())
	signingPrivatePEM := privatePEM(t, oidMLDSA65, seedOnly(t, signer.Bytes()))
	signingPublicPEM := publicPEM(t, oidMLDSA65, signer.PublicKey().Bytes())

	encryption := func(b []byte) error { _, err := ParseEncryptionKey(b); return err }
	decryption := func(b []byte) error { _, err := ParseDecryptionKey(b); return err }
	signing := func(b []byte) error { _, err := ParseSigningKey(b); return err }
	verification := func(b []byte) error { _, err := ParseVerificationKey(b); return err }

	tests := []struct {
		name  string
		parse func([]byte) error
		pem   []byte
		want  string
	}{
		{"empty", encryption, nil, "no PEM data found"},
		{"not PEM", decryption, []byte("hello"), "no PEM data found"},
		{"private key as public", encryption, k.kem768PrivatePEM, `expected a "PUBLIC KEY" PEM block`},
		{"public key as private", decryption, k.kem768PublicPEM, `expected a "PRIVATE KEY" PEM block`},
		{"private key as verification key", verification, signingPrivatePEM, `expected a "PUBLIC KEY" PEM block`},
		{"public key as signing key", signing, signingPublicPEM, `expected a "PRIVATE KEY" PEM block`},
		{"public and private mixed", encryption, slices.Concat(k.kem768PublicPEM, k.x25519PrivatePEM), `expected a "PUBLIC KEY" PEM block`},
		{"another PEM type", encryption, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), `expected a "PUBLIC KEY" PEM block`},

		{"X25519 alone", encryption, k.x25519PublicPEM, "not post-quantum"},
		{"X25519 alone, private", decryption, k.x25519PrivatePEM, "not post-quantum"},
		{"signing key for encryption", encryption, signingPublicPEM, "cannot be used for encryption"},
		{"signing key for decryption", decryption, signingPrivatePEM, "cannot be used for encryption"},
		{"encryption key for signing", signing, k.kem768PrivatePEM, "cannot be used for signatures"},
		{"encryption key for verification", verification, k.kem1024PublicPEM, "cannot be used for signatures"},
		{"X25519 key for verification", verification, k.x25519PublicPEM, "cannot be used for signatures"},
		{"unsupported algorithm", encryption, publicPEM(t, oidEd25519, make([]byte, 32)), "unsupported key algorithm"},
		{"unsupported algorithm for signing", verification, publicPEM(t, oidEd25519, make([]byte, 32)), "unsupported key algorithm"},

		{"two ML-KEM keys", encryption, slices.Concat(k.kem768PublicPEM, k.kem768PublicPEM), "found 2 keys"},
		{"ML-KEM-1024 with X25519", encryption, slices.Concat(k.kem1024PublicPEM, k.x25519PublicPEM), "found 2 keys"},
		{"ML-KEM-1024 with X25519, private", decryption, slices.Concat(k.kem1024PrivatePEM, k.x25519PrivatePEM), "found 2 keys"},
		{"two X25519 keys", encryption, slices.Concat(k.x25519PublicPEM, k.x25519PublicPEM), "found 2 keys"},
		{"three keys", encryption, slices.Concat(k.kem768PublicPEM, k.x25519PublicPEM, k.x25519PublicPEM), "found 3 keys"},
		{"three keys, private", decryption, slices.Concat(k.kem768PrivatePEM, k.x25519PrivatePEM, k.x25519PrivatePEM), "found 3 keys"},
		{"two signing keys", signing, slices.Concat(signingPrivatePEM, signingPrivatePEM), "found 2 keys, expected a single ML-DSA key"},
		{"two verification keys", verification, slices.Concat(signingPublicPEM, signingPublicPEM), "found 2 keys, expected a single ML-DSA key"},

		{"public key that is not DER", encryption, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")}), "malformed public key"},
		{"private key that is not DER", decryption, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), "malformed private key"},
		{"public key with trailing data", encryption, appendToDER(t, k.kem768PublicPEM), "malformed public key"},
		{"private key with trailing data", decryption, appendToDER(t, k.kem768PrivatePEM), "malformed private key"},

		// Refused by the algorithm, whose message is not ours to check.
		{"ML-KEM public key cut short", encryption, publicPEM(t, oidMLKEM768, k.kem768Public[:100]), ""},
		{"ML-KEM-768 key labelled as ML-KEM-1024", encryption, publicPEM(t, oidMLKEM1024, k.kem768Public), ""},
		{"X25519 public key cut short", encryption, slices.Concat(k.kem768PublicPEM, publicPEM(t, oidX25519, k.x25519Public[:31])), ""},
		{"ML-DSA public key cut short", verification, publicPEM(t, oidMLDSA65, signer.PublicKey().Bytes()[:100]), ""},
		{"ML-DSA-65 key labelled as ML-DSA-87", verification, publicPEM(t, oidMLDSA87, signer.PublicKey().Bytes()), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantParseError(t, tt.parse(tt.pem), tt.want)
		})
	}
}

// appendToDER returns the PEM block with a byte added to its contents.
func appendToDER(t testing.TB, pemData []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Fatal("no PEM block")
	}
	block.Bytes = append(block.Bytes, 0)
	return pem.EncodeToMemory(block)
}

func TestLoadKeys(t *testing.T) {
	k := newTestKeys(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	pk, err := LoadEncryptionKey(write("public.pem", k.kem768PublicPEM))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := LoadDecryptionKey(write("private.pem", k.kem768PrivatePEM))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk.Bytes(), sk.PublicKey().Bytes()) {
		t.Error("the loaded keys are not a pair")
	}

	if _, err := LoadEncryptionKey(filepath.Join(dir, "missing.pem")); !os.IsNotExist(err) {
		t.Errorf("missing file: error %v, want a not-exist error", err)
	}
	// An error in the contents names the file.
	bad := write("bad.pem", k.x25519PublicPEM)
	_, err = LoadEncryptionKey(bad)
	wantParseError(t, err, bad)
	wantParseError(t, err, "not post-quantum")
}

const plaintextOfVectors = "attack at dawn\n"

func testdata(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Keys as OpenSSL writes them; see testdata/README.md.
func TestOpenSSLKeys(t *testing.T) {
	for _, name := range []string{"mlkem768", "mlkem1024", "hybrid"} {
		t.Run(name, func(t *testing.T) {
			pk, err := ParseEncryptionKey(testdata(t, name+"-public.pem"))
			if err != nil {
				t.Fatal(err)
			}
			sk, err := ParseDecryptionKey(testdata(t, name+"-private.pem"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pk.Bytes(), sk.PublicKey().Bytes()) {
				t.Error("the public and private key files are not a pair")
			}
		})
	}

	t.Run("seed-only private key", func(t *testing.T) {
		both, err := ParseDecryptionKey(testdata(t, "mlkem768-private.pem"))
		if err != nil {
			t.Fatal(err)
		}
		seed, err := ParseDecryptionKey(testdata(t, "mlkem768-private-seed-only.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(both.PublicKey().Bytes(), seed.PublicKey().Bytes()) {
			t.Error("the two encodings of one key parsed to different keys")
		}
	})

	t.Run("expanded-only private key", func(t *testing.T) {
		_, err := ParseDecryptionKey(testdata(t, "mlkem768-private-expanded-only.pem"))
		wantParseError(t, err, "without its seed")
	})

	t.Run("signing", func(t *testing.T) {
		sk, err := ParseSigningKey(testdata(t, "signing-private.pem"))
		if err != nil {
			t.Fatal(err)
		}
		pk, err := ParseVerificationKey(testdata(t, "signing-public.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if !pk.Equal(sk.PublicKey()) {
			t.Error("the public and private key files are not a pair")
		}
	})
}

// Files encrypted when the fixtures were made. They pin the file format: a
// change that stops these from decrypting breaks every existing file.
func TestVectors(t *testing.T) {
	verifier, err := ParseVerificationKey(testdata(t, "signing-public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		file, key string
		signed    bool
	}{
		{"mlkem768.pqc", "mlkem768-private.pem", false},
		{"mlkem768.pqc", "mlkem768-private-seed-only.pem", false},
		{"mlkem1024.pqc", "mlkem1024-private.pem", false},
		{"hybrid.pqc", "hybrid-private.pem", false},
		{"hybrid-signed.pqc", "hybrid-private.pem", true},
	} {
		t.Run(tt.file+" with "+tt.key, func(t *testing.T) {
			sk, err := ParseDecryptionKey(testdata(t, tt.key))
			if err != nil {
				t.Fatal(err)
			}
			var v *mldsa.PublicKey
			if tt.signed {
				v = verifier
			}
			got, signed, err := Decrypt(sk, v, testdata(t, tt.file))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != plaintextOfVectors {
				t.Errorf("decrypted %q, want %q", got, plaintextOfVectors)
			}
			if signed != tt.signed {
				t.Errorf("signed = %v, want %v", signed, tt.signed)
			}
		})
	}
}

// The parsers must refuse bad input with an error, never crash on it.
func FuzzParseKeys(f *testing.F) {
	for _, name := range []string{
		"mlkem768-public.pem", "mlkem768-private.pem", "mlkem768-private-seed-only.pem",
		"mlkem768-private-expanded-only.pem", "hybrid-public.pem", "hybrid-private.pem",
		"signing-public.pem", "signing-private.pem",
	} {
		f.Add(testdata(f, name))
	}
	f.Add([]byte("-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ParseEncryptionKey(data)
		ParseDecryptionKey(data)
		ParseSigningKey(data)
		ParseVerificationKey(data)
	})
}
