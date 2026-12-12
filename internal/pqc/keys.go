package pqc

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
)

var (
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	oidMLDSA44   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidX25519    = asn1.ObjectIdentifier{1, 3, 101, 110}
)

// A pemKey is one key read from a PEM file.
type pemKey struct {
	alg asn1.ObjectIdentifier
	// data is the raw key for a public key, and the contents of the PKCS#8
	// privateKey field for a private key.
	data []byte
}

// ParseEncryptionKey reads the recipient's public key from PEM data made of
// X.509 SubjectPublicKeyInfo blocks, as written by `openssl pkey -pubout`.
//
// One ML-KEM key selects pure ML-KEM. An ML-KEM-768 key and an X25519 key, in
// either order, select the hybrid MLKEM768-X25519 KEM (X-Wing), which stays
// secure as long as either of the two algorithms does.
func ParseEncryptionKey(pemData []byte) (hpke.PublicKey, error) {
	keys, err := parseKeys(pemData, "PUBLIC KEY", parsePublicKey)
	if err != nil {
		return nil, err
	}
	return encryptionKey(keys)
}

// ParseDecryptionKey reads the private counterpart of a key accepted by
// ParseEncryptionKey from PEM data made of unencrypted PKCS#8 blocks, as
// written by `openssl genpkey`.
func ParseDecryptionKey(pemData []byte) (hpke.PrivateKey, error) {
	keys, err := parseKeys(pemData, "PRIVATE KEY", parsePrivateKey)
	if err != nil {
		return nil, err
	}
	return decryptionKey(keys)
}

// ParseSigningKey reads an ML-DSA private key from unencrypted PKCS#8 PEM
// data, as written by `openssl genpkey`.
func ParseSigningKey(pemData []byte) (*mldsa.PrivateKey, error) {
	keys, err := parseKeys(pemData, "PRIVATE KEY", parsePrivateKey)
	if err != nil {
		return nil, err
	}
	return signingKey(keys)
}

// ParseVerificationKey reads an ML-DSA public key from PEM data, as written
// by `openssl pkey -pubout` (X.509 SubjectPublicKeyInfo).
func ParseVerificationKey(pemData []byte) (*mldsa.PublicKey, error) {
	keys, err := parseKeys(pemData, "PUBLIC KEY", parsePublicKey)
	if err != nil {
		return nil, err
	}
	return verificationKey(keys)
}

// LoadEncryptionKey is ParseEncryptionKey for a PEM file.
func LoadEncryptionKey(path string) (hpke.PublicKey, error) {
	return loadKey(path, ParseEncryptionKey)
}

// LoadDecryptionKey is ParseDecryptionKey for a PEM file.
func LoadDecryptionKey(path string) (hpke.PrivateKey, error) {
	return loadKey(path, ParseDecryptionKey)
}

// LoadSigningKey is ParseSigningKey for a PEM file.
func LoadSigningKey(path string) (*mldsa.PrivateKey, error) {
	return loadKey(path, ParseSigningKey)
}

// LoadVerificationKey is ParseVerificationKey for a PEM file.
func LoadVerificationKey(path string) (*mldsa.PublicKey, error) {
	return loadKey(path, ParseVerificationKey)
}

func loadKey[K any](path string, parse func([]byte) (K, error)) (K, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var zero K
		return zero, err
	}
	key, err := parse(data)
	if err != nil {
		var zero K
		return zero, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

func encryptionKey(keys []pemKey) (hpke.PublicKey, error) {
	if len(keys) == 1 {
		kem, err := kemForOID(keys[0].alg)
		if err != nil {
			return nil, err
		}
		return kem.NewPublicKey(keys[0].data)
	}
	pq, t, err := hybridParts(keys)
	if err != nil {
		return nil, err
	}
	// The hybrid public key is the ML-KEM key followed by the X25519 key.
	return hpke.MLKEM768X25519().NewPublicKey(slices.Concat(pq, t))
}

func decryptionKey(keys []pemKey) (hpke.PrivateKey, error) {
	if len(keys) == 1 {
		kem, err := kemForOID(keys[0].alg)
		if err != nil {
			return nil, err
		}
		seed, err := seedFromPrivateKey(keys[0].data)
		if err != nil {
			return nil, err
		}
		return kem.NewPrivateKey(seed)
	}
	pq, t, err := hybridParts(keys)
	if err != nil {
		return nil, err
	}
	seed, err := seedFromPrivateKey(pq)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	// An X25519 PKCS#8 privateKey field holds the key in a nested OCTET STRING.
	var scalar []byte
	if rest, err := asn1.Unmarshal(t, &scalar); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed X25519 private key")
	}
	x, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	return hpke.NewHybridPrivateKey(dk, x)
}

// hybridParts returns the ML-KEM-768 and X25519 halves, stored in either
// order, of a hybrid key file.
func hybridParts(keys []pemKey) (pq, t []byte, err error) {
	if len(keys) == 2 {
		a, b := keys[0], keys[1]
		if a.alg.Equal(oidX25519) {
			a, b = b, a
		}
		if a.alg.Equal(oidMLKEM768) && b.alg.Equal(oidX25519) {
			return a.data, b.data, nil
		}
	}
	return nil, nil, fmt.Errorf("found %d keys; a key file must hold either a single ML-KEM key, "+
		"or one ML-KEM-768 key and one X25519 key for hybrid mode", len(keys))
}

func signingKey(keys []pemKey) (*mldsa.PrivateKey, error) {
	if len(keys) != 1 {
		return nil, fmt.Errorf("found %d keys, expected a single ML-DSA key", len(keys))
	}
	params, err := mldsaForOID(keys[0].alg)
	if err != nil {
		return nil, err
	}
	seed, err := seedFromPrivateKey(keys[0].data)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(params, seed)
}

func verificationKey(keys []pemKey) (*mldsa.PublicKey, error) {
	if len(keys) != 1 {
		return nil, fmt.Errorf("found %d keys, expected a single ML-DSA key", len(keys))
	}
	params, err := mldsaForOID(keys[0].alg)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(params, keys[0].data)
}

func kemForOID(oid asn1.ObjectIdentifier) (hpke.KEM, error) {
	switch {
	case oid.Equal(oidMLKEM768):
		return hpke.MLKEM768(), nil
	case oid.Equal(oidMLKEM1024):
		return hpke.MLKEM1024(), nil
	case oid.Equal(oidX25519):
		return nil, errors.New("an X25519 key on its own is not post-quantum; " +
			"put it in the same file as an ML-KEM-768 key to use hybrid mode")
	case oid.Equal(oidMLDSA44), oid.Equal(oidMLDSA65), oid.Equal(oidMLDSA87):
		return nil, errors.New("this is an ML-DSA signature key, which cannot be used for encryption; " +
			"an ML-KEM key is needed here (`openssl genpkey -algorithm ML-KEM-768`)")
	}
	return nil, fmt.Errorf("unsupported key algorithm %v (want ML-KEM-768 or ML-KEM-1024)", oid)
}

func mldsaForOID(oid asn1.ObjectIdentifier) (mldsa.Parameters, error) {
	switch {
	case oid.Equal(oidMLDSA44):
		return mldsa.MLDSA44(), nil
	case oid.Equal(oidMLDSA65):
		return mldsa.MLDSA65(), nil
	case oid.Equal(oidMLDSA87):
		return mldsa.MLDSA87(), nil
	case oid.Equal(oidMLKEM768), oid.Equal(oidMLKEM1024), oid.Equal(oidX25519):
		return mldsa.Parameters{}, errors.New("this is an encryption key, which cannot be used for signatures; " +
			"an ML-DSA key is needed here (`openssl genpkey -algorithm ML-DSA-65`)")
	}
	return mldsa.Parameters{}, fmt.Errorf("unsupported key algorithm %v (want ML-DSA-44, ML-DSA-65 or ML-DSA-87)", oid)
}

// parseKeys parses every PEM block in data, all of which must be of the
// given type.
func parseKeys(data []byte, pemType string, parse func(der []byte) (pemKey, error)) ([]pemKey, error) {
	var keys []pemKey
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		if block.Type != pemType {
			return nil, fmt.Errorf("expected a %q PEM block, found %q", pemType, block.Type)
		}
		key, err := parse(block.Bytes)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM data found")
	}
	return keys, nil
}

func parsePublicKey(der []byte) (pemKey, error) {
	var spki struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &spki); err != nil || len(rest) != 0 {
		return pemKey{}, errors.New("malformed public key")
	}
	return pemKey{spki.Algo.Algorithm, spki.Key.RightAlign()}, nil
}

func parsePrivateKey(der []byte) (pemKey, error) {
	var p8 struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}
	if rest, err := asn1.Unmarshal(der, &p8); err != nil || len(rest) != 0 {
		return pemKey{}, errors.New("malformed private key")
	}
	return pemKey{p8.Algo.Algorithm, p8.Key}, nil
}

// seedFromPrivateKey extracts the seed from the privateKey field of an ML-KEM
// or ML-DSA PKCS#8 structure. Both algorithms use one of three encodings:
//
//	seed         [0] IMPLICIT OCTET STRING
//	expandedKey  OCTET STRING
//	both         SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
//
// OpenSSL writes "both" by default. Go only loads these keys from the seed,
// so the expanded-only form is rejected.
func seedFromPrivateKey(der []byte) ([]byte, error) {
	var v asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &v); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed private key")
	}
	switch {
	case v.Class == asn1.ClassContextSpecific && v.Tag == 0 && !v.IsCompound:
		return v.Bytes, nil
	case v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence:
		var both struct{ Seed, Expanded []byte }
		if _, err := asn1.Unmarshal(der, &both); err != nil {
			return nil, errors.New("malformed private key")
		}
		return both.Seed, nil
	case v.Class == asn1.ClassUniversal && v.Tag == asn1.TagOctetString:
		return nil, errors.New("private key is stored without its seed (expanded-only), which is not supported; " +
			"generate a new key with `openssl genpkey`, which keeps the seed by default")
	}
	return nil, errors.New("malformed private key")
}
