// Command genkeys makes the key files of the quick start: a hybrid
// ML-KEM-768 + X25519 encryption key pair and an ML-DSA-65 signing key pair.
// The files are the same PEM that OpenSSL writes, so either can read the
// other's.
package main

import (
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

func main() {
	dir := flag.String("dir", ".", "directory to write the key files to")
	force := flag.Bool("force", false, "replace key files that are already there")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: genkeys [-dir DIR] [-force]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*dir, *force); err != nil {
		fmt.Fprintln(os.Stderr, "genkeys:", err)
		os.Exit(1)
	}
}

func run(dir string, force bool) error {
	hybridPrivate, hybridPublic, err := hybridKeyPair()
	if err != nil {
		return err
	}
	signingPrivate, signingPublic, err := signingKeyPair()
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		perm fs.FileMode
	}{
		{"hybrid-private.pem", hybridPrivate, 0o600},
		{"hybrid-public.pem", hybridPublic, 0o644},
		{"signing-private.pem", signingPrivate, 0o600},
		{"signing-public.pem", signingPublic, 0o644},
	}

	// A lost private key cannot be made again, and neither can what was
	// encrypted to it be read. So look for all four before writing any.
	if !force {
		for _, f := range files {
			path := filepath.Join(dir, f.name)
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("%s is already there; use -force to replace it", path)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	for _, f := range files {
		if err := writeFile(filepath.Join(dir, f.name), f.data, f.perm, force); err != nil {
			return err
		}
	}
	return nil
}

// hybridKeyPair makes an ML-KEM-768 key and an X25519 key, and returns each
// half of the pair as two PEM blocks, the ML-KEM one first.
func hybridKeyPair() (private, public []byte, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	xPrivate, err := x509.MarshalPKCS8PrivateKey(x)
	if err != nil {
		return nil, nil, err
	}
	xPublic, err := x509.MarshalPKIXPublicKey(x.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	kemPrivate, kemPublic, err := marshalMLKEM768(dk)
	if err != nil {
		return nil, nil, err
	}
	return slices.Concat(privatePEM(kemPrivate), privatePEM(xPrivate)),
		slices.Concat(publicPEM(kemPublic), publicPEM(xPublic)), nil
}

// signingKeyPair makes an ML-DSA-65 key and returns each half as PEM.
func signingKeyPair() (private, public []byte, err error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, nil, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(sk.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	return privatePEM(privateDER), publicPEM(publicDER), nil
}

// marshalMLKEM768 encodes an ML-KEM-768 key as PKCS#8 and as X.509
// SubjectPublicKeyInfo, which crypto/x509 does not do for ML-KEM yet.
//
// The private key is stored as its seed alone, the way crypto/x509 stores an
// ML-DSA key. OpenSSL stores the expanded key next to the seed by default,
// and reads either.
func marshalMLKEM768(dk *mlkem.DecapsulationKey768) (private, public []byte, err error) {
	algo := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}}

	// seed [0] IMPLICIT OCTET STRING
	seed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: dk.Bytes()})
	if err != nil {
		return nil, nil, err
	}
	private, err = asn1.Marshal(struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}{0, algo, seed})
	if err != nil {
		return nil, nil, err
	}

	ek := dk.EncapsulationKey().Bytes()
	public, err = asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{algo, asn1.BitString{Bytes: ek, BitLength: 8 * len(ek)}})
	if err != nil {
		return nil, nil, err
	}
	return private, public, nil
}

func privatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func publicPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// writeFile creates the named file with perm. It replaces a file that is
// already there only if replace is set, and then gives that one perm too.
func writeFile(path string, data []byte, perm fs.FileMode, replace bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if replace {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, perm)
	if err != nil {
		return err
	}
	if replace {
		if err := f.Chmod(perm); err != nil {
			f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
