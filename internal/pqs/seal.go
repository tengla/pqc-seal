// Package pqs implements the pqs-safe file format: HPKE (RFC 9180) in base
// mode with HKDF-SHA256 and AES-256-GCM, optionally carrying an ML-DSA
// signature by the sender. The KEM is ML-KEM-768 or ML-KEM-1024, or the hybrid
// MLKEM768-X25519 (X-Wing), depending on the recipient's key.
//
// An encrypted file is laid out as:
//
//	magic (4 bytes) | KEM ID (2 bytes, big endian) | KEM ciphertext | AES-256-GCM ciphertext
//
// The six header bytes are also the HPKE info string, so they are
// authenticated along with the contents. The magic says what was encrypted:
//
//	"PQS1"  the plaintext
//	"PQS2"  signature length (2 bytes, big endian) | ML-DSA signature | plaintext
//
// The signature covers header | recipient's public key | plaintext. Signing
// before encrypting hides who the sender is from everyone but the recipient,
// and covering the recipient's key stops the recipient from re-encrypting the
// signed message to someone else and passing it off as addressed to them.
package pqs

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

const (
	magicPlain  = "PQS1"
	magicSigned = "PQS2"
	magicLen    = 4
)

var sigOptions = &mldsa.Options{Context: "pqs-safe"}

func header(magic string, kem hpke.KEM) []byte {
	return binary.BigEndian.AppendUint16([]byte(magic), kem.ID())
}

func kemName(id uint16) string {
	switch id {
	case hpke.MLKEM768().ID():
		return "ML-KEM-768"
	case hpke.MLKEM1024().ID():
		return "ML-KEM-1024"
	case hpke.MLKEM768X25519().ID():
		return "hybrid ML-KEM-768 + X25519"
	}
	return fmt.Sprintf("HPKE KEM 0x%04x", id)
}

func signedMessage(header []byte, recipient hpke.PublicKey, plaintext []byte) []byte {
	return slices.Concat(header, recipient.Bytes(), plaintext)
}

// Encrypt encrypts plaintext so that only the holder of the private key
// matching pk can read it. If signer is not nil, the plaintext is also signed
// with it.
func Encrypt(pk hpke.PublicKey, signer *mldsa.PrivateKey, plaintext []byte) ([]byte, error) {
	magic, payload := magicPlain, plaintext
	if signer != nil {
		magic = magicSigned
	}
	h := header(magic, pk.KEM())
	if signer != nil {
		sig, err := signer.Sign(nil, signedMessage(h, pk, plaintext), sigOptions)
		if err != nil {
			return nil, err
		}
		payload = binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(sig)+len(plaintext)), uint16(len(sig)))
		payload = append(payload, sig...)
		payload = append(payload, plaintext...)
	}
	sealed, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), h, payload)
	if err != nil {
		return nil, err
	}
	return append(h, sealed...), nil
}

// Decrypt reverses Encrypt. It returns an error, and no plaintext, if the
// file was encrypted for another key or was modified in any way.
//
// If verifier is not nil, the file must carry a valid signature by that key,
// or Decrypt fails. If verifier is nil, a signature is not checked; signed
// reports whether there was one.
func Decrypt(sk hpke.PrivateKey, verifier *mldsa.PublicKey, data []byte) (plaintext []byte, signed bool, err error) {
	if len(data) < magicLen+2 {
		return nil, false, errors.New("input is not a pqs-safe encrypted file")
	}
	magic := string(data[:magicLen])
	if magic != magicPlain && magic != magicSigned {
		return nil, false, errors.New("input is not a pqs-safe encrypted file")
	}
	signed = magic == magicSigned
	h := header(magic, sk.KEM())
	if !bytes.Equal(data[:len(h)], h) {
		return nil, false, fmt.Errorf("input was encrypted for a different kind of key (%s, this key is %s)",
			kemName(binary.BigEndian.Uint16(data[magicLen:])), kemName(sk.KEM().ID()))
	}
	payload, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), h, data[len(h):])
	if err != nil {
		return nil, false, errors.New("decryption failed: wrong key, or the file is corrupted")
	}
	if !signed {
		if verifier != nil {
			return nil, false, errors.New("the file is not signed")
		}
		return payload, false, nil
	}

	if len(payload) < 2 || len(payload)-2 < int(binary.BigEndian.Uint16(payload)) {
		return nil, false, errors.New("malformed signed file")
	}
	sigLen := int(binary.BigEndian.Uint16(payload))
	sig, plaintext := payload[2:2+sigLen], payload[2+sigLen:]
	if verifier != nil {
		if err := mldsa.Verify(verifier, signedMessage(h, sk.PublicKey(), plaintext), sig, sigOptions); err != nil {
			return nil, false, errors.New("signature verification failed: the file was not signed by this key")
		}
	}
	return plaintext, true, nil
}
