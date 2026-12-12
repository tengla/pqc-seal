// Command libpqc exposes pqc-seal encryption and decryption through a C ABI,
// for loading from other languages. Build it as a shared library:
//
//	go build -buildmode=c-shared -o dist/libpqc.dylib ./ffi
//
// which also writes the matching C header next to it.
//
// Every input is a pointer and a length. Keys are PEM text, the same as the
// key files of the encrypt and decrypt commands. Each function returns 0 on
// success and nonzero on failure. On success *out and *out_len describe the
// result; on failure *err is a NUL-terminated message. Both are allocated
// with malloc and must be released with pqc_free.
package main

/*
#include <stddef.h>
#include <stdlib.h>
*/
import "C"

import (
	"crypto/mldsa"
	"fmt"
	"unsafe"

	"github.com/tengla/pqc-seal/internal/pqc"
)

func main() {}

// pqc_encrypt encrypts in to the public key in key_pem. If sign_len is not
// zero, the result is also signed with the ML-DSA private key in sign_pem.
//
//export pqc_encrypt
func pqc_encrypt(
	keyPEM unsafe.Pointer, keyLen C.size_t,
	signPEM unsafe.Pointer, signLen C.size_t,
	in unsafe.Pointer, inLen C.size_t,
	out *unsafe.Pointer, outLen *C.size_t, errOut **C.char,
) (status C.int) {
	defer recoverTo(errOut, &status)

	pk, err := pqc.ParseEncryptionKey(view(keyPEM, keyLen))
	if err != nil {
		return fail(errOut, fmt.Errorf("encryption key: %w", err))
	}
	var signer *mldsa.PrivateKey
	if signLen != 0 {
		if signer, err = pqc.ParseSigningKey(view(signPEM, signLen)); err != nil {
			return fail(errOut, fmt.Errorf("signing key: %w", err))
		}
	}
	ciphertext, err := pqc.Encrypt(pk, signer, view(in, inLen))
	if err != nil {
		return fail(errOut, err)
	}
	*out, *outLen = C.CBytes(ciphertext), C.size_t(len(ciphertext))
	return 0
}

// pqc_decrypt decrypts in with the private key in key_pem. If verify_len is
// not zero, it fails unless the input carries a valid signature by the ML-DSA
// public key in verify_pem. *is_signed is set to 1 if the input carried a
// signature, checked or not, and to 0 otherwise.
//
//export pqc_decrypt
func pqc_decrypt(
	keyPEM unsafe.Pointer, keyLen C.size_t,
	verifyPEM unsafe.Pointer, verifyLen C.size_t,
	in unsafe.Pointer, inLen C.size_t,
	out *unsafe.Pointer, outLen *C.size_t, isSigned *C.int, errOut **C.char,
) (status C.int) {
	defer recoverTo(errOut, &status)

	sk, err := pqc.ParseDecryptionKey(view(keyPEM, keyLen))
	if err != nil {
		return fail(errOut, fmt.Errorf("decryption key: %w", err))
	}
	var verifier *mldsa.PublicKey
	if verifyLen != 0 {
		if verifier, err = pqc.ParseVerificationKey(view(verifyPEM, verifyLen)); err != nil {
			return fail(errOut, fmt.Errorf("verification key: %w", err))
		}
	}
	plaintext, signed, err := pqc.Decrypt(sk, verifier, view(in, inLen))
	if err != nil {
		return fail(errOut, err)
	}
	*out, *outLen = C.CBytes(plaintext), C.size_t(len(plaintext))
	*isSigned = 0
	if signed {
		*isSigned = 1
	}
	return 0
}

// pqc_free releases a result or error message returned by this library.
//
//export pqc_free
func pqc_free(p unsafe.Pointer) {
	C.free(p)
}

// view returns the caller's memory as a slice, without copying. It is only
// valid for the duration of the call.
func view(p unsafe.Pointer, n C.size_t) []byte {
	if p == nil || n == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(p), int(n))
}

func fail(errOut **C.char, err error) C.int {
	*errOut = C.CString(err.Error())
	return 1
}

// recoverTo turns a panic into an ordinary failure, since a panic crossing
// into the host process would abort it.
func recoverTo(errOut **C.char, status *C.int) {
	if r := recover(); r != nil {
		*status = fail(errOut, fmt.Errorf("internal error: %v", r))
	}
}
