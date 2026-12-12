# pqs-safe

Post-quantum file encryption, with optional signatures.

A file is encrypted to the recipient's public key, so that only the holder of
the matching private key can read it, and the sender can sign it so that the
recipient knows who made it. The algorithms are the NIST post-quantum
standards, from Go's standard library:

- **Encryption:** HPKE (RFC 9180) with ML-KEM-768, ML-KEM-1024, or the hybrid
  of ML-KEM-768 and X25519 (X-Wing), which stays secure as long as either of
  the two does. HKDF-SHA256 and AES-256-GCM.
- **Signatures:** ML-DSA-44, ML-DSA-65 or ML-DSA-87.

It comes as two commands, `encrypt` and `decrypt`, as an
[npm package](node/README.md) for Node.js, and as a C library.

This code has not had an independent security review.

## Quick start

You need Go 1.27.5 or later, and OpenSSL 3.5 or later to make keys.

```sh
go build -o dist/ ./cmd/...        # dist/encrypt and dist/decrypt
```

Make a hybrid encryption key pair and a signing key pair:

```sh
openssl genpkey -algorithm ML-KEM-768 -out hybrid-private.pem
openssl pkey -in hybrid-private.pem -pubout -out hybrid-public.pem
openssl genpkey -algorithm X25519 -out x.pem
openssl pkey -in x.pem -pubout >> hybrid-public.pem
cat x.pem >> hybrid-private.pem && rm x.pem

openssl genpkey -algorithm ML-DSA-65 -out signing-private.pem
openssl pkey -in signing-private.pem -pubout -out signing-public.pem
```

Encrypt and sign a file, then decrypt it and check the signature:

```sh
dist/encrypt -key hybrid-public.pem -sign signing-private.pem -in secret.txt -out secret.txt.pqs
dist/decrypt -key hybrid-private.pem -verify signing-public.pem -in secret.txt.pqs -out secret.txt
```

## Commands

```
encrypt -key kem-public.pem [-sign my-private.pem] [-in FILE] [-out FILE]
decrypt -key kem-private.pem [-verify my-public.pem] [-in FILE] [-out FILE]
```

Without `-in` and `-out` they read standard input and write standard output:

```sh
tar cz documents | encrypt -key kem-public.pem > documents.tgz.pqs
decrypt -key kem-private.pem < documents.tgz.pqs | tar xz
```

`decrypt` writes nothing unless the whole file authenticates and, with
`-verify`, the signature checks out. The decrypted file is created readable
by its owner only. The whole file is held in memory.

`completions/_pqs_safe` is a zsh completion for both commands; the file says
how to load it.

## Keys

Keys are PEM files as OpenSSL writes them: public keys as X.509
SubjectPublicKeyInfo, private keys as unencrypted PKCS#8.

| Key file holds                         | Used as                                   |
| -------------------------------------- | ----------------------------------------- |
| One ML-KEM-768 or ML-KEM-1024 key      | Encryption with that algorithm on its own |
| An ML-KEM-768 key and an X25519 key    | Hybrid encryption (X-Wing)                |
| One ML-DSA-44, -65 or -87 key          | Signing                                   |

OpenSSL has no combined hybrid key, so a hybrid key file is the two PEM
blocks one after the other, in either order.

Private keys are not protected by a passphrase; anyone who can read the file
can use the key.

## What signing adds

Anyone who has your public key can encrypt a file to you. Encryption alone
therefore says nothing about who made a file, only that it was not changed
afterwards.

With `-sign`, the sender signs the file, and with `-verify`, `decrypt` fails
unless the file carries a valid signature by that key. **Without `-verify` a
signature is not checked**, and unsigned files are accepted; `decrypt` prints
a warning when it skips a signature.

The signature is made before encrypting and is encrypted with the file, so
only the recipient can see who signed. It also covers the recipient's public
key, so the recipient cannot re-encrypt a signed file to someone else and pass
it off as addressed to them.

Not provided: forward secrecy (whoever gets the private key can read every
file ever encrypted to it), and hiding the size of the file.

## File format

```
magic (4 bytes) | KEM ID (2 bytes, big endian) | KEM ciphertext | AES-256-GCM ciphertext
```

The six header bytes are also the HPKE `info` string, so they are
authenticated along with the contents. The KEM ID is the HPKE one: `0x0041`
ML-KEM-768, `0x0042` ML-KEM-1024, `0x647a` X-Wing. The magic says what was
encrypted:

| Magic  | Encrypted contents                                                    |
| ------ | --------------------------------------------------------------------- |
| `PQS1` | The plaintext                                                         |
| `PQS2` | Signature length (2 bytes, big endian), ML-DSA signature, plaintext   |

The signature is over header, recipient's public key and plaintext, with the
ML-DSA context string `pqs-safe`.

An encrypted file is 1142 bytes larger than the plaintext with a hybrid key
(1110 with ML-KEM-768, 1590 with ML-KEM-1024), and an ML-DSA-65 signature
adds 3311 more.

## Node.js

```js
import { readFileSync } from 'node:fs';
import { encrypt, decrypt } from 'pqs-safe';

const sealed = encrypt('attack at dawn', {
  key: readFileSync('hybrid-public.pem'),
  sign: readFileSync('signing-private.pem'),
});
const { plaintext, verified } = decrypt(sealed, {
  key: readFileSync('hybrid-private.pem'),
  verify: readFileSync('signing-public.pem'),
});
```

The package is in [`node/`](node/README.md): the same Go code, linked into a
native addon. Files are interchangeable with those of the commands.

## C library

`ffi/` exports the same two operations with a C interface, for use from other
languages. Keys are passed as PEM contents instead of file paths.

```sh
go build -buildmode=c-shared -o dist/libpqs.so ./ffi     # also writes dist/libpqs.h
```

```c
int  pqs_encrypt(void *key_pem, size_t key_len, void *sign_pem, size_t sign_len,
                 void *in, size_t in_len, void **out, size_t *out_len, char **err);
int  pqs_decrypt(void *key_pem, size_t key_len, void *verify_pem, size_t verify_len,
                 void *in, size_t in_len, void **out, size_t *out_len, int *is_signed, char **err);
void pqs_free(void *p);
```

Both return 0 on success, with the result in `*out`, and nonzero on failure,
with a message in `*err`. Release either with `pqs_free`. A `sign_len` or
`verify_len` of zero means no signing or no signature check.

## Repository

| Path            | What                                                          |
| --------------- | ------------------------------------------------------------- |
| `internal/pqs/` | The implementation: file format, key parsing                  |
| `cmd/`          | The `encrypt` and `decrypt` commands, and a benchmark program |
| `ffi/`          | The C interface                                               |
| `node/`         | The npm package                                               |
| `completions/`  | zsh completion                                                |

[Task](https://taskfile.dev) runs the common steps; `task --list-all` shows them.

| Task                                   | Does                                               |
| -------------------------------------- | -------------------------------------------------- |
| `task genkeys`                         | Make the key files of the quick start              |
| `task build`                           | Build the commands into `dist/`                    |
| `task test`                            | Run the Go tests (`go test ./...`)                 |
| `task encrypt IN=file`, `task decrypt` | Encrypt and sign, or decrypt and verify, with them |
| `task build-lib`                       | Build the C library into `dist/`                   |
| `task build-napi`, `task test-node`    | Build and test the npm package                     |
| `task pack-node`                       | Pack the npm package                               |

## License

[MIT](LICENSE). Built binaries also contain the Go runtime and standard
library, under [Go's BSD license](node/THIRD_PARTY_NOTICES).
