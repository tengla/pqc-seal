# pqc-seal

Post-quantum file encryption for Node.js, with optional signatures.

A file is encrypted to the recipient's public key with HPKE (RFC 9180), using
ML-KEM-768, ML-KEM-1024, or the hybrid of ML-KEM-768 and X25519 (X-Wing), and
AES-256-GCM. The sender can sign it with ML-DSA. The implementation is Go's
standard library, linked into a native addon; files are interchangeable with
those of the `encrypt` and `decrypt` commands of the same project.

## Install

The package is not published to the npm registry. Pack it from a checkout of
the repository, and install the tarball:

```sh
cd pqc-seal/node
npm pack                    # builds the addon, tests it, writes pqc-seal-0.1.0.tgz

cd /path/to/your/project
npm install /path/to/pqc-seal/node/pqc-seal-0.1.0.tgz
```

Packing needs Go and a C compiler; see [Building](#building). The tarball
carries the addons that were built, so the project it is installed in needs
neither, as long as it runs on one of those platforms. Node.js 18 or later.

## Use

```js
import { readFileSync } from 'node:fs';
import { encrypt, decrypt } from 'pqc-seal';

const sealed = encrypt('attack at dawn', {
  key: readFileSync('hybrid-public.pem'),
  sign: readFileSync('signing-private.pem'),    // optional
});

const { plaintext, signed, verified } = decrypt(sealed, {
  key: readFileSync('hybrid-private.pem'),
  verify: readFileSync('signing-public.pem'),   // optional
});
```

### `encrypt(data, { key, sign })`

Returns the encrypted file as a `Buffer`. `data` is a `Buffer`, `Uint8Array`
or string (encoded as UTF-8). `key` is the recipient's public key. `sign`, if
given, is your ML-DSA private key, and the file is signed with it.

### `decrypt(data, { key, verify })`

Returns `{ plaintext, signed, verified }`. `key` is your private key. It
throws if the file was encrypted for another key or was modified.

`verify`, if given, is the sender's ML-DSA public key, and `decrypt` throws
unless the file carries a valid signature by it. **Without `verify` a signature
is not checked**, and anyone who has your public key could have made the file:
`signed` then only says that a signature was present, and `verified` is false.

Both functions are synchronous and run on the calling thread.

The package is an ES module. From CommonJS, `require('pqc-seal')` works on
Node.js 22.12 or later; on older versions use `await import('pqc-seal')`.

## Keys

Keys are PEM, as a `Buffer`, `Uint8Array` or string: public keys as X.509
SubjectPublicKeyInfo, private keys as unencrypted PKCS#8. OpenSSL 3.5 or later
writes them:

```sh
# Encryption: hybrid ML-KEM-768 + X25519. Each file holds both keys.
openssl genpkey -algorithm ML-KEM-768 -out hybrid-private.pem
openssl pkey -in hybrid-private.pem -pubout -out hybrid-public.pem
openssl genpkey -algorithm X25519 -out x.pem
openssl pkey -in x.pem -pubout >> hybrid-public.pem
cat x.pem >> hybrid-private.pem && rm x.pem

# Signing
openssl genpkey -algorithm ML-DSA-65 -out signing-private.pem
openssl pkey -in signing-private.pem -pubout -out signing-public.pem
```

A file with a single ML-KEM-768 or ML-KEM-1024 key selects that algorithm on
its own, without X25519. Signing keys are ML-DSA-44, ML-DSA-65 or ML-DSA-87.

`crypto.generateKeyPairSync` of Node.js 24.7 or later makes the same keys, with
`{ type: 'spki', format: 'pem' }` and `{ type: 'pkcs8', format: 'pem' }` as
the encodings.

## Building

The addon is built from a checkout of the repository, since the Go code lives
outside this package. It needs Go, a C compiler and the Node.js headers.

```sh
npm run build                  # prebuilds/<platform>-<arch>/pqc.node, for this machine
npm run build -- --arch x64    # for another CPU
npm test
npm pack                       # builds for this machine, tests, and writes the tarball
```

`npm pack` includes every addon that is in `prebuilds/` at the time, so build
each platform you want in the tarball first, on macOS and on Linux. The addon uses Node-API only, so one build per platform works on every
supported Node.js version. A Linux build is tied to the C library it was built
against (glibc or musl). Windows is not supported.

The `build` workflow on GitHub builds and tests the Linux addons for x64 and
arm64 on every push, and keeps them as the artifacts `addon-linux-x64` and
`addon-linux-arm64`; unpack those into `prebuilds/`.

On a platform without a prebuilt addon, importing the package throws. To use
an addon you built yourself, set `PQC_SEAL_ADDON` to the path of its
`pqc.node`.

## License

MIT, see `LICENSE`. The prebuilt addons contain the Go runtime and standard
library, under the BSD license in `THIRD_PARTY_NOTICES`.
