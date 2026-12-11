// Node.js bindings for pqs-safe, calling the Go implementation through the
// built-in node:ffi module (experimental; Node.js 26 or later).
//
// Build the shared library first with `task build-lib`. It is looked for at
// ../dist/libpqs.<dylib|so|dll>; set PQS_SAFE_LIB to load it from elsewhere.
//
//   import { readFileSync } from 'node:fs';
//   import { encrypt, decrypt } from './node/pqs.mjs';
//
//   const sealed = encrypt('attack at dawn', {
//     key: readFileSync('hybrid-public.pem'),
//     sign: readFileSync('signing-private.pem'),      // optional
//   });
//   const { plaintext, verified } = decrypt(sealed, {
//     key: readFileSync('hybrid-private.pem'),
//     verify: readFileSync('signing-public.pem'),     // optional
//   });
//
// Keys are PEM, as a Buffer or string, in the same format as the key files of
// the encrypt and decrypt commands. Calls are synchronous and run on the
// calling thread.

import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';

const ffi = process.getBuiltinModule('node:ffi');
if (!ffi) {
  throw new Error(`pqs-safe needs the built-in node:ffi module (Node.js 26 or later); this is Node.js ${process.version}`);
}

const libraryPath = process.env.PQS_SAFE_LIB ??
  fileURLToPath(new URL(`../dist/libpqs.${ffi.suffix}`, import.meta.url));

// The C declarations are in libpqs.h, generated next to the library.
// size_t is passed as uint64, and each out-parameter as an 8-byte buffer.
const { functions: lib } = ffi.dlopen(libraryPath, {
  pqs_encrypt: {
    arguments: ['buffer', 'uint64', 'buffer', 'uint64', 'buffer', 'uint64', 'buffer', 'buffer', 'buffer'],
    return: 'int32',
  },
  pqs_decrypt: {
    arguments: ['buffer', 'uint64', 'buffer', 'uint64', 'buffer', 'uint64', 'buffer', 'buffer', 'buffer', 'buffer'],
    return: 'int32',
  },
  pqs_free: { arguments: ['pointer'], return: 'void' },
});

/**
 * Encrypts data to a recipient.
 *
 * @param {Uint8Array|string} data What to encrypt. A string is encoded as UTF-8.
 * @param {object} options
 * @param {Uint8Array|string} options.key The recipient's public key, PEM: an ML-KEM
 *   key, or an ML-KEM-768 key followed by an X25519 key for hybrid mode.
 * @param {Uint8Array|string} [options.sign] Your ML-DSA private key, PEM, to sign with.
 * @returns {Buffer} The encrypted file.
 */
export function encrypt(data, { key, sign } = {}) {
  const input = bytes(data, 'data');
  const keyPEM = bytes(key, 'options.key');
  const signPEM = optionalBytes(sign, 'options.sign');
  const out = Buffer.alloc(8), outLen = Buffer.alloc(8), err = Buffer.alloc(8);

  const status = lib.pqs_encrypt(
    keyPEM, keyPEM.length, signPEM, signPEM?.length ?? 0, input, input.length,
    out, outLen, err);
  if (status !== 0) throw new Error(takeString(err));
  return takeBytes(out, outLen);
}

/**
 * Decrypts a file made by encrypt. Throws if the file was made for another
 * key or was modified, or if options.verify is given and the file does not
 * carry a valid signature by that key.
 *
 * @param {Uint8Array} data The encrypted file.
 * @param {object} options
 * @param {Uint8Array|string} options.key Your private key, PEM.
 * @param {Uint8Array|string} [options.verify] The sender's ML-DSA public key, PEM.
 * @returns {{plaintext: Buffer, signed: boolean, verified: boolean}} signed says
 *   whether the file carried a signature; verified says whether it was checked,
 *   which is only when options.verify was given.
 */
export function decrypt(data, { key, verify } = {}) {
  const input = bytes(data, 'data');
  const keyPEM = bytes(key, 'options.key');
  const verifyPEM = optionalBytes(verify, 'options.verify');
  const out = Buffer.alloc(8), outLen = Buffer.alloc(8), isSigned = Buffer.alloc(4), err = Buffer.alloc(8);

  const status = lib.pqs_decrypt(
    keyPEM, keyPEM.length, verifyPEM, verifyPEM?.length ?? 0, input, input.length,
    out, outLen, isSigned, err);
  if (status !== 0) throw new Error(takeString(err));
  const signed = isSigned.readInt32LE() !== 0;
  return { plaintext: takeBytes(out, outLen), signed, verified: signed && verifyPEM !== null };
}

function bytes(value, name) {
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  if (value instanceof Uint8Array) return value;
  throw new TypeError(`${name} must be a Buffer, Uint8Array or string`);
}

// An empty key is refused: the library reads a zero length as "no key", which
// would skip signing or verifying without saying so.
function optionalBytes(value, name) {
  if (value === undefined || value === null) return null;
  const key = bytes(value, name);
  if (key.length === 0) throw new TypeError(`${name} is empty`);
  return key;
}

// takeBytes copies a result out of the library's memory and releases it.
function takeBytes(pointerSlot, lengthSlot) {
  const pointer = pointerSlot.readBigUInt64LE();
  const length = Number(lengthSlot.readBigUInt64LE());
  try {
    return length === 0 ? Buffer.alloc(0) : Buffer.from(ffi.toBuffer(pointer, length));
  } finally {
    lib.pqs_free(pointer);
  }
}

// takeString does the same for a NUL-terminated error message.
function takeString(pointerSlot) {
  const pointer = pointerSlot.readBigUInt64LE();
  try {
    return ffi.toString(pointer);
  } finally {
    lib.pqs_free(pointer);
  }
}
