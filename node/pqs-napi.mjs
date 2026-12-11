// Node.js bindings for pqs-safe as a Node-API addon: the same interface as
// pqs.mjs, without the experimental node:ffi module, so it also runs on
// Node.js versions before 26.
//
// Build the addon first with `task build-napi`. It is looked for at
// ../dist/pqs.node; set PQS_SAFE_ADDON to load it from elsewhere.
//
//   import { readFileSync } from 'node:fs';
//   import { encrypt, decrypt } from './node/pqs-napi.mjs';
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
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const addonPath = process.env.PQS_SAFE_ADDON ??
  fileURLToPath(new URL('../dist/pqs.node', import.meta.url));

// The addon is pqs_napi.c. Its functions take (key, sign or verify, data).
const addon = createRequire(import.meta.url)(addonPath);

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
  return addon.encrypt(bytes(key, 'options.key'), optionalBytes(sign, 'options.sign'), input);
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
  const verifyPEM = optionalBytes(verify, 'options.verify');
  const { plaintext, signed } = addon.decrypt(bytes(key, 'options.key'), verifyPEM, input);
  return { plaintext, signed, verified: signed && verifyPEM !== null };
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
