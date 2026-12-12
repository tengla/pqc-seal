// Node.js bindings for pqs-safe: the Go implementation, linked into a
// Node-API addon (src/pqs_napi.c).
//
//   import { readFileSync } from 'node:fs';
//   import { encrypt, decrypt } from 'pqs-safe';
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
//
// The addon is looked for at prebuilds/<platform>-<arch>/pqs.node, where
// `npm run build` puts it; set PQS_SAFE_ADDON to load it from elsewhere.

import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import { bytes, optionalBytes } from './lib/args.mjs';

// The addon's functions take (key, sign or verify, data).
const addon = createRequire(import.meta.url)(addonPath());

function addonPath() {
  if (process.env.PQS_SAFE_ADDON) return process.env.PQS_SAFE_ADDON;
  const target = `${process.platform}-${process.arch}`;
  const path = fileURLToPath(new URL(`./prebuilds/${target}/pqs.node`, import.meta.url));
  if (!existsSync(path)) {
    throw new Error(`pqs-safe has no prebuilt addon for ${target}. ` +
      'Build one from the source repository with `npm run build`, and point PQS_SAFE_ADDON at the pqs.node it writes.');
  }
  return path;
}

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
