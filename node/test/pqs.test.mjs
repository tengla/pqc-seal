// Tests of the package as its users import it. Run with `npm test`, after
// `npm run build`.
//
// The keys are generated with node:crypto, which has ML-KEM and ML-DSA from
// Node.js 24.7; on older versions the tests are skipped.

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';

import { decrypt, encrypt } from 'pqs-safe';

function keyPair(algorithm) {
  return generateKeyPairSync(algorithm, {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

let keys;
try {
  const kem = keyPair('ml-kem-768'), x = keyPair('x25519');
  keys = {
    kem,
    kem1024: keyPair('ml-kem-1024'),
    // A hybrid key file is the ML-KEM-768 key followed by the X25519 key.
    hybrid: { publicKey: kem.publicKey + x.publicKey, privateKey: kem.privateKey + x.privateKey },
    signing: keyPair('ml-dsa-65'),
    otherSigning: keyPair('ml-dsa-65'),
  };
} catch {
  // Left undefined: this Node.js cannot generate the keys.
}
const options = { skip: keys ? false : `Node.js ${process.version} cannot generate ML-KEM and ML-DSA keys` };

const message = 'attack at dawn';

test('round trip', options, async (t) => {
  for (const name of ['kem', 'kem1024', 'hybrid']) {
    await t.test(name, () => {
      const sealed = encrypt(message, { key: keys[name].publicKey });
      assert.ok(Buffer.isBuffer(sealed));
      const result = decrypt(sealed, { key: keys[name].privateKey });
      assert.equal(result.plaintext.toString(), message);
      assert.equal(result.signed, false);
      assert.equal(result.verified, false);
    });
  }
});

test('accepts keys and data as Buffer, Uint8Array or string', options, () => {
  const data = new Uint8Array(Buffer.from(message));
  const sealed = encrypt(data, { key: Buffer.from(keys.kem.publicKey) });
  const { plaintext } = decrypt(new Uint8Array(sealed), { key: new Uint8Array(Buffer.from(keys.kem.privateKey)) });
  assert.deepEqual(plaintext, Buffer.from(message));
});

test('empty and large data', options, () => {
  for (const data of [Buffer.alloc(0), Buffer.alloc(1 << 20, 'x')]) {
    const sealed = encrypt(data, { key: keys.hybrid.publicKey });
    assert.deepEqual(decrypt(sealed, { key: keys.hybrid.privateKey }).plaintext, data);
  }
});

test('signed round trip', options, () => {
  const sealed = encrypt(message, { key: keys.hybrid.publicKey, sign: keys.signing.privateKey });

  const verified = decrypt(sealed, { key: keys.hybrid.privateKey, verify: keys.signing.publicKey });
  assert.equal(verified.plaintext.toString(), message);
  assert.equal(verified.signed, true);
  assert.equal(verified.verified, true);

  const unchecked = decrypt(sealed, { key: keys.hybrid.privateKey });
  assert.equal(unchecked.signed, true);
  assert.equal(unchecked.verified, false);
});

test('a signature by another key is refused', options, () => {
  const sealed = encrypt(message, { key: keys.kem.publicKey, sign: keys.signing.privateKey });
  assert.throws(
    () => decrypt(sealed, { key: keys.kem.privateKey, verify: keys.otherSigning.publicKey }),
    /signature verification failed/);
});

test('an unsigned file is refused when a signature is required', options, () => {
  const sealed = encrypt(message, { key: keys.kem.publicKey });
  assert.throws(
    () => decrypt(sealed, { key: keys.kem.privateKey, verify: keys.signing.publicKey }),
    /not signed/);
});

test('a modified file is refused', options, () => {
  const sealed = encrypt(message, { key: keys.kem.publicKey });
  sealed[sealed.length - 1] ^= 1;
  assert.throws(() => decrypt(sealed, { key: keys.kem.privateKey }), /decryption failed/);
});

test('the wrong key is refused', options, () => {
  const sealed = encrypt(message, { key: keys.kem.publicKey });
  assert.throws(() => decrypt(sealed, { key: keyPair('ml-kem-768').privateKey }), /decryption failed/);
  assert.throws(() => decrypt(sealed, { key: keys.kem1024.privateKey }), /different kind of key/);
});

test('bad arguments throw a TypeError', () => {
  assert.throws(() => encrypt(message), TypeError);
  assert.throws(() => encrypt(42, { key: 'x' }), TypeError);
  assert.throws(() => encrypt(message, { key: 'x', sign: '' }), /options\.sign is empty/);
  assert.throws(() => decrypt(Buffer.alloc(8), { key: 'x', verify: Buffer.alloc(0) }), /options\.verify is empty/);
});

test('a key that is not PEM is refused', () => {
  assert.throws(() => encrypt(message, { key: 'not a key' }), /encryption key/);
});
