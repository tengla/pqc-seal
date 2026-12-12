// Encrypts and signs a short message, then decrypts and verifies it again.
// Run it from the directory with the key files of `task genkeys`.

import { readFileSync } from 'node:fs';
import { encrypt, decrypt } from 'pqs-safe';

const sealed = encrypt('attack at dawn', {
  key: readFileSync('hybrid-public.pem'),
  sign: readFileSync('signing-private.pem'),    // optional
});

const { plaintext, signed, verified } = decrypt(sealed, {
  key: readFileSync('hybrid-private.pem'),
  verify: readFileSync('signing-public.pem'),   // optional
});

console.log(plaintext.toString());
console.log(signed, verified);
