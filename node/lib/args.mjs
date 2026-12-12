// Argument checks shared by the two bindings (index.mjs and ffi.mjs).

import { Buffer } from 'node:buffer';

export function bytes(value, name) {
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  if (value instanceof Uint8Array) return value;
  throw new TypeError(`${name} must be a Buffer, Uint8Array or string`);
}

// An empty key is refused: the library reads a zero length as "no key", which
// would skip signing or verifying without saying so.
export function optionalBytes(value, name) {
  if (value === undefined || value === null) return null;
  const key = bytes(value, name);
  if (key.length === 0) throw new TypeError(`${name} is empty`);
  return key;
}
