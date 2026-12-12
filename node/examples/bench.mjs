// Times encrypt and decrypt through one of the two Node.js bindings:
//
//   node node/examples/bench.mjs napi
//   node --experimental-ffi node/examples/bench.mjs ffi
//
// Run it from the directory with the key files of `task genkeys`. Each binding
// is run in its own process, since each one loads its own copy of the Go
// runtime. The time printed is the median of several rounds, per call.

import { readFileSync } from 'node:fs';

const backend = process.argv[2];
if (backend !== 'napi' && backend !== 'ffi') {
  console.error('usage: node bench.mjs napi|ffi');
  process.exit(2);
}
const { encrypt, decrypt } = await import(backend === 'napi' ? '../index.mjs' : '../ffi.mjs');

const key = readFileSync('hybrid-public.pem');
const privateKey = readFileSync('hybrid-private.pem');
const sign = readFileSync('signing-private.pem');
const verify = readFileSync('signing-public.pem');

const rounds = 7;

function time(name, calls, fn) {
  for (let i = 0; i < calls / 5; i++) fn(); // warm up
  const perCall = [];
  for (let r = 0; r < rounds; r++) {
    const start = process.hrtime.bigint();
    for (let i = 0; i < calls; i++) fn();
    perCall.push(Number(process.hrtime.bigint() - start) / calls / 1000);
  }
  perCall.sort((a, b) => a - b);
  const median = perCall[rounds >> 1];
  console.log(`${backend.padEnd(5)} ${name.padEnd(32)} ${median.toFixed(1).padStart(9)} µs/call`);
}

for (const [label, size, calls] of [['14 B', 14, 2000], ['64 KiB', 64 << 10, 1000], ['8 MiB', 8 << 20, 20]]) {
  const data = Buffer.alloc(size, 'attack at dawn');
  const sealed = encrypt(data, { key });
  const sealedSigned = encrypt(data, { key, sign });

  time(`encrypt ${label}`, calls, () => encrypt(data, { key }));
  time(`decrypt ${label}`, calls, () => decrypt(sealed, { key: privateKey }));
  time(`encrypt + sign ${label}`, calls / 2, () => encrypt(data, { key, sign }));
  time(`decrypt + verify ${label}`, calls / 2, () => decrypt(sealedSigned, { key: privateKey, verify }));
}
