// Builds the Node-API addon into prebuilds/<platform>-<arch>/pqs.node:
//
//   node scripts/build.mjs [--arch arm64|x64]
//
// It needs Go, a C compiler ($CC, or cc) and the Node.js headers, and must be
// run from a checkout of the repository, since the Go code is outside this
// package. The addon uses Node-API only, so one build works on every Node.js
// version the package supports.
//
// --arch builds for another CPU than this one. On macOS that works as is; on
// Linux, set CC to a cross compiler for it.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const packageDir = fileURLToPath(new URL('..', import.meta.url));
const repoDir = resolve(packageDir, '..');

const { values: { arch } } = parseArgs({ options: { arch: { type: 'string', default: process.arch } } });
const goarch = { arm64: 'arm64', x64: 'amd64' }[arch];
if (!goarch) fail(`unsupported --arch ${arch} (want arm64 or x64)`);

let ccFlags;
switch (process.platform) {
  case 'darwin':
    // Node.js itself provides the napi_* symbols when it loads the addon.
    ccFlags = ['-bundle', '-undefined', 'dynamic_lookup', '-arch', arch === 'x64' ? 'x86_64' : 'arm64'];
    // Without this the addon would only load on the macOS version it was built
    // on, or later. 13 is the oldest that Go 1.27 supports.
    process.env.MACOSX_DEPLOYMENT_TARGET ??= '13.0';
    break;
  case 'linux':
    ccFlags = ['-shared', '-fPIC'];
    break;
  default:
    fail(`building on ${process.platform} is not supported`);
}

// Where the official builds of Node.js keep their headers.
const nodeInclude = process.env.PQS_SAFE_NODE_INCLUDE ?? resolve(process.execPath, '../../include/node');
if (!existsSync(join(nodeInclude, 'node_api.h'))) {
  fail(`node_api.h not found in ${nodeInclude}; set PQS_SAFE_NODE_INCLUDE to the directory that has it`);
}

const outDir = join(packageDir, 'prebuilds', `${process.platform}-${arch}`);
const out = join(outDir, 'pqs.node');
const workDir = mkdtempSync(join(tmpdir(), 'pqs-safe-build-'));
try {
  // The Go code as a static library, with its C header libpqs.h next to it.
  const archive = join(workDir, 'libpqs.a');
  run('go', ['build', '-buildmode=c-archive', '-trimpath', '-o', archive, './ffi'], {
    cwd: repoDir,
    env: { ...process.env, CGO_ENABLED: '1', GOARCH: goarch },
  });

  mkdirSync(outDir, { recursive: true });
  run(process.env.CC ?? 'cc', [
    '-O2', '-Wall', ...ccFlags, `-I${nodeInclude}`, `-I${workDir}`,
    '-o', out, join(packageDir, 'src', 'pqs_napi.c'), archive,
    ...(process.platform === 'linux' ? ['-lpthread'] : []),
  ]);
} finally {
  rmSync(workDir, { recursive: true, force: true });
}
console.log(`built ${out}`);

function run(command, args, options) {
  try {
    execFileSync(command, args, { stdio: 'inherit', ...options });
  } catch (err) {
    fail(err.code === 'ENOENT' ? `${command} not found on PATH` : `${command} failed`);
  }
}

function fail(message) {
  console.error(`build: ${message}`);
  process.exit(1);
}
