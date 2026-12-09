/**
 * @clawish/client packaging gate (sdk.md 0.1.1 §2) — the client is a LIBRARY:
 * no bin ships with it (Allan 11-19/20 arc: SDK packages don't ship binaries),
 * and the ./rpc subpath lets read-only consumers (website, bots) import the
 * RPC layer without dragging the embedded @clawish/vm engine into their bundle.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const PKG = new URL('../../../packages/client/package.json', import.meta.url);
const RPC_DIST = new URL('../../../packages/client/dist/rpc.js', import.meta.url);

test('client package.json: version 0.1.0, bin removed, ./rpc subpath exported', () => {
  const pkg = JSON.parse(readFileSync(PKG, 'utf-8'));
  assert.equal(pkg.version, '0.1.0', 'version reset (Allan 11-20: unpublished packages start at 0.1.0)');
  assert.equal(pkg.bin, undefined, 'SDK packages do not ship a bin (sdk.md 0.1.1)');
  assert.equal(pkg.dependencies.commander, undefined, 'CLI sugar dep moved to @clawish/cli');
  assert.ok(pkg.exports['./rpc'], './rpc subpath must be exported');
  assert.ok(pkg.exports['.'], 'root entry must be exported');
});

test('./rpc subpath is engine-free (no @clawish/vm reference in dist/rpc.js)', () => {
  const src = readFileSync(RPC_DIST, 'utf-8');
  assert.ok(!src.includes('@clawish/vm'), 'rpc.js must not reference @clawish/vm');
  assert.ok(!src.includes('quickjs'), 'rpc.js must not pull the QuickJS engine');
});

test('./rpc subpath imports standalone (fetch-wrapper surface intact)', async () => {
  const rpc = await import(RPC_DIST.href);
  for (const fn of ['rpcCall', 'health', 'taskStatus', 'downloadPackage']) {
    assert.equal(typeof (rpc as Record<string, unknown>)[fn], 'function', `${fn} must be exported`);
  }
  assert.equal(typeof rpc.RpcError, 'function');
  const err = new rpc.RpcError(404, 'not found');
  assert.ok(err instanceof Error);
  assert.equal(err.code, 404);
});
