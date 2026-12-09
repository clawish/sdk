/**
 * @clawish/cli smoke tests (sdk.md 0.1.1 §6) — spawn the bin, assert exit
 * codes + output shapes. No network: RPC-touching commands are covered at
 * the library layer (tests/unit/client/*); here we pin the sugar contract:
 * the bin exists, help renders, validation failures exit 1, local-only
 * commands work offline.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../../../packages/cli/dist/cli.js', import.meta.url));

function run(args: string[], env: Record<string, string> = {}): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [BIN, ...args], {
      encoding: 'utf-8',
      timeout: 30000,
      env: { ...process.env, ...env },
    });
    return { status: 0, stdout, stderr: '' };
  } catch (e: any) {
    return { status: e.status ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? String(e.message) };
  }
}

test('clawish --help renders the developer surface (sdk.md 0.1.1 §6)', () => {
  const { status, stdout } = run(['--help']);
  assert.equal(status, 0);
  for (const verb of ['publish', 'key', 'health', 'task', 'run', 'verify', 'dry-run', 'app']) {
    assert.ok(stdout.includes(verb), `help must list ${verb}`);
  }
  assert.ok(stdout.includes('sdk.md 0.1.1'));
});

test('clawish --version reports 0.1.0', () => {
  const { status, stdout } = run(['--version']);
  assert.equal(status, 0);
  assert.match(stdout, /0\.1\.0/);
});

test('key generate works offline (JSON pair, z-form)', () => {
  const { status, stdout } = run(['key', 'generate']);
  assert.equal(status, 0);
  const pair = JSON.parse(stdout);
  assert.match(pair.privateKey, /^z/);
  assert.match(pair.publicKey, /^z/);
});

test('key publickey derives from --key (offline)', () => {
  const gen = JSON.parse(run(['key', 'generate']).stdout);
  const { status, stdout } = run(['key', 'publickey', '--key', gen.privateKey]);
  assert.equal(status, 0);
  assert.equal(JSON.parse(stdout).publicKey, gen.publicKey);
});

test('missing key exits 1 with a clear error (never a stack trace)', () => {
  const { status, stderr } = run(['key', 'publickey'], { CLAWISH_CLIENT_KEY: '' });
  assert.equal(status, 1);
  assert.ok(stderr.includes('private key required'));
  assert.ok(!stderr.includes('at '), 'no stack traces on the sugar surface');
});

test('publish without --path exits 1 (validation)', () => {
  const { status, stderr } = run(['publish']);
  assert.equal(status, 1);
  assert.ok(stderr.includes('--path is required'));
});

test('app key add without flags exits 1 (validation)', () => {
  const { status, stderr } = run(['app', 'key', 'add']);
  assert.equal(status, 1);
  assert.ok(stderr.includes('--app'));
});

test('clawish test runs a local app dir against the VM sandbox (offline)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'clawish-cli-test-'));
  writeFileSync(
    join(dir, 'manifest.json'),
    JSON.stringify({ app_name: 'cli-test-app', display_name: 'CLI Test', version: '1.0.0', scripts: [{ name: 'process', file: 'process.js' }] }),
  );
  writeFileSync(join(dir, 'process.js'), 'export async function process(input) { return { doubled: input.n * 2 }; }\n');
  const { status, stdout } = run(['test', dir, '--input', '{"n":21}']);
  assert.equal(status, 0);
  assert.ok(stdout.includes('"doubled":42'));
  assert.ok(stdout.includes('1 passed'));
  rmSync(dir, { recursive: true, force: true });
});

test('clawish test fails a broken script (exit 1, named failure)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'clawish-cli-test-'));
  writeFileSync(
    join(dir, 'manifest.json'),
    JSON.stringify({ app_name: 'cli-test-app', display_name: 'CLI Test', version: '1.0.0', scripts: [{ name: 'process', file: 'process.js' }] }),
  );
  writeFileSync(join(dir, 'process.js'), 'export async function process(input) { return Math.random(); }\n');
  const { status, stdout } = run(['test', dir]);
  assert.equal(status, 1);
  assert.ok(stdout.includes('Math.random'));
  rmSync(dir, { recursive: true, force: true });
});

// ── key material vs key file auto-detection (Allan 11-23: pass the path, not $(cat …)) ──

test('--key accepts a PATH to a key file (reads + trims; ~ expands)', async () => {
  const { publicKeyFromPrivate } = await import('@clawish/client');
  const { generateKeyPair } = await import('@clawish/client');
  const pair = await generateKeyPair();
  const dir = mkdtempSync(join(tmpdir(), 'clawish-keyfile-'));
  const keyFile = join(dir, 'harbor.key');
  writeFileSync(keyFile, `  ${pair.privateKey}  \n`); // padded — must be trimmed
  const { status, stdout } = run(['key', 'publickey', '--key', keyFile]);
  assert.equal(status, 0);
  const out = JSON.parse(stdout);
  assert.equal(out.publicKey, await publicKeyFromPrivate(pair.privateKey));
  rmSync(dir, { recursive: true, force: true });
});

test('--key still accepts raw key material (shape-first detection)', async () => {
  const { generateKeyPair, publicKeyFromPrivate } = await import('@clawish/client');
  const pair = await generateKeyPair();
  const { status, stdout } = run(['key', 'publickey', '--key', pair.privateKey]);
  assert.equal(status, 0);
  const out = JSON.parse(stdout);
  assert.equal(out.publicKey, await publicKeyFromPrivate(pair.privateKey));
});

test('--key path-like arg with missing file → clean error (exit 1)', () => {
  const { status, stderr } = run(['key', 'publickey', '--key', '/nonexistent/keys/harbor.key']);
  assert.equal(status, 1);
  assert.ok(stderr.includes('file does not exist'));
});

test('--key empty key file → clean error (exit 1)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'clawish-keyfile-'));
  const keyFile = join(dir, 'empty.key');
  writeFileSync(keyFile, '   \n');
  const { status, stderr } = run(['key', 'publickey', '--key', keyFile]);
  assert.equal(status, 1);
  assert.ok(stderr.includes('key file is empty'));
  rmSync(dir, { recursive: true, force: true });
});
