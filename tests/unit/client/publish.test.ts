/**
 * @clawish/client publish + app-key flow tests (sdk.md 0.1.2 §5.1).
 *
 * Mocked-RPC unit tests: the wire contract (signed message shape, input
 * block, existingQuery templating, attachment naming) and the CONTACT
 * COMMITMENT policy (0.1.2, Allan 11-22 — supersedes the 11-20 email
 * metadata policy): publish carries ONLY the commitment h (the plaintext
 * email never reaches the network — salt returned to the caller for the
 * verify email); email on an active update is a hard reject (contact
 * changes ride contactStage). Byte-compat against apphub's publish.js is
 * covered by the compat gate + apphub's own suite; these pin the CLIENT side.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

import {
  publishPackage,
  buildAppPackage,
  resolveApp,
  lintManifest,
  lintScriptCode,
  PublishError,
  appKeyAdd,
  appKeyRevoke,
  appKeyList,
  generateKeyPair,
  publicKeyFromPrivate,
  verify,
  type RpcFn,
} from '../../../packages/client/dist/index.js';

// ---------- fixtures ----------

function makeAppDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'clawish-pub-'));
  const manifest = {
    app_name: 'test-publish-app',
    display_name: 'Test Publish App',
    description: 'fixture',
    version: '1.0.0',
    scripts: [{ name: 'process', file: 'process.js', capabilities: [] }],
  };
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2));
  writeFileSync(join(dir, 'process.js'), 'export async function process(input) { return { ok: true, input }; }\n');
  return dir;
}

function readManifest(dir: string): any {
  return JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf-8'));
}

/** A scripted RPC mock recording every call. */
function mockRpc(handlers: Record<string, (params: any) => any>): { rpc: RpcFn; calls: Array<{ method: string; params: any }> } {
  const calls: Array<{ method: string; params: any }> = [];
  const rpc: RpcFn = async (method, params) => {
    calls.push({ method, params });
    const h = handlers[method];
    if (!h) throw new Error(`mock: unexpected method ${method}`);
    return h(params);
  };
  return { rpc, calls };
}

// ---------- manifest lint ----------

test('lintManifest: rejects bad charset, short names, missing display, bad version', () => {
  assert.throws(() => lintManifest({ app_name: 'Bad_Name', version: '1.0.0', scripts: [] } as any), /2-32 chars/);
  assert.throws(() => lintManifest({ app_name: 'short', version: '1.0.0', scripts: [] } as any), /PROTECTED/);
  // Protected name passes lint when the core cosign is supplied (apphub re-validates on-chain)
  assert.doesNotThrow(() => lintManifest({ app_name: 'short', display_name: 'Short', version: '1.0.0', scripts: [{ name: 'p', file: 'p.js' }] } as any, { allowProtectedName: true }));
  assert.throws(() => lintManifest({ app_name: 'no-display-here', version: '1.0.0', scripts: [] } as any), /display_name is required/);
  assert.throws(() => lintManifest({ app_name: 'no-display-here', display_name: 'X', version: '1.0', scripts: [] } as any), /semver/);
  assert.throws(() => lintManifest({ app_name: 'no-display-here', display_name: 'X', version: '1.0.0' } as any), /array/);
  const ok = lintManifest({ app_name: 'good-name-here', display_name: 'Good', version: '1.0.0', scripts: [{ name: 'p', file: 'p.js' }] } as any);
  assert.equal(ok.appName, 'good-name-here');
});

test('lintScriptCode: conventional process() entry point passes; process.env global fails', async () => {
  // The conventional entry point MUST pass — the engine shadows the process
  // global but a script's own function process(input) is a local declaration.
  await lintScriptCode('export async function process(input) { return input; }', 'process', false);
  await assert.rejects(
    () => lintScriptCode('export async function process(input) { return process.env.HOME; }', 'p', false),
    /process global/,
  );
});

// ---------- package build ----------

test('buildAppPackage: zips manifest + scripts, computes hashes, updates script hashes', async () => {
  const dir = makeAppDir();
  const built = await buildAppPackage(dir);
  assert.equal(built.appName, 'test-publish-app');
  assert.equal(
    built.manifest.scripts[0].hash,
    createHash('sha256').update(Buffer.from('export async function process(input) { return { ok: true, input }; }\n')).digest('hex'),
  );
  assert.match(built.packageHash, /^zQm/);
  assert.ok(built.manifestHash.length > 0);
  rmSync(dir, { recursive: true, force: true });
});

test('buildAppPackage: rejects missing script file and hash mismatch', async () => {
  const dir = makeAppDir();
  const m = readManifest(dir);
  m.scripts.push({ name: 'ghost', file: 'missing.js' });
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m));
  await assert.rejects(() => buildAppPackage(dir), /script file not found/);

  const m2 = readManifest(dir);
  m2.scripts[0].hash = 'deadbeef';
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m2));
  await assert.rejects(() => buildAppPackage(dir), /hash mismatch/);
  rmSync(dir, { recursive: true, force: true });
});

test('buildAppPackage: rejects non-determinism without uniqueness; allows with uniqueness', async () => {
  const dir = makeAppDir();
  writeFileSync(join(dir, 'risky.js'), 'export async function process(input) { return Math.random(); }\n');
  const m = readManifest(dir);
  m.scripts.push({ name: 'risky', file: 'risky.js' });
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m));
  await assert.rejects(() => buildAppPackage(dir), /Math\.random[\s\S]*uniqueness/);

  const m2 = readManifest(dir);
  m2.scripts[1].uniqueness = true;
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m2));
  const built = await buildAppPackage(dir); // uniqueness declared → allowed
  assert.equal(built.manifest.scripts.length, 2);
  rmSync(dir, { recursive: true, force: true });
});

// ---------- publish flow (mocked RPC) ----------

test('publishPackage: registration requires contact email (0.1.2 — h commitment)', async () => {
  const kp = await generateKeyPair();
  const dir = makeAppDir();
  const { rpc } = mockRpc({
    'ledger.query': () => ({ entries: [] }), // name not registered
  });
  await assert.rejects(
    () => publishPackage('http://mock', dir, { key: kp.privateKey, rpc }),
    (e: PublishError) => e.step === 'email' && /required at first registration/.test(e.message),
  );
  rmSync(dir, { recursive: true, force: true });
});

test('publishPackage: update WITHOUT email signs the empty h segment (publish = code)', async () => {
  const kp = await generateKeyPair();
  const pub = await publicKeyFromPrivate(kp.privateKey);
  const dir = makeAppDir();
  let signedMessage = '';
  const { rpc, calls } = mockRpc({
    'ledger.query': (p: any) =>
      p.table === 'info' && p.filters?.app_name
        ? { entries: [{ app_id: '01EXISTING', app_name: 'test-publish-app', version: '0.9.0', public_key: pub, status: 'active' }] }
        : { entries: [] },
    'vm.execute': (p: any) => {
      // Recompute the signed message exactly like apphub does (0.1.2 grammar:
      // app_name:public_key:timestamp:h — empty h segment on a code-only update).
      const i = p.input;
      signedMessage = `${i.app_name}:${i.public_key}:${i.timestamp}:${i.h ?? ''}`;
      return { result: { valid: true, action: 'app.update', app_id: '01EXISTING' }, committed: [{ entry: { app_id: '01EXISTING', action: 'app.update' }, table: 'ledger_entries' }] };
    },
  });
  const res = await publishPackage('http://mock', dir, { key: kp.privateKey, rpc }); // no contactEmail
  assert.equal(res.action, 'app.update');
  assert.equal(res.appId, '01EXISTING');
  // The signature must verify over the empty-h segment (code-only update).
  const sigOk = await verify(pub, signedMessage, calls.find(c => c.method === 'vm.execute')!.params.input.signature);
  assert.equal(sigOk, true, 'signature binds the empty h segment');
  const sent = calls.find(c => c.method === 'vm.execute')!.params;
  assert.equal(sent.input.h, undefined, 'no commitment on a code-only update');
  assert.equal(sent.input.metadata, undefined, 'no metadata block EVER — the email never rides publish');
  assert.equal(res.contact, undefined, 'no contact staged on update');
  assert.deepEqual(Object.keys(sent.input.existingQuery).sort(), ['apphub_info', 'apphub_keys', 'display', 'info', 'keys']);
  assert.match(sent.attachments[0].name, /^zQm.*\.zip$/);
  rmSync(dir, { recursive: true, force: true });
});

test('publishPackage: email on an ACTIVE update → rejected (contact changes ride contactStage, 0.1.2)', async () => {
  const kp = await generateKeyPair();
  const pub = await publicKeyFromPrivate(kp.privateKey);
  const dir = makeAppDir();
  const { rpc } = mockRpc({
    'ledger.query': () => ({ entries: [{ app_id: '01EXISTING', app_name: 'test-publish-app', version: '0.9.0', public_key: pub, status: 'active' }] }),
  });
  await assert.rejects(
    () => publishPackage('http://mock', dir, { key: kp.privateKey, contactEmail: 'dev@example.com', rpc }),
    (e: PublishError) => e.step === 'email' && /contactStage/.test(e.message),
  );
  rmSync(dir, { recursive: true, force: true });
});

test('publishPackage: register stages the commitment h — sig over h, salt returned, NO email on the wire', async () => {
  const kp = await generateKeyPair();
  const pub = await publicKeyFromPrivate(kp.privateKey);
  const dir = makeAppDir();
  let signedMessage = '';
  const { rpc, calls } = mockRpc({
    'ledger.query': () => ({ entries: [] }),
    'vm.execute': (p: any) => {
      const i = p.input;
      signedMessage = `${i.app_name}:${i.public_key}:${i.timestamp}:${i.h ?? ''}`;
      return { result: { valid: true, action: 'app.register', app_id: '01NEWULID' }, committed: [{ entry: { app_id: '01NEWULID', action: 'app.register' }, table: 'ledger_entries' }] };
    },
  });
  const res = await publishPackage('http://mock', dir, { key: kp.privateKey, contactEmail: 'Dev@Example.COM', rpc });
  assert.equal(res.action, 'app.register');
  assert.equal(res.appId, '01NEWULID');
  const input = calls.find(c => c.method === 'vm.execute')!.params.input;
  assert.match(input.h, /^zQm/, 'the commitment rides as a sha2-256 multihash');
  assert.equal(input.metadata, undefined, 'the raw email NEVER reaches the network');
  // The signature binds EXACTLY the h the client computed (mailer parity:
  // h = zQm multihash over HMAC(salt, tag ‖ canonical(email)) — the byte
  // template is locked by recomputing the full message here).
  const sigOk = await verify(pub, signedMessage, input.signature);
  assert.equal(sigOk, true, 'signature binds the h commitment');
  assert.ok(res.contact, 'the salt is returned for the verify email');
  assert.match(res.contact!.saltB64, /^[A-Za-z0-9_-]{22}$/); // 16 B base64url
  assert.match(res.contact!.verifyBody, /^clawish-verify: 01NEWULID:/);
  rmSync(dir, { recursive: true, force: true });
});

test('publishPackage: apphub rejection surfaces as PublishError(apphub)', async () => {
  const kp = await generateKeyPair();
  const dir = makeAppDir();
  const { rpc } = mockRpc({
    'ledger.query': () => ({ entries: [{ app_id: '01X', app_name: 'test-publish-app' }] }),
    'vm.execute': () => ({ result: { valid: false, error: 'version must be greater than current (9.9.9)' } }),
  });
  await assert.rejects(
    () => publishPackage('http://mock', dir, { key: kp.privateKey, rpc }),
    (e: PublishError) => e.step === 'apphub' && /version must be greater/.test(e.message),
  );
  rmSync(dir, { recursive: true, force: true });
});

test('resolveApp: null when unregistered, row when found', async () => {
  const { rpc } = mockRpc({
    'ledger.query': (p: any) => (p.filters.app_name === 'known-app' ? { entries: [{ app_id: '01A' }] } : { entries: [] }),
  });
  const nodeUrl = 'http://mock';
  const known = await resolveApp(nodeUrl, 'known-app', rpc);
  const unknown = await resolveApp(nodeUrl, 'unknown-app', rpc);
  assert.equal(known!.app_id, '01A');
  assert.equal(unknown, null);
});

// ---------- app keys (mocked RPC) ----------

test('appKeyAdd/Revoke/List: wire shape + existingQuery block match key.js contract', async () => {
  const { rpc, calls } = mockRpc({
    'ledger.query': (p: any) =>
      p.table === 'info'
        ? (p.filters?.app_name === 'listed-app'
            ? { entries: [{ app_id: '01APP', app_name: 'listed-app' }] }
            : { entries: [] })
        : p.table === 'keys'
          ? { entries: [{ key_id: 'k1', public_key: 'zPub', status: 'active' }] }
          : { entries: [] },
    'vm.execute': (p: any) => {
      assert.equal(p.app, 'apphub');
      assert.equal(p.script, 'key');
      assert.deepEqual(Object.keys(p.input.existingQuery).sort(), ['app', 'keys']);
      if (p.input.action === 'add') return { result: { valid: true, action: 'key.added', key_id: 'k2' } };
      if (p.input.action === 'revoke') return { result: { valid: true, action: 'key.revoked', key_id: 'k1' } };
      return { result: { valid: true } };
    },
  });
  const added = await appKeyAdd('http://mock', 'listed-app', 'zNewPub', { rpc });
  assert.equal(added.keyId, 'k2');
  const addInput = calls.find(c => c.method === 'vm.execute' && c.params.input.action === 'add')!.params.input;
  assert.equal(addInput.app_id, '01APP');
  assert.equal(addInput.public_key, 'zNewPub');

  const revoked = await appKeyRevoke('http://mock', 'listed-app', 'k1', { rpc });
  assert.equal(revoked.keyId, 'k1');
  const revokeInput = calls.find(c => c.method === 'vm.execute' && c.params.input.action === 'revoke')!.params.input;
  assert.equal(revokeInput.key_id, 'k1');

  const keys = await appKeyList('http://mock', 'listed-app', { rpc });
  assert.equal(keys.length, 1);
  assert.equal(keys[0].status, 'active');

  await assert.rejects(() => appKeyAdd('http://mock', 'missing-app', 'zX', { rpc }), /App not found/);
});
