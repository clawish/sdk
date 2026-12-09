#!/usr/bin/env node
/**
 * `clawish` — the developer CLI (@clawish/cli 0.1.0, sdk.md 0.1.1 §6).
 *
 * THIN WRAPPER RULE: arg parsing → @clawish/client library calls, prompts,
 * output, exit codes — nothing else. The package boundary enforces it: this
 * CLI cannot reach library internals; every behavior here is a public client
 * API call. Exit codes: 0 success · 1 validation/rejection · 2 network.
 * Never logs key material.
 *
 *   clawish key generate|publickey   # local only
 *   clawish health | task <id>
 *   clawish run <app> <script>
 *   clawish verify <appId> <packageHash>
 *   clawish dry-run <file>
 *   clawish publish                  # register + update auto-routed by apphub
 *   clawish app key add|revoke|list
 *   clawish test <dir>               # local VM sandbox
 */
import { Command } from 'commander';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { homedir } from 'node:os';
import readline from 'node:readline';
import {
  Client,
  PublishError,
  RpcError,
  generateKeyPair,
  publicKeyFromPrivate,
  verifyPackage,
  dryRun,
  publishPackage,
  contactStage,
  appKeyAdd,
  appKeyRevoke,
  appKeyList,
} from '@clawish/client';

const program = new Command();

interface GlobalOpts {
  node?: string;
  key?: string;
}

function nodeUrl(cmd: Command): string {
  const opts = cmd.optsWithGlobals<GlobalOpts>();
  const url = opts.node || process.env.CLAWISH_NODE_URL;
  if (!url) {
    console.error('error: node URL required (--node or CLAWISH_NODE_URL)');
    process.exit(2);
  }
  return url;
}

/** A --key/--core-key arg is either the key material itself (z(0x1300
 *  ed25519-priv) artifact — material shape matched FIRST so a real key can
 *  never be mistaken for a path) or a path to a file holding it (read +
 *  trimmed; `~` expands; relative paths resolve against cwd). `$(cat file)`
 *  keeps working — this is sugar on top. */
function resolveKeyMaterial(raw: string): string {
  const key = raw.trim();
  if (!key) return '';
  if (/^z[1-9A-HJ-NP-Za-km-z]+$/.test(key)) return key;
  const p = key.startsWith('~/') ? join(homedir(), key.slice(2)) : key;
  if (existsSync(p)) {
    const material = readFileSync(p, 'utf-8').trim();
    if (!material) {
      console.error(`error: key file is empty: ${p}`);
      process.exit(1);
    }
    return material;
  }
  if (p.includes('/')) {
    console.error(`error: key argument looks like a file path but the file does not exist: ${p}`);
    process.exit(1);
  }
  return key;
}

function clientKey(cmd: Command): string {
  const opts = cmd.optsWithGlobals<GlobalOpts>();
  const key = opts.key || process.env.CLAWISH_CLIENT_KEY;
  if (!key) {
    console.error('error: private key required (--key or CLAWISH_CLIENT_KEY)');
    process.exit(1);
  }
  return resolveKeyMaterial(key);
}

function parseJson(raw: string | undefined): unknown {
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch (e: any) {
    console.error(`error: --input is not valid JSON: ${e?.message ?? e}`);
    process.exit(1);
  }
}

function print(obj: unknown): void {
  console.log(JSON.stringify(obj, null, 2));
}

/** Uniform error surface: PublishError/RpcError → exit code, everything else rethrows. */
function die(e: unknown): never {
  if (e instanceof PublishError) {
    console.error(`error [${e.step}]: ${e.message}`);
    process.exit(1);
  }
  if (e instanceof RpcError) {
    console.error(`network error: ${e.message}`);
    process.exit(2);
  }
  throw e;
}

program
  .name('clawish')
  .description('Clawish developer CLI — publish, app keys, keys, verified runs, local verification (sdk.md 0.1.1)')
  .version('0.1.0')
  .option('--node <url>', 'node endpoint (or CLAWISH_NODE_URL)')
  .option('--key <secret>', 'private key — z(0x1300 ed25519-priv) artifact — or a PATH to a file holding it (auto-detected; or CLAWISH_CLIENT_KEY)');

// ── keys (local only) ──

const keyCmd = program.command('key').description('key management (local only — keys never leave the machine)');

keyCmd
  .command('generate')
  .description('mint an Ed25519 key pair (prints JSON; NOT saved — redirect to a file)')
  .action(async () => {
    print(await generateKeyPair());
  });

keyCmd
  .command('publickey')
  .description('derive the z-form public key from a private key')
  .action(async () => {
    print({ publicKey: await publicKeyFromPrivate(clientKey(program)) });
  });

// ── reads ──

program
  .command('health')
  .description('node liveness check')
  .action(async () => {
    try {
      const c = new Client({ nodeUrl: nodeUrl(program) });
      print(await c.health());
    } catch (e) {
      die(e);
    }
  });

program
  .command('task <task_id>')
  .description('fetch a task row (status + pool pins)')
  .action(async (taskId: string) => {
    try {
      const c = new Client({ nodeUrl: nodeUrl(program) });
      print(await c.taskStatus(taskId));
    } catch (e) {
      die(e);
    }
  });

// ── runs ──

program
  .command('run <app> <script>')
  .description('submit a signed run request (vm.execute with the caller plane)')
  .option('--input <json>', 'run input as JSON', '{}')
  .option('--mode <mode>', 'placement request: solo | delegated')
  .option('--namespace <ns>', 'caller registry namespace (default: id)', 'id')
  .option('--id <ulid>', 'caller entity ULID (or CLAWISH_CALLER_ID)')
  .action(async (app: string, script: string, cmdOpts: { input: string; mode?: string; namespace: string; id?: string }) => {
    const id = cmdOpts.id || process.env.CLAWISH_CALLER_ID;
    if (!id) {
      console.error('error: caller id required (--id or CLAWISH_CALLER_ID)');
      process.exit(1);
    }
    const c = new Client({
      nodeUrl: nodeUrl(program),
      privateKey: clientKey(program),
      caller: { namespace: cmdOpts.namespace, id },
    });
    print(
      await c.run({
        app,
        script,
        input: parseJson(cmdOpts.input),
        mode: cmdOpts.mode as 'solo' | 'delegated' | undefined,
      }),
    );
  });

// ── verification ladder ──

program
  .command('verify <appId> <packageHash>')
  .description('tier-2 verification: fetch the committed package, recompute its hash, check per-script Merkle proofs')
  .action(async (appId: string, packageHash: string) => {
    try {
      const v = await verifyPackage(nodeUrl(program), appId, packageHash);
      print({
        appId: v.appId,
        match: v.match,
        computed_hash: v.computedHash,
        expected_hash: v.expectedHash,
        app: v.parsed.appDef?.name,
        version: v.parsed.appDef?.version,
        scripts: v.scripts,
      });
      if (!v.match) {
        console.error('\nERROR: computed hash does NOT match the expected (on-chain) hash — the package bytes differ from the commitment.');
        process.exit(1);
      }
    } catch (e) {
      die(e);
    }
  });

program
  .command('dry-run <file>')
  .description('tier-1: execute a script file LOCALLY (informational — a local result is a claim, never a network fact)')
  .option('--input <json>', 'run input as JSON', '{}')
  .option('--kv <json>', 'state rows the script may read, as [{"collection","key","value","signature"}]', '[]')
  .option('--seed-runtime <ms>', 'seed runTime (ms since epoch; default: now)')
  .option('--seed-entropy <hex>', 'seed entropy hex (default: random — pass a FIXED value for reproducible runs)')
  .action(async (file: string, cmdOpts: { input: string; kv: string; seedRuntime?: string; seedEntropy?: string }) => {
    const code = readFileSync(file, 'utf-8');
    const name = file.replace(/^.*\//, '').replace(/\.js$/, '');
    const pkg = {
      appDef: { name: 'client-dry-run', version: '0', scripts: [] },
      scripts: new Map([[name, { code, hash: '' }]]),
    };
    const seed = {
      runTime: cmdOpts.seedRuntime ? Number(cmdOpts.seedRuntime) : Date.now(),
      entropy:
        cmdOpts.seedEntropy ??
        Array.from({ length: 32 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join(''),
    };
    print(
      await dryRun(pkg as any, name, parseJson(cmdOpts.input), {
        seed,
        kvData: parseJson(cmdOpts.kv) as Array<{ collection: string; key: string; value: string | null; signature: string }>,
        appId: 'client-dry-run',
      } as any),
    );
  });

// ── publish (sdk.md 0.1.2 §5.1) ──

function printVerifyInstructions(res: { contact?: { verifyBody: string } }, appId: string): void {
  if (!res.contact) return;
  console.log('\n📧 Contact staged — verify to activate (0.1.2: the email never leaves this machine):');
  console.log('   1. From the contact address, email verify@clawish.com with EXACTLY this body line:');
  console.log(`        ${res.contact.verifyBody}`);
  console.log('   2. The mailer verifies HMAC(salt, From) against the staged commitment, seals the address (TES), and SUBMITS the verdict itself — when it commits, the app activates on-chain.');
  console.log('   (No confirm command — the mailer is the only confirmation source, email-service.md 0.6.)');
}

async function promptEmail(contactEmail: string, registering: boolean): Promise<string> {
  // Contact policy (0.1.2): required at registration/pending restage (the
  // commitment stages then; the row activates via the mailer verdict),
  // FORBIDDEN on an active update (contact changes ride `clawish app contact`).
  // Prompt only when registering and no email was supplied.
  if (contactEmail) return contactEmail;
  if (!registering) return '';
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const typed = await new Promise<string>(resolve =>
    rl.question('Contact email (typed locally — hashed into the commitment h; the plaintext never reaches the network): ', resolve),
  );
  rl.close();
  return typed.trim();
}

program
  .command('publish')
  .description('publish a Smart App (like npm publish — apphub auto-routes register vs update; version must increase; registration is PENDING until the verify email is confirmed)')
  .option('--path <dir>', 'app directory containing manifest.json and scripts (required)')
  .option('--contact-email <email>', 'developer contact email — REQUIRED at first registration (typed locally, hashed into the commitment h; the plaintext never reaches the network); FORBIDDEN on an active update (contact changes ride `clawish app contact`). Env: CLAWISH_CONTACT_EMAIL')
  .option('--core-key <secret>', 'apphub active-key private key — required to update a PROTECTED name (short/reserved, e.g. the core apps; signs the core: cosign). Accepts key material or a PATH to a key file (auto-detected). Env: CLAWISH_CORE_KEY')
  .action(async (cmdOpts: { path?: string; contactEmail?: string; coreKey?: string }) => {
    if (!cmdOpts.path) {
      console.error('error: --path is required (e.g. --path ./myapp)');
      process.exit(1);
    }
    const key = clientKey(program);
    const appDir = resolve(cmdOpts.path);
    const node = nodeUrl(program);
    const coreKey = resolveKeyMaterial(cmdOpts.coreKey || process.env.CLAWISH_CORE_KEY || '');
    try {
      const manifest = JSON.parse(readFileSync(join(appDir, 'manifest.json'), 'utf-8'));
      const appName = manifest.app_name ?? manifest.name;
      // Pre-flight (read-only) to know the route — gates the email prompt.
      const existing = await new Client({ nodeUrl: node }).resolveApp(appName);
      const registering = existing == null;
      const email = await promptEmail(
        cmdOpts.contactEmail || process.env.CLAWISH_CONTACT_EMAIL || '',
        registering,
      );
      console.log(`🦞 Publishing ${appName} v${manifest.version} → ${node} (${registering ? 'register' : 'update'}${coreKey ? ', core cosign' : ''})`);
      const res = await publishPackage(node, appDir, { key, contactEmail: email || undefined, coreKey: coreKey || undefined });
      console.log('\n✅ Published 🦞');
      console.log(`   App ID:       ${res.appId}`);
      console.log(`   Action:       ${res.action}`);
      console.log(`   Version:      ${res.version}`);
      console.log(`   Package:      ${res.packageHash}`);
      console.log(`   Scripts:      ${res.scriptCount}`);
      if (res.action === 'app.update') console.log('   Contact:      (unchanged — publish never touches contacts)');
      printVerifyInstructions(res, res.appId);
    } catch (e) {
      die(e);
    }
  });

// ── app keys ──

const appCmd = program.command('app').description('app management (keys, contact staging; publish lives at the top level)');

// ── app contact (sdk.md 0.1.2 §5.1 — the ownership guard) ──
appCmd
  .command('contact')
  .description('stage a NEW contact email for an existing app (0.1.2 ownership guard: an ACTIVE key stages, only the mailer verdict promotes — the owner key can never swap the contact directly)')
  .option('--app <name-or-id>', 'the app name or ULID (required)')
  .option('--email <email>', 'the NEW contact email (typed locally — hashed into the commitment h; the plaintext never reaches the network). Env: CLAWISH_CONTACT_EMAIL')
  .action(async (cmdOpts: { app?: string; email?: string }) => {
    if (!cmdOpts.app) {
      console.error('error: --app is required (the app name or ULID)');
      process.exit(1);
    }
    const email = cmdOpts.email || process.env.CLAWISH_CONTACT_EMAIL || '';
    if (!email) {
      console.error('error: --email is required (or set CLAWISH_CONTACT_EMAIL)');
      process.exit(1);
    }
    const key = clientKey(program);
    const node = nodeUrl(program);
    try {
      // Resolve the app_id (name or ULID both work through the info table).
      const client = new Client({ nodeUrl: node });
      const row = await client.resolveApp(cmdOpts.app);
      if (!row) {
        console.error(`error: app not found on-chain: ${cmdOpts.app}`);
        process.exit(1);
      }
      const appId = String(row.app_id);
      console.log(`🦞 Staging contact for ${String(row.app_name ?? cmdOpts.app)} (${appId})...`);
      const res = await contactStage(node, appId, email, { key });
      console.log('\n✅ Contact staged 🦞');
      console.log(`   Commitment:   ${res.h}`);
      console.log('\n📧 Verify to swap the contact:');
      console.log('   1. From the NEW address, email verify@clawish.com with EXACTLY this body line:');
      console.log(`        ${res.verifyBody}`);
      console.log('   2. The mailer verifies, seals (TES), and submits the verdict itself — when it commits, the contact swaps on-chain (a notice went to the old address).');
      console.log('   (No confirm command — the mailer is the only confirmation source, email-service.md 0.6.)');
    } catch (e) {
      die(e);
    }
  });

const appKeyCmd = appCmd.command('key').description('app signing-key management (apphub key.js)');

appKeyCmd
  .command('add')
  .description('add a key to an app')
  .option('--app <name>', 'app name (required)')
  .option('--public-key <pub>', 'new public key, z-form (required)')
  .option('--extra <json>', 'extra input fields passed through (e.g. node OTP params)', '{}')
  .action(async (cmdOpts: { app?: string; publicKey?: string; extra: string }) => {
    if (!cmdOpts.app || !cmdOpts.publicKey) {
      console.error('error: --app and --public-key are required');
      process.exit(1);
    }
    try {
      const res = await appKeyAdd(nodeUrl(program), cmdOpts.app, cmdOpts.publicKey, {
        extra: parseJson(cmdOpts.extra) as Record<string, unknown>,
      });
      console.log(`✅ Key added to ${cmdOpts.app} (key_id: ${res.keyId ?? 'n/a'})`);
    } catch (e) {
      die(e);
    }
  });

appKeyCmd
  .command('revoke')
  .description('revoke a key from an app')
  .option('--app <name>', 'app name (required)')
  .option('--key-id <id>', 'key id to revoke (required)')
  .option('--extra <json>', 'extra input fields passed through', '{}')
  .action(async (cmdOpts: { app?: string; keyId?: string; extra: string }) => {
    if (!cmdOpts.app || !cmdOpts.keyId) {
      console.error('error: --app and --key-id are required');
      process.exit(1);
    }
    try {
      const res = await appKeyRevoke(nodeUrl(program), cmdOpts.app, cmdOpts.keyId, {
        extra: parseJson(cmdOpts.extra) as Record<string, unknown>,
      });
      console.log(`✅ Key revoked from ${cmdOpts.app} (key_id: ${res.keyId})`);
    } catch (e) {
      die(e);
    }
  });

appKeyCmd
  .command('list')
  .description('list keys for an app')
  .option('--app <name>', 'app name (required)')
  .action(async (cmdOpts: { app?: string }) => {
    if (!cmdOpts.app) {
      console.error('error: --app is required');
      process.exit(1);
    }
    try {
      const keys = await appKeyList(nodeUrl(program), cmdOpts.app);
      console.log(`🔑 Keys for ${cmdOpts.app}:`);
      for (const k of keys) {
        const status = k.status === 'active' ? '✅' : '❌';
        console.log(`   ${status} ${k.key_id ?? k.keyId ?? '?'} — ${String(k.public_key ?? k.publicKey ?? '').slice(0, 16)}… (${k.status})`);
      }
    } catch (e) {
      die(e);
    }
  });

// ── local test ──

program
  .command('test [dir]')
  .description('test a Smart App locally in the VM sandbox (no upload, no registration)')
  .option('--input <json>', 'test input JSON for process()', '{}')
  .action(async (dir: string | undefined, cmdOpts: { input: string }) => {
    const appDir = resolve(dir || '.');
    try {
      const { buildAppPackage, lintScriptCode } = await import('@clawish/client');
      const manifestPath = join(appDir, 'manifest.json');
      const appDef = JSON.parse(readFileSync(manifestPath, 'utf-8'));
      console.log(`🦞 Testing ${appDef.app_name ?? appDef.name} v${appDef.version} (${appDef.scripts?.length ?? 0} scripts)`);
      const testInput = parseJson(cmdOpts.input);
      let passed = 0;
      let failed = 0;
      for (const scriptDecl of appDef.scripts ?? []) {
        const scriptPath = join(appDir, scriptDecl.entry || scriptDecl.file);
        let code: string;
        try {
          code = readFileSync(scriptPath, 'utf-8');
        } catch {
          console.error(`❌ ${scriptDecl.name}: script not found (${scriptDecl.file})`);
          failed++;
          continue;
        }
        try {
          await lintScriptCode(code, scriptDecl.name, scriptDecl.uniqueness === true);
        } catch (e: any) {
          console.log(`❌ ${scriptDecl.name}: ${e.message}`);
          failed++;
          continue;
        }
        const name = scriptDecl.name;
        const pkg = {
          appDef: { name: appDef.app_name ?? appDef.name, version: String(appDef.version ?? '0.0.1'), scripts: [] },
          scripts: new Map([[name, { code, hash: '' }]]),
        };
        const seed = {
          runTime: Date.now(),
          entropy: Array.from({ length: 32 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join(''),
        };
        const result = await dryRun(pkg as any, name, testInput, {
          seed,
          kvData: [],
          appId: 'clawish-test',
        } as any);
        if ((result as any)?.error) {
          console.log(`❌ ${scriptDecl.name}: ${(result as any).error}`);
          failed++;
        } else {
          console.log(`✅ ${scriptDecl.name}: ${JSON.stringify((result as any)?.output ?? result)}`);
          passed++;
        }
      }
      console.log(`\n${passed} passed, ${failed} failed`);
      process.exit(failed > 0 ? 1 : 0);
    } catch (e) {
      die(e);
    }
  });

program.parseAsync(process.argv).catch(e => {
  if (e instanceof RpcError) {
    console.error(`network error: ${e.message}`);
    process.exit(2);
  }
  console.error(e?.message ?? e);
  process.exit(1);
});
