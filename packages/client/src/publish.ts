/**
 * @clawish/client — the publish flow (sdk.md 0.1.2 §5.1).
 *
 * Developer-domain library functions: lint → package → sign → submit through
 * apphub. No node dependency — any L1 node serves. The CLI (@clawish/cli) is
 * sugar over exactly these functions; CI/publish bots call them directly.
 *
 * Register-vs-update is APPHUB's decision (one publish script routes both;
 * version monotonicity enforced on-chain).
 *
 * THE CONTACT EMAIL NEVER RIDES PUBLISH (supersedes the
 * 11-20 email-metadata policy): publish carries only `h`, the HMAC commitment
 * over the contact email (salt stays client-side, returned to the caller for
 * the verify email — harbor apply.js parity). The raw email never reaches the
 * network; the row is PENDING until the mailer verdict promotes it
 * (email-service.md 0.6). Contact changes on existing apps ride
 * `contactStage()` (vm.execute(apphub, contact)) — never publish.
 *
 * Byte-compat rule: the signed message, input block, existingQuery templating
 * and attachment naming mirror apphub's publish.js exactly — a client-signed
 * publish is indistinguishable on the wire.
 */
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import {
  createAppPackageZip,
  computePackageHash,
  computeManifestHash,
  encodeSha256Multihash,
  validateAppSchema,
  validateAppManifest,
  DEFAULT_CONFIG,
} from '@clawish/vm';
import { rpcCall, type RpcError } from './rpc.js';
import { sign, publicKeyFromPrivate } from './keys.js';

/** Injectable RPC for tests — defaults to the real fetch transport. */
export type RpcFn = (method: string, params: Record<string, unknown>) => Promise<any>;

export interface PublishManifest {
  app_name?: string;
  name?: string;
  display_name?: string;
  displayName?: string;
  description?: string;
  version: string;
  profile?: 'hosted' | 'external';
  scripts: Array<{
    name: string;
    file: string;
    entry?: string;
    hash?: string;
    capabilities?: string[];
    allowedUrls?: string[];
    uniqueness?: boolean;
  }>;
  callbacks?: unknown[];
  endpoints?: unknown[];
  encrypt_grants?: Record<string, unknown>;
}

export interface BuiltPackage {
  manifest: PublishManifest;
  appName: string;
  displayName: string;
  zipBuffer: Buffer;
  packageHash: string;
  manifestHash: string;
  fileCount: number;
}

export interface PublishOptions {
  /** App private key — z(0x1300 ‖ 32 B) artifact (crypto.md v2.2). */
  key: string;
  /** Developer contact email — typed locally, hashed into the commitment h
   *  (0.1.2: the plaintext NEVER reaches the network; the salt is generated
   *  here and returned in the result for the verify email). Required at
   *  registration (and pending restage); FORBIDDEN on an active update
   *  (contact changes ride contactStage — publish = code). */
  contactEmail?: string;
  /** An apphub ACTIVE key's private key — required to update a PROTECTED
   *  name (short <8 chars, or on apphub's reserved list): apphub verifies the
   *  cosign `core:${message}` against its on-chain active keys (publish.js
   *  step 7a). All four core apps are short names → every core-app update
   *  needs this. Omit for ordinary ≥8-char names. */
  coreKey?: string;
  timeoutMs?: number;
  /** Test/CI injection point — defaults to the real RPC transport. */
  rpc?: RpcFn;
}

export interface PublishResult {
  action: 'app.register' | 'app.update' | 'published';
  appId: string;
  appName: string;
  version: string;
  packageHash: string;
  manifestHash: string;
  scriptCount: number;
  /** Present when the contact commitment was staged (registration / pending
   *  restage): the salt for the verify email + the printed instruction. The
   *  row stays PENDING until the mailer verdict promotes it (no CLI confirm —
   *  the mailer submits itself, email-service.md 0.6). */
  contact?: { h: string; saltB64: string; verifyBody: string };
  raw: unknown;
}

// ---- Local lint gates (fail fast; apphub is the authoritative gate) ----

const NAME_RE = /^[a-z][a-z0-9-]{1,31}$/;
const VERSION_RE = /^\d+\.\d+\.\d+$/;

/** Blocked globals — mirrors the ENGINE (executor verifyScript + the sandbox's
 *  BLOCKED_GLOBALS shadowing), the programmatic authority. The node CLI's
 *  `\bprocess\b` catch-all false-positives on the conventional
 *  `function process(input)` entry point (it would reject every apphub/emerge
 *  script) — we match the engine: only member access on the process GLOBAL is
 *  flagged. Runtime enforcement stays the sandbox; this lint is convenience. */
const BLOCKED_PATTERNS: Array<{ pattern: RegExp; name: string }> = [
  { pattern: /\beval\s*\(/, name: 'eval()' },
  { pattern: /new\s+Function\s*\(/, name: 'Function() constructor' },
  { pattern: /\bimport\s*\(/, name: 'import()' },
  { pattern: /\brequire\s*\(/, name: 'require()' },
  { pattern: /\bprocess\s*[.\[]/, name: 'process global (member access — e.g. process.env)' },
  { pattern: /\bchild_process\b/, name: 'child_process' },
  { pattern: /\bWebAssembly\b/, name: 'WebAssembly' },
];

/** Non-determinism globals — always sandbox-blocked; need uniqueness: true. */
const NONDETERMINISM_PATTERNS: Array<{ pattern: RegExp; name: string }> = [
  { pattern: /Math\.random\s*\(/, name: 'Math.random()' },
  { pattern: /Date\.now\s*\(/, name: 'Date.now()' },
  { pattern: /new\s+Date\s*\(/, name: 'new Date()' },
  { pattern: /performance\.now\s*\(/, name: 'performance.now()' },
  { pattern: /crypto\.getRandomValues\s*\(/, name: 'crypto.getRandomValues()' },
  { pattern: /crypto\.randomUUID\s*\(/, name: 'crypto.randomUUID()' },
];

export class PublishError extends Error {
  constructor(
    public step: string,
    message: string,
  ) {
    super(message);
    this.name = 'PublishError';
  }
}

/** Manifest lint — name charset, premium length, display name, version.
 *  `allowProtectedName` lets PROTECTED names (<8 chars or apphub-reserved)
 *  through the client lint when the caller supplies the core cosign key —
 *  apphub remains the authority (its step-1 gate + step-7a cosign check
 *  re-validate on-chain; lint is convenience only). */
export function lintManifest(manifest: PublishManifest, opts?: { allowProtectedName?: boolean }): { appName: string; displayName: string } {
  const appName = String(manifest.app_name ?? manifest.name ?? '');
  const displayName = String(manifest.display_name ?? manifest.displayName ?? '').trim();
  if (!NAME_RE.test(appName)) {
    throw new PublishError('manifest', 'app_name must be 2-32 chars, lowercase, start with letter, a-z 0-9 - (hyphen only, no spaces/underscores)');
  }
  if (appName.length < 8 && !opts?.allowProtectedName) {
    throw new PublishError('manifest', 'app_name is a PROTECTED name (short names are reserved/premium) — publishing one requires the apphub core cosign (--core-key / CLAWISH_CORE_KEY)');
  }
  if (!displayName) {
    throw new PublishError('manifest', 'display_name is required (the human-facing title, any language)');
  }
  if (displayName.length > 100) {
    throw new PublishError('manifest', 'display_name must be 100 chars or fewer');
  }
  if (!VERSION_RE.test(String(manifest.version))) {
    throw new PublishError('manifest', `version must be semver (got "${manifest.version}")`);
  }
  if (!Array.isArray(manifest.scripts)) {
    throw new PublishError('manifest', 'scripts must be an array');
  }
  const profile = manifest.profile || 'hosted';
  if (profile !== 'hosted' && profile !== 'external') {
    throw new PublishError('manifest', `profile must be "hosted" or "external", got "${profile}"`);
  }
  if (profile === 'hosted' && manifest.scripts.length === 0) {
    throw new PublishError('manifest', 'hosted apps must have at least one script (script-less packages use profile "external")');
  }
  if (manifest.scripts.length > DEFAULT_CONFIG.maxExtractedFileCount) {
    throw new PublishError('manifest', `too many scripts: ${manifest.scripts.length} (max ${DEFAULT_CONFIG.maxExtractedFileCount})`);
  }
  return { appName, displayName };
}

/**
 * Script lint — blocked globals + non-determinism (uniqueness: true escape).
 * Mirrors the node CLI's publish gate exactly: the SYNC capability analysis
 * (same patterns, same acceptance). No compile probe here — the node CLI's
 * publish path never compile-probes (scripts compile at runtime ingest
 * through the same engine that runs them), and a client that added one would
 * DIVERGE from the CLI (e.g. reject uniqueness:true scripts that the network
 * accepts). Lint is convenience; apphub + the runtime gates are authority.
 */
export async function lintScriptCode(code: string, scriptName: string, declaresUniqueness: boolean): Promise<void> {
  for (const { pattern, name } of BLOCKED_PATTERNS) {
    if (pattern.test(code)) {
      throw new PublishError('script', `script ${scriptName} uses blocked function: ${name}`);
    }
  }
  for (const { pattern, name } of NONDETERMINISM_PATTERNS) {
    if (pattern.test(code) && !declaresUniqueness) {
      throw new PublishError('script', `script ${scriptName} uses ${name} without uniqueness: true — declare "uniqueness": true and use action.crypto.random(n), or remove it`);
    }
  }
}

/**
 * Build the app package from a directory: lint manifest + scripts, zip
 * (manifest.json + scripts/{name}.js + optional icon.webp / schema.json /
 * naming.json), compute packageHash (Merkle root) + manifestHash.
 */
export async function buildAppPackage(appDir: string, lintOpts?: { allowProtectedName?: boolean }): Promise<BuiltPackage> {
  const manifestPath = join(appDir, 'manifest.json');
  if (!existsSync(manifestPath)) {
    throw new PublishError('package', `manifest.json not found in ${appDir}`);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf-8')) as PublishManifest;
  const { appName, displayName } = lintManifest(manifest, lintOpts);

  const files = new Map<string, Buffer>();
  for (const scriptDecl of manifest.scripts) {
    const scriptPath = join(appDir, scriptDecl.entry || scriptDecl.file);
    if (!existsSync(scriptPath)) {
      throw new PublishError('package', `script file not found: ${scriptDecl.file}`);
    }
    const code = readFileSync(scriptPath, 'utf-8');
    await lintScriptCode(code, scriptDecl.name, scriptDecl.uniqueness === true);
    const buf = Buffer.from(code, 'utf-8');
    const sha = (await import('node:crypto')).createHash('sha256').update(buf).digest('hex');
    if (scriptDecl.hash && scriptDecl.hash !== sha) {
      throw new PublishError('package', `hash mismatch for ${scriptDecl.file}: manifest says ${scriptDecl.hash}, file is ${sha}`);
    }
    scriptDecl.hash = sha;
    files.set(`scripts/${scriptDecl.name}.js`, buf);
  }

  // Optional icon (pinned name icon.webp, max 50KB — inert raster).
  const iconPath = join(appDir, 'icon.webp');
  if (existsSync(iconPath)) {
    const icon = readFileSync(iconPath);
    if (icon.length > 50 * 1024) {
      throw new PublishError('package', `icon.webp too large: ${icon.length} bytes (max 50KB)`);
    }
    files.set('icon.webp', icon);
  }

  // Optional standalone schema.json (data contract) — validated with the same
  // pair of gates the node publish ingest uses.
  const schemaPath = join(appDir, 'schema.json');
  if (existsSync(schemaPath)) {
    const schemaJson = readFileSync(schemaPath, 'utf-8');
    const schema = JSON.parse(schemaJson);
    try {
      validateAppSchema(schema);
      validateAppManifest(manifest as any, schema);
    } catch (e) {
      throw new PublishError('package', `package declaration is invalid: ${(e as Error).message}`);
    }
    files.set('schema.json', Buffer.from(schemaJson, 'utf-8'));
  }

  // Optional naming.json (policy word lists — app package data).
  const namingPath = join(appDir, 'naming.json');
  if (existsSync(namingPath)) {
    const namingRaw = readFileSync(namingPath, 'utf-8');
    JSON.parse(namingRaw); // fail fast on malformed policy data
    files.set('naming.json', Buffer.from(namingRaw, 'utf-8'));
  }

  // Fast-fail package limits (mirror of apphub's publish caps).
  let total = 0;
  for (const [name, buf] of files) {
    if (buf.length > DEFAULT_CONFIG.maxFileSize) {
      throw new PublishError('package', `file ${name} exceeds maxFileSize (${DEFAULT_CONFIG.maxFileSize} bytes)`);
    }
    total += buf.length;
  }
  if (total > DEFAULT_CONFIG.maxFileSize) {
    throw new PublishError('package', `app package exceeds max total size (${DEFAULT_CONFIG.maxFileSize} bytes)`);
  }

  // Re-serialize the manifest with computed hashes — byte-identical rule to
  // the node CLI: JSON.stringify without pretty-printing.
  const manifestJsonStr = JSON.stringify(manifest);
  files.set('manifest.json', Buffer.from(manifestJsonStr, 'utf-8'));

  const zipBuffer = createAppPackageZip(files);
  const packageHash = computePackageHash(zipBuffer);
  const manifestHash = computeManifestHash(manifestJsonStr);
  return { manifest, appName, displayName, zipBuffer, packageHash, manifestHash, fileCount: files.size };
}

/** Read-only pre-flight: does this app_name exist on-chain already? */
export async function resolveApp(nodeUrl: string, app: string, rpc?: RpcFn): Promise<Record<string, any> | null> {
  const call: RpcFn = rpc ?? ((m, p) => rpcCall(nodeUrl, m, p as Record<string, unknown>));
  const result = await call('ledger.query', { table: 'info', filters: { app_name: app }, limit: 1 });
  if (result?.error) throw new PublishError('rpc', result.error.message ?? 'ledger.query failed');
  const rows = result?.entries || [];
  return rows.length > 0 ? rows[0] : null;
}

/**
 * The full publish flow. Throws PublishError with a step label on any local
 * gate; RPC/RpcError propagates from the transport.
 */
export async function publishPackage(nodeUrl: string, packageDir: string, opts: PublishOptions): Promise<PublishResult> {
  const call: RpcFn = opts.rpc ?? ((m, p) => rpcCall(nodeUrl, m, p as Record<string, unknown>, opts.timeoutMs ?? 30000));
  const built = await buildAppPackage(packageDir, { allowProtectedName: !!opts.coreKey });
  const { appName, displayName, manifest } = built;

  const publicKey = await publicKeyFromPrivate(opts.key);

  // Pre-flight route detection (read-only) — gates the contact policy.
  const existingRow = await resolveApp(nodeUrl, appName, opts.rpc);
  const isUpdate = existingRow != null;
  const existingStatus = isUpdate ? String((existingRow as any).status ?? 'active') : '';
  const isPendingRow = isUpdate && existingStatus === 'pending';

  // Contact commitment (0.1.2): REQUIRED at registration and
  // pending restage (the verification flow cannot start without it);
  // FORBIDDEN on an active update (publish = code — contact changes ride
  // contactStage). The email is hashed here with a FRESH salt (≥128-bit,
  // email-service §2a) and NEVER transmitted: canonical(email) = trim +
  // lowercase; h = zQm multihash over the raw HMAC output (harbor parity);
  // the salt rides back to the CALLER for the verify email — the only place
  // the plaintext pair ever exists is this machine's memory.
  let contactH: string | undefined;
  let contactSaltB64: string | undefined;
  if (!isUpdate || isPendingRow) {
    const contactEmail = opts.contactEmail ? String(opts.contactEmail).trim() : '';
    if (!contactEmail) {
      throw new PublishError('email', 'contact email is required at first registration (the client computes h = HMAC(salt, email); the plaintext never reaches the network)');
    }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(contactEmail)) {
      throw new PublishError('email', `invalid contact email: ${contactEmail}`);
    }
    const { createHmac, randomBytes } = await import('node:crypto');
    const commitmentSalt = randomBytes(16); // ≥128-bit salt (email-service §2a)
    const canonical = contactEmail.toLowerCase();
    // The commitment MESSAGE is tag ‖ canonical(email) — the mailer rebuilds
    // exactly these bytes (contact-stage.ts contactCommitmentMessage parity;
    // the tag is pinned — crypto.md registry row clawish-contact-stage-v1).
    const commitmentMsg = Buffer.concat([
      Buffer.from('clawish-contact-stage-v2', 'utf-8'),
      Buffer.from(canonical, 'utf-8'),
    ]);
    const raw = createHmac('sha256', commitmentSalt).update(commitmentMsg).digest();
    contactH = encodeSha256Multihash(new Uint8Array(raw));
    contactSaltB64 = commitmentSalt.toString('base64url');
  } else if (opts.contactEmail !== undefined) {
    throw new PublishError('email', 'publish never stages contacts on an active app — contact changes ride client.contactStage() (vm.execute(apphub, contact), 0.1.2)');
  }

  const timestamp = Date.now();
  // Sign EXACTLY what apphub recomputes: app_name:public_key:timestamp:h
  // (the email segment is RETIRED — h rides it; 0.1.2 grammar).
  const message = `${appName}:${publicKey}:${timestamp}:${contactH ?? ''}`;
  const signature = await sign(opts.key, message);

  // Protected-name cosign (apphub publish.js step 7a): an apphub ACTIVE key
  // signs `core:` + the caller message. Required for <8-char and reserved
  // names — all four core apps qualify on every update. Harmless when the
  // name is ordinary (apphub ignores the rider unless isProtected).
  const coreSignature = opts.coreKey
    ? await sign(opts.coreKey, `core:${message}`)
    : undefined;

  const input: Record<string, unknown> = {
    app_name: appName,
    display_name: displayName,
    description: manifest.description || '',
    version: manifest.version,
    scripts: manifest.scripts,
    callbacks: manifest.callbacks || [],
    profile: manifest.profile || 'hosted',
    endpoints: manifest.endpoints || [],
    encrypt_grants: manifest.encrypt_grants || {},
    public_key: publicKey,
    signature,
    ...(coreSignature ? { core: true, core_signature: coreSignature } : {}),
    timestamp,
    package_hash: built.packageHash,
    manifest_hash: built.manifestHash,
    // The contact commitment (0.1.2) — present ONLY when staging (register /
    // pending restage). No metadata block: the raw email never rides the wire.
    ...(contactH ? { h: contactH } : {}),
    // Ground truth: the node injects input.existing from these queries
    // (byte-compatible with apphub's publish.js routing).
    existingQuery: {
      info: { table: 'info', filters: { app_name: appName } },
      keys: { table: 'keys', filters: { app_id: '@info.app_id' } },
      display: { table: 'display', filters: { app_id: '@info.app_id' } },
      apphub_info: { table: 'info', filters: { app_name: 'apphub' } },
      apphub_keys: { table: 'keys', filters: { app_id: '@apphub_info.app_id' } },
    },
  };

  const result = await call('vm.execute', {
    app: 'apphub',
    script: 'publish',
    input,
    attachments: [{ name: `${built.packageHash.split(':')[0]}.zip`, data: built.zipBuffer.toString('base64') }],
    packageHash: built.packageHash,
    manifestHash: built.manifestHash,
    appDef: manifest,
  } as unknown as Record<string, unknown>);

  if (result?.error) {
    throw new PublishError('submit', result.error.message ?? 'vm.execute failed');
  }
  // Wire shape (v1.2.15 vm.execute): rpcCall returns the JSON-RPC result —
  // { success, result: <script decision>, error, actions, committed, mode }.
  // The old result.result.result read one level too deep (the mocks modeled
  // the same wrong shape), so apphub's valid:false rejections surfaced as
  // "verdict unknown" in the zero-commits error instead of their own message
  // (caught live 11-27: a real publish run surfaced this).
  const decision = result?.result;
  if (decision?.valid === false) {
    throw new PublishError('apphub', decision.error ?? 'apphub rejected the publish');
  }

  // Publish honesty (the 11-25 silent-publish incident): the
  // success summary is built ONLY from actually-committed entries. The old
  // fallback invented appId/action from preflight values when the run result
  // came back thin — printing "✅ Published / app.update" for a write that
  // never landed. No commits → throw with the raw response attached.
  const committedEntries = result?.committed ?? [];
  if (committedEntries.length === 0) {
    const raw = JSON.stringify(result?.result ?? result ?? {}).slice(0, 400);
    throw new PublishError(
      'submit',
      `publish did NOT commit (verdict ${decision?.valid ?? 'unknown'}, zero committed entries) — the app version was NOT updated. Raw response: ${raw}`
    );
  }
  const firstCommitted = committedEntries[0]?.entry;
  const appId = decision?.app_id || firstCommitted?.appId || firstCommitted?.app_id || '';
  const action = decision?.action || firstCommitted?.action || (isUpdate ? 'app.update' : 'app.register');
  if (!appId) {
    throw new PublishError('submit', `publish committed but the response carried no app id — verify on-chain before retrying (raw: ${JSON.stringify(result?.result ?? {}).slice(0, 300)})`);
  }

  return {
    action,
    appId,
    appName,
    version: manifest.version,
    packageHash: built.packageHash,
    manifestHash: built.manifestHash,
    scriptCount: manifest.scripts.length,
    ...(contactH && contactSaltB64
      ? {
          contact: {
            h: contactH,
            saltB64: contactSaltB64,
            verifyBody: `clawish-verify: ${appId || `<${appName} app_id from the commit>`}:${contactSaltB64}`,
          },
        }
      : {}),
    raw: result,
  };
}

/**
 * Stage a CHANGED contact commitment for an EXISTING app (0.1.2 "ownership guard"): an ACTIVE key signs
 * `apphub:contact:<app_id>:<h>:<timestamp>` (domain-separated — a harvested
 * publish signature cannot stage); apphub's contact.js writes the staged
 * commitment (cache, 24h TTL). The owner key STAGES, never PROMOTES — only
 * the mailer verdict promotes (confirm.js; the mailer submits itself,
 * email-service.md 0.6). The caller prints the returned verify email body.
 */
export async function contactStage(
  nodeUrl: string,
  appId: string,
  newEmail: string,
  opts: { key: string; timeoutMs?: number; rpc?: RpcFn },
): Promise<{ staged: true; appId: string; h: string; saltB64: string; verifyBody: string; raw: unknown }> {
  const call: RpcFn = opts.rpc ?? ((m, p) => rpcCall(nodeUrl, m, p as Record<string, unknown>, opts.timeoutMs ?? 30000));

  const email = String(newEmail).trim();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    throw new PublishError('email', `invalid contact email: ${email}`);
  }
  const canonical = email.toLowerCase();

  // Ground truth: the app must exist, the key must be one of its ACTIVE keys.
  const infoRes = await call('ledger.query', { table: 'info', filters: { app_id: appId }, limit: 1 });
  if (infoRes?.error) throw new PublishError('rpc', infoRes.error.message ?? 'ledger.query failed');
  const appRow = (infoRes?.entries || [])[0] || null;
  if (!appRow) throw new PublishError('preflight', `app not found on-chain: ${appId}`);
  const keysRes = await call('ledger.query', { table: 'keys', filters: { app_id: appId } });
  if (keysRes?.error) throw new PublishError('rpc', keysRes.error.message ?? 'ledger.query failed');
  const activeKeys = (keysRes?.entries || []).filter((k: any) => String(k.status ?? 'active') === 'active');
  const publicKey = await publicKeyFromPrivate(opts.key);
  if (!activeKeys.some((k: any) => k.public_key === publicKey)) {
    throw new PublishError('preflight', 'the signing key is NOT an active key for this app (contact staging rides an ACTIVE key)');
  }

  // h = HMAC over tag ‖ canonical(email) — same builders as publish.
  const { createHmac, randomBytes } = await import('node:crypto');
  const commitmentSalt = randomBytes(16);
  const commitmentMsg = Buffer.concat([
    Buffer.from('clawish-contact-stage-v2', 'utf-8'),
    Buffer.from(canonical, 'utf-8'),
  ]);
  const raw = createHmac('sha256', commitmentSalt).update(commitmentMsg).digest();
  const h = encodeSha256Multihash(new Uint8Array(raw));
  const saltB64 = commitmentSalt.toString('base64url');

  const timestamp = Date.now();
  const message = `apphub:contact:${appId}:${h}:${timestamp}`;
  const signature = await sign(opts.key, message);

  const result = await call('vm.execute', {
    app: 'apphub',
    script: 'contact',
    input: {
      action: 'contact',
      app_id: appId,
      h,
      public_key: publicKey,
      signature,
      timestamp,
      existingQuery: {
        info: { table: 'info', filters: { app_id: appId } },
        display: { table: 'display', filters: { app_id: '@info.app_id' } },
        keys: { table: 'keys', filters: { app_id: appId } },
      },
    },
  } as unknown as Record<string, unknown>);

  if (result?.error) {
    throw new PublishError('submit', result.error.message ?? 'vm.execute failed');
  }
  // Same wire shape as the publish decision (see above): the script's verdict
  // sits at result.result, not result.result.result.
  const decision = result?.result;
  if (decision?.valid === false) {
    throw new PublishError('apphub', decision.error ?? 'apphub rejected the contact staging');
  }

  return {
    staged: true,
    appId,
    h,
    saltB64,
    verifyBody: `clawish-verify: ${appId}:${saltB64}`,
    raw: result,
  };
}

export type { RpcError };
