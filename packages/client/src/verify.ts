/**
 * @clawish/client — package verification + local execution (sdk.md 2.0.0 §5).
 *
 * The verification ladder:
 *   verifyPackage   — fetch the committed zip, recompute packageHash from the
 *                     SAME bytes (byte-identical algorithm in @clawish/vm —
 *                     one artifact), compare to the on-chain hash, parse and
 *                     validate manifest/schema with the same gates the node
 *                     uses at publish.
 *   verifyScript    — check a script's leaf hash against the package Merkle
 *                     root via its filemeta proof path.
 *   dryRun          — execute locally through the embedded @clawish/vm engine
 *                     with an explicit seed. INFORMATIONAL ONLY — a local
 *                     result is a claim, never a network fact (sdk.md §5
 *                     boundary 1). The returned seed and the run id are
 *                     caller-chosen; nothing is submitted.
 *
 * NOT implemented here (deliberately, sdk.md §7): submitting local results as
 * claims; replaying live action.request — scripts using request/secrets cannot
 * fully run locally (explicit, not half-working).
 */
import {
  computePackageHash,
  parseAppPackageZip,
  extractZipFiles,
  readFileMeta,
  verifyMerkleProof,
  runScriptInQuickJS,
  DEFAULT_CONFIG,
  type AppPackage,
  type ExecutionConfig,
  type RunSeed,
  type VMResult,
} from '@clawish/vm';
import { downloadPackage } from './rpc.js';

export interface PackageVerification {
  appId: string;
  /** The packageHash we recomputed from the fetched bytes. */
  computedHash: string;
  /** The packageHash the caller expected (the on-chain commitment). */
  expectedHash: string;
  /** computed === expected */
  match: boolean;
  /** Parse + validate gates (same validators the node runs at publish). */
  parsed: AppPackage;
  /** Per-script leaf-hash verification against the Merkle root. */
  scripts: Record<string, { verified: boolean }>;
}

/** Fetch + recompute + compare + parse. Throws on transport/parse errors. */
export async function verifyPackage(
  nodeUrl: string,
  appId: string,
  expectedHash: string,
): Promise<PackageVerification> {
  const zip = await downloadPackage(nodeUrl, appId, expectedHash);
  const computedHash = computePackageHash(zip);
  const parsed = parseAppPackageZip(zip); // manifest + schema gates run here

  // Per-script Merkle verification (filemeta.json leaf + proof → root).
  const meta = readFileMeta(zip);
  const files = extractZipFiles(zip);
  const scripts: Record<string, { verified: boolean }> = {};
  for (const [name, s] of parsed.scripts) {
    let verified = false;
    if (meta && meta.root === computedHash) {
      const zipPath = [...files.keys()].find(
        f => f === `scripts/${name}.js` || f.endsWith(`/${name}.js`),
      );
      const entry = zipPath ? meta.files?.[zipPath] : undefined;
      if (entry && entry.hash === s.hash) {
        verified = verifyMerkleProof(s.hash, entry.proof, meta.root);
      }
    }
    scripts[name] = { verified };
  }

  return { appId, computedHash, expectedHash, match: computedHash === expectedHash, parsed, scripts };
}

export interface DryRunOptions {
  seed: RunSeed;
  config?: Partial<ExecutionConfig>;
  /** App data rows the script may read via action.state (caller-supplied —
   *  the client has no storage; fetch committed rows via RPC if needed). */
  kvData?: Array<{ collection: string; key: string; value: string | null; signature: string }>;
  /** The app ULID to stamp into the run output (RunOutput.app_id — defaults
   *  to the package name; a dry-run is informational either way). */
  appId?: string;
}

/**
 * Local execution — informational. Returns the full engine result (result,
 * actions, tick workload). The caller-chosen seed makes the run reproducible.
 */
export async function dryRun(
  pkg: AppPackage,
  scriptName: string,
  input: unknown,
  opts: DryRunOptions,
): Promise<VMResult> {
  const script = pkg.scripts.get(scriptName);
  if (!script) {
    throw new Error(`script '${scriptName}' not in package`);
  }
  const started = Date.now();
  const out = await runScriptInQuickJS(
    {
      code: script.code,
      hash: script.hash,
      appId: opts.appId ?? pkg.appDef?.name ?? 'client-dry-run',
      capabilities: (pkg.appDef?.scripts.find(s => s.name === scriptName)?.capabilities ?? []) as string[],
      uniqueness: pkg.appDef?.scripts.find(s => s.name === scriptName)?.uniqueness,
      solo: pkg.appDef?.scripts.find(s => s.name === scriptName)?.solo,
      allowedUrls: pkg.appDef?.scripts.find(s => s.name === scriptName)?.allowedUrls,
    },
    input,
    { ...DEFAULT_CONFIG, ...opts.config },
    opts.kvData ?? [],
    opts.seed,
    'client-dry-run',
  );
  return {
    success: !out.error,
    result: out.result,
    error: out.error,
    actions: out.actions,
    workload: { ticks: out.workload },
    executionTime: Date.now() - started,
  };
}
