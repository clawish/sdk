/**
 * SDK conformance library (sdk.md §4) — THE determinism contract, executable.
 *
 *   runVectors()   — replay every vector in vectors.json against the BUILT
 *                    @clawish/vm artifact (the same dist/ every consumer
 *                    embeds) with a fixed seed; compare to goldens.json.
 *   bakeGoldens()  — rebake goldens from live runs (UPDATE_GOLDENS=1).
 *   driftChecks()  — package-copied protocol literals vs the node's
 *                    authoritative sites (value + semantics).
 *
 * Cross-process by construction (a fresh process per CI invocation) — the
 * engine's process-wide WASM memoization cannot hide nondeterminism.
 *
 * Consumers:
 *   - tests/unit/build/conformance.test.ts (in-suite, every npm test)
 *   - tests/conformance/cli.ts (npm run conformance; UPDATE_GOLDENS=1 to bake)
 *   - any external host embedding @clawish/vm: runVectors() against YOUR
 *     artifact — a failed vector means you are not running VM_VERSION 1.
 *
 * Regenerate goldens ONLY with UPDATE_GOLDENS=1 and a reviewed diff — an
 * unintended golden change IS engine skew.
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  runScriptInQuickJS,
  DEFAULT_CONFIG,
  ENTRY_MAX_SIZE,
  APP_SCHEMA_VERSION,
  APP_SCHEMA_SUPPORTED_FROM,
  appSchemaVersionSupported,
  type ScriptInfo,
  type AppDataSnapshot,
  type RunSeed,
} from '@clawish/vm';

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO = resolve(HERE, '../..');

interface VectorFile {
  vm_version: number;
  seed: RunSeed;
  vectors: {
    id: string;
    code: string;
    input: any;
    kvData: AppDataSnapshot[];
    script: { appId: string; capabilities: string[]; uniqueness: boolean };
  }[];
}

const VEC: VectorFile = JSON.parse(readFileSync(join(HERE, 'vectors.json'), 'utf-8'));
const GOLDENS_PATH = join(HERE, 'goldens.json');

export const SEED: RunSeed = VEC.seed;
export const VECTORS = VEC.vectors;
export const VM_VERSION = VEC.vm_version;

const CONFIG = { ...DEFAULT_CONFIG, maxScriptWallClock: 10_000 };

function scriptOf(v: VectorFile['vectors'][number]): ScriptInfo {
  return {
    code: v.code,
    hash: 'conformance-vector',
    appId: v.script.appId,
    capabilities: v.script.capabilities,
    uniqueness: v.script.uniqueness,
  };
}

/** Run one vector, canonicalize the observation (drop undefined keys). */
async function observe(v: VectorFile['vectors'][number]) {
  const out = await runScriptInQuickJS(
    scriptOf(v),
    v.input,
    CONFIG,
    v.kvData,
    SEED,
    'conformance-run',
  );
  const observed: Record<string, unknown> = {
    result: out.result,
    actions: out.actions,
    workload: out.workload,
    error: out.error,
  };
  for (const k of Object.keys(observed)) if (observed[k] === undefined) delete observed[k];
  return observed;
}

/** Replay all vectors against the built artifact; report per-vector pass/fail. */
export async function runVectors(): Promise<{
  results: { id: string; ok: boolean; detail?: string }[];
}> {
  const goldens: Record<string, unknown> = existsSync(GOLDENS_PATH)
    ? JSON.parse(readFileSync(GOLDENS_PATH, 'utf-8'))
    : {};
  const results: { id: string; ok: boolean; detail?: string }[] = [];
  for (const v of VECTORS) {
    try {
      const observed = await observe(v);
      const expected = goldens[v.id];
      if (!expected) {
        results.push({ id: v.id, ok: false, detail: 'no golden (run with UPDATE_GOLDENS=1)' });
        continue;
      }
      assertDeepEqual(observed, expected);
      results.push({ id: v.id, ok: true });
    } catch (e: any) {
      results.push({ id: v.id, ok: false, detail: e?.message ?? String(e) });
    }
  }
  return { results };
}

/** Rebake goldens from live runs — REVIEW THE DIFF (a change = engine skew). */
export async function bakeGoldens(): Promise<void> {
  const goldens: Record<string, unknown> = {};
  for (const v of VECTORS) goldens[v.id] = await observe(v);
  writeFileSync(GOLDENS_PATH, JSON.stringify(goldens, null, 2) + '\n');
}

/** Package-copied protocol literals vs the node's authoritative sites. */
export function driftChecks(): { id: string; ok: boolean; detail?: string }[] {
  const out: { id: string; ok: boolean; detail?: string }[] = [];
  // Dual-context runner: the drift checks compare package-copied literals
  // against the Clawish node's authoritative source files. When those files
  // are absent (a standalone checkout of this repo), the file checks report
  // SKIPPED (ok: true, honest detail) and the vector gate below remains the
  // full determinism proof. In the node's own CI the files exist and the
  // checks run in full.
  const protocolPath = join(REPO, 'src/protocol/constants.ts');
  const nodeverPath = join(REPO, 'src/utils/nodever.ts');
  const standalone = !existsSync(protocolPath) || !existsSync(nodeverPath);
  if (standalone) {
    out.push({ id: 'drift:node-source', ok: true, detail: 'skipped — no node source to drift against; the vectors are the gate' });
    return out;
  }
  const protocol = readFileSync(protocolPath, 'utf-8');
  const nodever = readFileSync(nodeverPath, 'utf-8');
  const mEntry = protocol.match(/export const ENTRY_MAX_SIZE = ([\d\s*]+);/);
  const mCur = nodever.match(/export const APP_SCHEMA_VERSION: number = (\d+);/);
  const mFrom = nodever.match(/export const APP_SCHEMA_SUPPORTED_FROM: number = (\d+);/);
  out.push({
    id: 'drift:ENTRY_MAX_SIZE',
    ok: !!mEntry && ENTRY_MAX_SIZE === eval(mEntry![1]),
    detail: mEntry ? undefined : 'node ENTRY_MAX_SIZE unparseable',
  });
  out.push({
    id: 'drift:APP_SCHEMA_VERSION',
    ok: !!mCur && APP_SCHEMA_VERSION === Number(mCur![1]),
  });
  out.push({
    id: 'drift:APP_SCHEMA_SUPPORTED_FROM',
    ok: !!mFrom && APP_SCHEMA_SUPPORTED_FROM === Number(mFrom![1]),
  });
  out.push({ id: 'drift:supported-range-semantics', ok: appSchemaVersionSupported(1) && !appSchemaVersionSupported(0) && !appSchemaVersionSupported(2) && !appSchemaVersionSupported(1.5) });
  return out;
}

/** Minimal deep equality (JSON-shaped vectors; key order irrelevant). */
function assertDeepEqual(a: unknown, b: unknown): void {
  const ja = JSON.stringify(a);
  const jb = JSON.stringify(b);
  if (ja !== jb) {
    throw new Error(`mismatch\n  actual:   ${ja}\n  expected: ${jb}`);
  }
}
