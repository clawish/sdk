/**
 * Cell Engine — QuickJS (VM_VERSION 1).
 *
 * The engine that actually executes Smart App scripts inside the cell
 * (vm.md "Cell Engine") — the ONLY execution path (direct-to-QuickJS; the
 * node:vm/V8 path is deleted):
 *
 *   Host (Node) → worker process → QuickJS-in-WASM context (the cell)
 *
 * Why QuickJS: pure interpreter (no JIT), byte-explicit execution, and an
 * interrupt handler that fires on a fixed internal interval — so workload
 * becomes a DETERMINISTIC measure (same code + input + seed + VM_VERSION →
 * identical result AND identical tick count on every node). V8's JIT made any
 * honest metering structurally impossible.
 *
 * Embedding: quickjs-emscripten (QuickJS compiled to WASM). Per run we build a
 * fresh runtime + context (cheap once the WASM module is memoized) and tear it
 * down after — a runaway script can only wreck its own cell.
 *
 * The `action.*` surface bridges across the WASM boundary through a JSON
 * funnel: ONE sync host function (v0.8.63 — the asyncified path is GONE;
 * the async path for action.crypto.verify). The guest prelude builds the full
 * `action` object out of the funnel; scripts never see the bridge. All host
 * logic (metering, actions, seed stream) stays in sandbox.ts — buildActionApi
 * runs on the HOST exactly as before; the engine only marshals calls to it.
 *
 * Determinism contract (pinned by VM_VERSION 1):
 *   - workload = interrupt ticks (QuickJS's fixed internal check interval,
 *     ≈ thousands of interpreter steps per tick — the exact interval is part
 *     of this VM_VERSION's contract, not the upstream engine's exposure).
 *   - out-run actions capped by maxOutrunActions at record time (sandbox).
 *   - no wall clock: Date is deleted from the context global AND lexically
 *     shadowed (a Function-constructor escape finds `undefined`, not a clock).
 *   - no timers: QuickJS has none; the shadow list keeps reference errors
 *     consistent with the previous engine.
 *   - Math.random unreachable: global Math replaced with a shadow missing
 *     `random` (covers Function-constructor escapes too).
 *   - randomness only via action.crypto.* (the delegator's signed seed).
 */

import {
  newQuickJSAsyncWASMModule,
  type QuickJSAsyncContext,
  type QuickJSAsyncWASMModule,
} from 'quickjs-emscripten';

import { createRun, buildActionApi, type RunContext } from './sandbox.js';
import type { ScriptInfo, ExecutionConfig, AppDataSnapshot, RunSeed, VmAction } from './types.js';
import { DEFAULT_CONFIG } from './types.js';
import { drawLocalSeed } from './entropy.js';

/**
 * ASYNC module per RUN (v0.8.63): Asyncify state lives in the WASM MODULE, so
 * every context that can suspend needs its OWN module instance — sharing one
 * module across sequential cells corrupts module-level Asyncify state and
 * aborts QuickJS (js_free_shape0 / free_zero_refcount — Dad's Sep 13 genesis
 * crash; quickjs-emscripten README: "each instance can suspend and resume
 * independently"). The Feb 12 memoized-module optimization traded correctness
 * for boot cost; boot is ~100ms per cell — correctness wins.
 */
async function freshAsyncModule(): Promise<QuickJSAsyncWASMModule> {
  return newQuickJSAsyncWASMModule();
}

/** Functions shadowed (`const X = undefined`) at the top of the guest wrapper —
 *  parity with the previous engine's block list. The QuickJS context also does
 *  not expose process/require at all; shadows keep the reference-error shape
 *  uniform and cover Function-constructor escape attempts for the names the
 *  context does still carry (Date is additionally DELETED below). */
const BLOCKED_GLOBALS = [
  'eval',
  'Function',
  'require',
  'process',
  'child_process',
  'WebAssembly',
  '__filename',
  '__dirname',
  'module',
  'exports',
  'global',
  'GLOBAL',
  'root',
  'Date',
  'performance',
  'setTimeout',
  'setInterval',
] as const;

/**
 * Guest-side Math shadow preserving every deterministic member but `random`
 * (identical to the previous engine's SHADOW_MATH).
 */
const SHADOW_MATH = `const Math = (() => {
  const m = {};
  for (const k of Object.getOwnPropertyNames(globalThis.Math)) {
    if (k !== 'random') m[k] = globalThis.Math[k];
  }
  return m;
})();`;

/**
 * Guest prelude — builds the `action.*` surface from the host funnel and
 * hardens the context global (Date deleted, Math.random stripped, Function-
 * constructor escape targets removed). Evaluated once per run, before the
 * user wrapper. Every host call marshals as a JSON array string through
 * __hostInvoke (sync — v0.8.63 removed the asyncified path entirely); errors round-trip as
 * { __error } and re-throw guest-side with the host's message.
 */
const PRELUDE = `
(() => {
  const __invoke = globalThis.__hostInvoke;
  const __call = (op, args) => {
    const r = JSON.parse(__invoke(JSON.stringify([op, ...args])));
    if (r && r.__error) throw new Error(r.__error);
    return r;
  };
  globalThis.action = {
    state: {
      get: (c, k) => __call('state.get', [c, k]),
      list: (c, p) => __call('state.list', [c, p ?? '']),
    },
    pkg: {
      list: (p) => __call('pkg.list', [p ?? '']),
      get: (k) => __call('pkg.get', [k]),
    },
    schedule: (j) => __call('schedule.set', [j]),
    cancel: (id) => __call('schedule.cancel', [id]),
    write: (batch, ns, opts) => __call('write', [batch, ns, opts]),
    time: { now: () => __call('time.now', []) },
    crypto: {
      sha256: (d) => __call('crypto.sha256', [d]),
      sha256Digest: (d) => __call('crypto.sha256Digest', [d]),
      sha256Base64: (d) => __call('crypto.sha256Base64', [d]),
      base64ToUtf8: (d) => __call('crypto.base64ToUtf8', [d]),
      // SYNC (v0.8.63): plain value — awaiting it still works (guest microtask).
      verify: (s, d, p) => __call('crypto.verify', [s, d, p]).ok,
      random: (n) => __call('crypto.random', [n]),
      ulid: () => __call('crypto.ulid', []),
      decodeArtifact: (e, c) => __call('crypto.decodeArtifact', [e, c]),
      decodeMultibase: (e) => __call('crypto.decodeMultibase', [e]),
    },
    invoke: (t, s, i) => __call('invoke', [t, s, i]),
    request: (r) => __call('request', [r]),
  };
  // Context-global hardening (defense beyond the wrapper's lexical shadows:
  // a Function-constructor escape resolves against the context global).
  globalThis.Date = undefined;
  globalThis.performance = undefined;
  globalThis.setTimeout = undefined;
  globalThis.setInterval = undefined;
  const __math = {};
  for (const k of Object.getOwnPropertyNames(globalThis.Math)) {
    if (k !== 'random') __math[k] = globalThis.Math[k];
  }
  globalThis.Math = __math;
  delete globalThis.__hostInvoke;
})();
`;

/** Strip ES module `export` syntax (same normalization as the previous engine). */
function normalizeScript(code: string): string {
  return code
    .replace(/export\s+/g, '')
    .replace(/;\s*$/, '');
}

/** Host funnel — routes one marshaled action call into the host action API. */
function funnelAction(run: RunContext, api: ReturnType<typeof buildActionApi>, json: string): unknown {
  const [op, ...args] = JSON.parse(json) as [string, ...any[]];
  switch (op) {
    case 'state.get': return api.state.get(args[0], args[1]) ?? null;
    case 'state.list': return api.state.list(args[0], args[1] ?? '');
    case 'pkg.list': return api.pkg.list(args[0] ?? '');
    case 'pkg.get': return api.pkg.get(args[0]);
    case 'schedule.set': api.schedule(args[0]); return null;
    case 'schedule.cancel': api.cancel(args[0]); return null;
    case 'write': api.write(args[0], args[1], args[2]); return null;
    case 'time.now': return api.time.now();
    case 'crypto.sha256': return api.crypto.sha256(args[0]);
    case 'crypto.sha256Digest': return api.crypto.sha256Digest(args[0]);
    case 'crypto.sha256Base64': return api.crypto.sha256Base64(args[0]);
    case 'crypto.base64ToUtf8': return api.crypto.base64ToUtf8(args[0]);
    case 'crypto.verify': return { ok: api.crypto.verify(args[0], args[1], args[2]) };
    case 'crypto.random': return api.crypto.random(args[0]);
    case 'crypto.ulid': return api.crypto.ulid();
    case 'crypto.decodeArtifact': return api.crypto.decodeArtifact(args[0], args[1]);
    case 'crypto.decodeMultibase': return api.crypto.decodeMultibase(args[0]);
    case 'invoke': api.invoke(args[0], args[1], args[2]); return null;
    case 'request': return api.request(args[0]);
    default: throw new Error(`unknown action op: ${op}`);
  }
}

/**
 * Compile-only probe used by verifyScriptAsync: the CALLER wraps the script so
 * nothing executes (an uncalled async arrow compiles its whole body). The
 * probe returns the first compile error, or none. Never throws.
 */
export async function compileCheckInCell(probeCode: string): Promise<{ error?: string }> {
  try {
    const out = await runScriptInQuickJS(
      // Compile-only probe: never executes (uncalled async arrow), never
      // writes — appId is a stand-in for the required verified-binding field.
      { appId: 'compile-check', code: probeCode, hash: 'compile-check', capabilities: [] },
      {},
      { ...DEFAULT_CONFIG, maxWorkloadTicks: 1000 },
      [],
      { runTime: 0, entropy: '0'.repeat(64) },
    );
    // A compile failure surfaces as 'cell compile failed: ...' via the settle
    // bridge; a runtime failure would mean the probe EXECUTED (caller bug)
    // — report that as an error too, never silently pass.
    if (out.error && out.error.startsWith('cell compile failed:')) {
      return { error: out.error.replace('cell compile failed: ', '') };
    }
    if (out.error) return { error: `compile probe executed (invalid probe): ${out.error}` };
    return {};
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
}

export interface EngineRunResult {
  result?: any;
  error?: string;
  actions: VmAction[];
  /** interrupt ticks — the workload (VM_VERSION 1). */
  workload: number;
}

/**
 * Run a script in the QuickJS cell (VM_VERSION 1).
 *
 * Fresh runtime + context per run; the WASM module is memoized process-wide.
 * Every failure mode (budget, wall clock, guest exception, OOM) tears the
 * cell down and returns an error — never throws.
 */
export async function runScriptInQuickJS(
  scriptInfo: ScriptInfo,
  input: any,
  config: ExecutionConfig = DEFAULT_CONFIG,
  kvData: AppDataSnapshot[] = [],
  seed?: RunSeed,
  runId = '',
): Promise<EngineRunResult> {
  // Seed provenance is unchanged (sandbox.ts owns it): fail closed on a
  // missing/malformed seed — same contract as the previous engine.
  // app_id comes from the VERIFIED binding (scriptInfo — resolved by
  // appId + packageHash + Merkle root), NEVER from raw input (
  // the output's app_id is an execution-environment fact, engine-injected).
  const run = createRun(
    scriptInfo.appId,
    kvData,
    seed ?? drawLocalSeed(),
    runId,
  );
  const actionApi = buildActionApi(run, config, !!scriptInfo.uniqueness, {
    capabilities: scriptInfo.capabilities,
    allowedUrls: scriptInfo.allowedUrls,
    callbackRoutes: scriptInfo.callbackRoutes,
  });

  const Q = await freshAsyncModule();
  const vm: QuickJSAsyncContext = Q.newContext();

  let ticks = 0;
  let budgetExceeded = false;
  vm.runtime.setInterruptHandler(() => {
    ticks++;
    if (ticks > config.maxWorkloadTicks) {
      budgetExceeded = true;
      return true;
    }
    return false;
  });
  // QuickJS heap cap inside the WASM memory (the worker's --max-old-space-size
  // remains the outer process wall).
  vm.runtime.setMemoryLimit(config.memory);

  // Host funnels.
  const collect = (outcome: { v?: any; e?: string }) => {
    if (outcome.e !== undefined) {
      result = budgetExceeded
        ? { error: `Workload budget exceeded: ${config.maxWorkloadTicks} ticks`, actions: run.actions, workload: ticks }
        : { error: outcome.e, actions: run.actions, workload: ticks };
    } else {
      result = { result: outcome.v, actions: run.actions, workload: ticks };
    }
  };
  let resolveSettle: (o: { v?: any; e?: string }) => void = () => undefined;
  const settledPromise = new Promise<{ v?: any; e?: string }>(r => { resolveSettle = r; });

  const hostInvoke = vm.newFunction('__hostInvoke', (argHandle) => {
    const json = vm.getString(argHandle);
    try {
      const out = funnelAction(run, actionApi, json);
      return vm.newString(JSON.stringify(out ?? null));
    } catch (e: any) {
      return vm.newString(JSON.stringify({ __error: e?.message ?? String(e) }));
    }
  });
  // The settle bridge: the guest wrapper chains .then(__settle) so the host
  // learns the resolved value of the async IIFE (evalCodeAsync does NOT settle
  // guest promises itself — a direct dump comes back {type:'pending'}). The
  // value crosses as JSON so no QuickJS handle ownership escapes the cell.
  const hostSettle = vm.newFunction('__settle', (argHandle) => {
    try {
      resolveSettle(JSON.parse(vm.getString(argHandle)) as { v?: any; e?: string });
    } catch (e: any) {
      resolveSettle({ e: `settle marshal failed: ${e?.message ?? String(e)}` });
    }
    return vm.undefined;
  });
  vm.setProp(vm.global, '__hostInvoke', hostInvoke);
  vm.setProp(vm.global, '__settle', hostSettle);
  hostInvoke.dispose();
  hostSettle.dispose();

  // input as a context global (JSON round-trip keeps marshaling uniform).
  const inputHandle = vm.newString(JSON.stringify(input ?? null));
  vm.setProp(vm.global, '__inputJson', inputHandle);
  inputHandle.dispose();

  // Prelude: action surface + context hardening.
  const preludeResult = vm.unwrapResult(await vm.evalCodeAsync(PRELUDE));
  preludeResult.dispose();

  // User script — same normalization + wrapper shape as the previous engine.
  const code = normalizeScript(scriptInfo.code);
  const isModuleStyle = /\bfunction\s+process\s*\(/.test(code);
  const blockedGlobalsStr = `${SHADOW_MATH}
${BLOCKED_GLOBALS.map(g => `const ${g} = undefined;`).join('\n')}`;

  const wrapper = `${blockedGlobalsStr}
    (async () => {
      "use strict";
      const input = JSON.parse(globalThis.__inputJson ?? 'null');
      ${
        isModuleStyle
          ? `${code}
      return await process(input);`
          : `const __result = (${code});
      if (typeof __result === 'function' && __result.name === 'process') {
        return await __result(input);
      }
      return __result;`
      }
    })()`;

  let result: EngineRunResult | undefined;
  // ONE wall-clock deadline covers both stages: the eval (which runs the
  // synchronous part of the script inside evalCodeAsync) and the settle wait
  // (async guest continuations). The workload budget is the consensus meter;
  // the wall clock is the DoS kill switch (kill need not be consensus-exact —
  // the margin does the work, vm.md "Determinism guarantees").
  let deadlineTimer: any;
  const deadline = new Promise<never>((_, reject) => {
    deadlineTimer = setTimeout(
      () => reject(new Error(`Execution timeout: ${config.maxScriptWallClock}ms`)),
      config.maxScriptWallClock,
    );
  });
  try {
    // The wrapper chains .then(__settle) so the async IIFE's outcome lands in
    // the host. Guest microtasks (asyncified host calls resume as guest jobs)
    // are pumped via executePendingJobs until the settle fires.
    const evalPromise = vm.evalCodeAsync(`${wrapper}.then(
      v => __settle(JSON.stringify({ v: v ?? null })),
      e => __settle(JSON.stringify({ e: String(e) }))
    )`);
    // Deadline path may abandon this promise mid-flight; a late rejection must
    // never surface as an unhandled host rejection (Node would kill the process).
    evalPromise.catch(() => undefined);
    const evaluated = await Promise.race([evalPromise, deadline]);
    // Syntax/compile failure: nothing ran, the .then chain never existed, so
    // no __settle would ever fire — surface the compile error immediately
    // (unwrapResult throws AND disposes the failure handle).
    try {
      const handle = vm.unwrapResult(evaluated);
      handle.dispose();
    } catch (compileErr: any) {
      resolveSettle({ e: `cell compile failed: ${compileErr?.message ?? String(compileErr)}` });
    }
    // Guest job pump (v0.8.63): evalCodeAsync returns as soon as the evaluated
    // expression yields a promise — guest continuations (the .then(__settle)
    // chain) only run when pending jobs execute. resolvePromise is NOT an
    // alternative: it registers .then handles but never drives jobs itself
    // (proven by PoC — it hangs without a pump).
    // The pump is SAFE since v0.8.63 because NOTHING in the cell suspends the
    // WASM runtime anymore: crypto.verify is synchronous (node:crypto), the
    // asyncified host function is gone, and the cell runs on a FRESH WASM
    // MODULE per run (freshAsyncModule) so no module-level asyncify state can
    // ever carry between sequential cells. Re-entry mid-suspension was the
    // Sep 13 genesis crash (quickjs.c js_free_shape0 / free_zero_refcount).
    const pumpTimer = setInterval(() => {
      try { vm.runtime.executePendingJobs(); } catch { /* cell teardown below owns failure reporting */ }
    }, 2);
    let outcome: { v?: any; e?: string };
    try {
      outcome = await Promise.race([settledPromise, deadline]);
    } finally {
      clearInterval(pumpTimer);
    }
    collect(outcome);
  } catch (err: any) {
    const message = err instanceof Error ? err.message : String(err);
    result = budgetExceeded
      ? { error: `Workload budget exceeded: ${config.maxWorkloadTicks} ticks`, actions: run.actions, workload: ticks }
      : { error: message, actions: run.actions, workload: ticks };
  } finally {
    clearTimeout(deadlineTimer);
  }
  if (!result) {
    result = { error: 'cell settled without an outcome', actions: run.actions, workload: ticks };
  }
  // Dispose the CONTEXT first (it owns the global object and every live cell
  // value), THEN the runtime — the reverse order aborts QuickJS
  // (JS_FreeRuntime asserts an empty gc_obj_list). The per-run WASM module
  // (freshAsyncModule) is unwound with the runtime — nothing persists.
  try { vm.dispose(); } catch { /* cell teardown is best-effort */ }
  try { vm.runtime.dispose(); } catch { /* runtime teardown is best-effort */ }
  try { (Q as any).dispose?.(); } catch { /* module teardown is best-effort */ }
  return result;
}
