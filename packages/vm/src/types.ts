/**
 * VM Types — execution, delegation, and storage types
 */

import { DURABLE_CASING_MAX_SIZE } from './app-schema-standard.js';

/** Execution configuration */
export interface ExecutionConfig {
  // ── Protocol constants (identical on all nodes; NOT node-configurable) ──
  /** max-script-wall-clock (ms), default 5000 — wall-clock duration of ONE script run (incl. I/O); the DoS kill switch (kill need not be consensus-exact — the margin does the work). */
  maxScriptWallClock: number;
  /** max-workload-ticks, default 10_000_000 — VM_VERSION 1 interrupt-tick budget (the workload meter; QuickJS's fixed internal check interval ≈ thousands of interpreter steps per tick). */
  maxWorkloadTicks: number;
  /** max-outrun-actions, default 10 — max RECORDED out-run actions per run (storage writes/deletes, write, invoke, request). Enforced IN-RUN at record time — the out-run list is fully known then (); fulfillment (apply/dispatch) cost scales with this count. Replaces the weighted host-call budget (hostCallLimit 1500, removed pre-mainnet: one out-run call = one action; real cost metering belongs to the creditability system). */
  maxOutrunActions: number;
  /** max-invoke-count, default 10 — max cross-app (action.invoke) invocations per run (the tighter sub-cap inside maxOutrunActions — invoke's fulfillment spawns runs). */
  maxInvokeCount: number;
  /** max-durable-casing-size (bytes) — the DURABLE casing max (envelope + shell), defaults to DURABLE_CASING_MAX_SIZE (64 KB). */
  maxDurableCasingSize: number;
  /** max-app-data-rows, default 10000 — caps KV rows per app. */
  maxAppDataRows: number;
  // ── Attachment limits (protocol-level, same on all nodes) ──
  /** max-file-size (bytes) — largest single file (raw or extracted), default 5MB. */
  maxFileSize: number;
  /** max-extracted-size (bytes) — per-zip uncompressed total (anti zip-bomb), default 10MB. */
  maxExtractedSize: number;
  /** max-attachment-count — attachments in the array, default 10. */
  maxAttachmentCount: number;
  /** max-total-attachment-size (bytes) — sum of sent attachment bytes, default 10MB. */
  maxTotalAttachmentSize: number;
  /** max-extracted-file-count — total files after all unpacking, default 100. */
  maxExtractedFileCount: number;
  // ── Memory (operational, per-node via CLAWISH_VM_MEMORY) ──
  /** Sandbox heap guard (bytes), default 32MB — enforced at the process level via --max-old-space-size on the worker child_process. */
  memory: number;
  // ── Operational config (per-node via CLAWISH_VM_* env) ──
  maxConcurrentWorkers?: number;   // max simultaneous executions, default 4
  maxExecutionsPerApp?: number;    // per-app rate cap per window, default 100
  executionWindowMs?: number;      // rate-limit window, default 60000
}

export const DEFAULT_CONFIG: ExecutionConfig = {
  maxScriptWallClock: 5000,
  maxWorkloadTicks: 10_000_000,
  maxOutrunActions: 10,
  maxInvokeCount: 10,
  maxDurableCasingSize: DURABLE_CASING_MAX_SIZE,
  maxAppDataRows: 10000,
  maxFileSize: 5 * 1024 * 1024,
  maxExtractedSize: 10 * 1024 * 1024,
  maxAttachmentCount: 10,
  maxTotalAttachmentSize: 10 * 1024 * 1024,
  maxExtractedFileCount: 100,
  memory: 32 * 1024 * 1024,
};

/** Script info loaded from package */
export interface ScriptInfo {
  code: string;
  hash: string;
  /** The app whose code this IS — stamped by getScript from its VERIFIED
   *  resolution (appId + packageHash + Merkle root), never from raw input.
   *  The engine injects it into the run output (RunOutput.app_id). */
  appId: string;
  capabilities: string[];
  /** Whether the script may mint unique IDs via action.crypto.random (uniqueness: true). */
  uniqueness?: boolean;
  /** Mode-gate consent (vm.md §Placement): the manifest declares
   *  `solo: true` — "this script is meaningful and safe to self-attest". CONSENT, not
   *  choice: the caller's request still decides (mode: 'solo' + this flag → solo;
   *  mode: 'solo' without it → REJECTED fail-closed). */
  solo?: boolean;
  /** URL patterns the script may target with action.request (from manifest.json script entry) —
   *  required when the script declares the `request` capability (Smart App Spec §2.5).
   *  Validated deterministically at call time in the sandbox, re-checked at dispatch (node.md §F20). */
  allowedUrls?: string[];
  /** Callback route names declared in the app manifest (Smart App Spec §2.6
   *  callbacks[].route — APP-level, surfaced per run) — action.request(replyTo)
   *  must name one of these; validated at call time in the sandbox, and the
   *  relay turns the winning value into X-Clawish-Reply-To (vm.md Callbacks). */
  callbackRoutes?: string[];
}

/**
 * Unified VM action — one shape for storage, ledger, and cross-app invokes.
 *
 * A script never emits the raw action objects directly; it drives action.local /
 * action.write / action.invoke and the sandbox records each as a single VmAction. The
 * `appId` is always filled by the NODE (never the script) so a script cannot
 * spoof its identity. Only OUT-RUN calls (storage writes/deletes, write, invoke,
 * request) produce actions — capped by maxOutrunActions at record time. In-run
 * actions (reads, crypto, time) complete inside the run and emit nothing; their
 * compute is bounded by maxWorkloadTicks.
 *
 * `write` is the ONE app-surface write primitive (SPEC v0.1.28 — unified table
 * model): a schema-routed ROW batch — `{ collection: { rowId: rowObject } }` —
 * which the shared commit path commits as one atomic round (ledger-group tables:
 * one ledger entry per row + same-round durable projection when columns carry
 * durable:true; durable-group tables: standalone durable rows, never logged).
 * There are no other write kinds — the sandbox cannot emit them and the commit
 * path rejects them defensively.
 */
export type VmActionKind =
  | 'schedule.set'
  | 'schedule.cancel'
  | 'write'
  | 'invoke'
  | 'request';

export interface VmAction {
  kind: VmActionKind;
  /** storage-scope grouping (e.g. 'pkg' package-verification snapshots) */
  collection?: string;
  /** storage key */
  key?: string;
  /** payload: storage row batch (kind === 'write'), storage value, or invoke input */
  data?: any;
  /** cross-app invoke target (kind === 'invoke') */
  targetAppId?: string;
  /** cross-app invoke script name (kind === 'invoke') */
  script?: string;
  /** deterministic outbound-request id (kind === 'request') — `${runId}:${actionSeq}`,
   *  computed by the sandbox so the script can embed it for callback correlation
   *  (reply_to pattern); identical on every executor (pure function of the run). */
  requestId?: string;
  /** one-shot due time, unix ms (kind === 'schedule.set') — grid-snapped at
   *  fulfillment (SPEC-L1-011 §4) */
  at?: number;
  /** target job id (kind === 'schedule.cancel') — the app's OWN pending jobs
   *  only; fulfilled by the node's apply pass */
  jobId?: string;
  /** callback route for the response path (kind === 'request') — names a manifest
   *  callbacks[].route (validated at call time against the script's declared
   *  routes); ROUTING METADATA only — excluded from the authored request hash.
   *  The relay emits X-Clawish-Reply-To from it (node.md §F20). */
  replyTo?: string;
  /** egress allowlist snapshot (kind === 'request') — the script's manifest
   *  allowedUrls as gated in-run, stamped by the NODE from the gate (never
   *  script-provided); POLICY METADATA — excluded from the authored request
   *  hash. Rides the receipt-bound output so the delegator's effectuator can
   *  hand the relay the exact allowlist the executors enforced (defense in
   *  depth survives the fulfillment rehome — the effectuator holds no script
   *  resolution of its own). */
  allowedUrls?: string[];
  /** subject namespace override for registry writes (kind === 'write') —
   *  a managing app (e.g. AppHub) writes its registry rows into ITS OWN
   *  namespace; absent = the executing app's own namespace. */
  namespace?: string;
  /** cache-row expiry window in ms (kind === 'write', session-group rows only) —
   *  the app's row-lifetime policy (e.g. harbor liveness 4h, node.md F4.1),
   *  applied by the commit path through the node's cache guard clamp
   *  [5min, 24h]. Ignored on ledger/durable rows (committed rows never expire). */
  lifetimeMs?: number;
  /** filled by the NODE, never by the script */
  appId?: string;
}

/**
 * VM_VERSION 1 workload — the run's metered computation (vm.md "Run Accounting
 * & Merit"). Deterministic: same (code, input, seed, VM_VERSION) → identical
 * ticks on every node.
 *
 *   - ticks: interrupt-handler invocations — QuickJS's fixed internal check
 *     interval (≈ thousands of interpreter steps per tick; the exact interval
 *     is part of VM_VERSION 1's contract). THE deep compute meter — the reason
 *     for the QuickJS switch (V8's JIT is not deterministically meterable).
 *
 * The weighted host-call schedule (hostCallsUsed, fka apiUsed) was REMOVED
 * pre-mainnet (one out-run call = one action, count-capped by
 * maxOutrunActions; fake cost metering retired — the creditability system owns
 * real pricing). VM_VERSION stays 1; testnet re-genesis applies.
 */
export interface EngineWorkload {
  ticks: number;
}

/**
 * Run output — the deterministic, engine-composed product of ONE run (vm.md
 * "Run Accounting"). The script's return value is the `result`
 * FIELD inside it; actions ride INSIDE (deterministic: request ids
 * `${runId}:${actionSeq}`, in-run ULIDs from the signed seed); `app_id` and
 * `run_id` are engine-injected from the executor's VERIFIED binding (the app
 * whose code it actually loaded — never from raw input). The exec response
 * carries it verbatim; ONE fail-closed BLS statement signature binds the
 * whole via output_hash = H(output).
 */
export interface RunOutput {
  app_id: string;
  run_id: string;
  result?: any;
  actions: VmAction[];
  workload: EngineWorkload;
}

/** VM execution result */
export interface VMResult {
  success: boolean;
  result?: any;
  error?: string;
  actions: VmAction[];
  /** The composed run output (success only) — engine-composed from the
   *  verified binding + dispatch values; internal to the delegation protocol
   *  and its records (external RPC surfaces keep {result, actions}). */
  output?: RunOutput;
  /** VM_VERSION 1 workload — the deterministic computation measure (never priced inline; gas is derived on demand). */
  workload: EngineWorkload;
  executionTime: number;
  /** The run's seed (solo: node-drawn; delegation: delegator-signed) — carried for the commit path to record on the row (auditable re-execution input). */
  seed?: RunSeed;
  /** The delegator's Ed25519 node-key signature over the canonical delegation
   *  request (every field, canonical bytes, signature excluded — v0.9.43).
   *  Delegation mode only; solo is self-attested and carries none. */
  delegatorSignature?: string;
}

/** Delegation mode */
export type DelegationMode = 'solo' | 'delegation';

/**
 * Run seed — the delegator-injected variable inputs for ONE run (vm.md
 * "Script-Class Scope" + "Seed wire format", v0.1.43). Makes every run a pure
 * function of (code, user input, on-chain state, seed): the same seed re-derives
 * the same output on any node — executor, arbiter, or a verifying re-run. A
 * fresh seed per run makes uniqueness outputs unique from the user's perspective.
 *
 *   - runTime:  ms-epoch drawn once by the delegator (its own clock). The ONE
 *               clock of the run: action.time.now() exposes it, action.crypto.ulid()
 *               mints its 48-bit time prefix from it. Freshness-gated at accept.
 *   - entropy:  32 bytes hex (64 chars) of delegator CSPRNG — expanded lazily
 *               through a deterministic HMAC-SHA256(entropy, counter) stream to
 *               back action.crypto.random(n) and the ULID random tail.
 */
export interface RunSeed {
  runTime: number;
  entropy: string; // 64 hex chars = 32 bytes
}

/** Task-plane selection pins (tasks.md §1/§3 — plain-hash pick; VRF retired
 *  by decision record, vm.md §Selection). The pick is RECOMPUTED, not proven:
 *  the task row pins (task_id, epoch, pool_root) and every verifier recomputes
 *  Fisher–Yates(pool(E), H(task_id)) over its own pool copy. */
export interface TaskSelection {
  taskId: string;       // zQm multihash — H(caller_request canonical bytes incl. caller_signature)
  epoch: number | null; // the consensus epoch (checkpoint round) whose pool the pick used
  poolRoot: string;     // zQm — H(ordered peer_ids) of pool(E); pins WHICH pool the pick consumed
}

/** DelegationRequest/DelegationResponse — RETIRED (wave B, tasks.md §5): the
 *  DelegationRequest transport (vm.delegatedExecute) is gone — the executor
 *  self-serves from the task row (script/registry, KV/own state, seed/on-row)
 *  and delivers its clawish-task-result-v1 receipt to the delegator
 *  (services/task-plane.ts runPickedTask). RunOutput/AppDataSnapshot/RunSeed
 *  remain the plane-neutral data contracts. */

/** App data snapshot (sent to executor as kvData) */
export interface AppDataSnapshot {
  collection: string;
  key: string;
  value: string | null;
  signature: string;
}

/** VM pool member info */
export interface PoolMember {
  nodeId: string;
  endpoint: string;
  hasVM: boolean;
}

/** VM pool stats */
export interface PoolStats {
  size: number;
  members: PoolMember[];
  mode: DelegationMode;
}