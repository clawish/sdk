/**
 * VM Sandbox — isolated execution environment for Smart App scripts.
 *
 * Provides the host-injected `action.*` API to scripts (action.state,
 * action.pkg, action.write, action.invoke, action.request, action.schedule,
 * action.crypto, action.time). (action.local retired with local mode —
 * 09-28: reads re-homed to action.state, writes to action.write.)
 * Every call is ONE synchronous host crossing; the classes differ in where the
 * action completes (in-run/out-run taxonomy — actions.md), and each class is
 * metered at its own depth:
 *   - IN-RUN: crypto/time/storage reads complete inside the run and return the
 *     value itself — no action emitted; compute is bounded by maxWorkloadTicks
 *     (the QuickJS interrupt-tick budget).
 *   - OUT-RUN: storage writes, write, invoke, request are RECORDED as inert
 *     VmActions (never applied in-run), capped by maxOutrunActions AT RECORD
 *     TIME (the list is fully known in-run), and fulfilled by
 *     the network post-resolution (delegator APPLY/DISPATCH — vm.md lifecycle).
 */

import { createHmac } from 'node:crypto';
import type { VmAction, AppDataSnapshot, ExecutionConfig, RunSeed } from './types.js';
import { DEFAULT_CONFIG } from './types.js';
import { sha256 as nodeSha256, sha256Digest as nodeSha256Digest, verifySync as nodeVerifySync } from './hash.js';
import { encodeUlid } from './ulid.js';
import { decodeArtifact, mbDecode } from './multibase.js';
import { canonicalJson } from './outbound.js';

/** Run context — host bookkeeping for one job's execution */
export interface RunContext {
  appId: string;
  kvData: AppDataSnapshot[];  // Current KV state (loaded from delegator)
  actions: VmAction[];         // Recorded out-run actions (the run's effects list — capped by maxOutrunActions)
  invokeCount: number;         // Cross-app invokes so far
  /** The run's delegation token — runId. Known BEFORE execution (solo: derived
   *  from the seed + request identity; delegation: run_id := task_id (the task-plane pick identity)), so
   *  out-run actions can mint deterministic ids in-run: requestId = (runId, actionSeq). */
  runId: string;
  /** Run time (ms, Unix epoch) — seed.runTime: the DELEGATOR's clock, drawn once per run, signed, freshness-gated at accept (never caller input, never the executor's clock). The ONE clock of the run: `action.time.now()` exposes it for decisions, `action.crypto.ulid` mints its 48-bit time prefix from it. */
  requestTime: number;
  /** The delegator-injected run seed (vm.md v0.1.42/43) — backs time + randomness. Same (code, input, state, seed) → identical output on any node. */
  seed: RunSeed;
  /** Byte cursor into the seed's deterministic entropy stream (HMAC-SHA256 CTR blocks, consumed lazily with byte continuity). */
  seedStreamCounter: number;
}

/** Validate a run seed — fail closed on malformed input (integer runTime ≥ 0, 32-byte hex entropy). */
export function assertValidSeed(seed: RunSeed): void {
  if (!seed || !Number.isInteger(seed.runTime) || seed.runTime < 0) {
    throw new Error(`invalid run seed: runTime must be a non-negative integer (got ${seed?.runTime})`);
  }
  if (typeof seed.entropy !== 'string' || !/^[0-9a-f]{64}$/.test(seed.entropy)) {
    throw new Error('invalid run seed: entropy must be 64 hex chars (32 bytes)');
  }
}

/**
 * Draw n bytes from the run seed's deterministic entropy stream —
 * HMAC-SHA256(entropy, blockIndex) in CTR order, sliced at the run's BYTE
 * cursor: draws are continuous (10 bytes + 10 bytes ≡ one 20-byte draw).
 * Pure function of (seed, cursor): same seed → same bytes on any node, any
 * wall; the stream advances only as far as the script actually consumes.
 */
export function drawSeedBytes(run: RunContext, n: number): Buffer {
  if (n <= 0) return Buffer.alloc(0);
  const key = Buffer.from(run.seed.entropy, 'hex');
  const start = run.seedStreamCounter;
  const firstBlock = Math.floor(start / 32);
  const lastBlock = Math.floor((start + n - 1) / 32);
  const blocks: Buffer[] = [];
  for (let i = firstBlock; i <= lastBlock; i++) {
    const ctr = Buffer.alloc(4);
    ctr.writeUInt32BE(i >>> 0, 0);
    blocks.push(createHmac('sha256', key).update(ctr).digest());
  }
  run.seedStreamCounter = start + n;
  return Buffer.concat(blocks).subarray(start % 32, (start % 32) + n);
}

/**
 * Create a new run context for a script execution
 */
export function createRun(
  appId: string,
  kvData: AppDataSnapshot[],
  seed?: RunSeed,
  runId = '',
): RunContext {
  // Fail closed on a malformed seed — a run without a sound seed has no
  // verifiable time or randomness provenance (delegation REQUIRES a
  // delegator-signed seed; solo callers draw their own via drawLocalSeed()).
  const s = seed ?? { runTime: Date.now(), entropy: '' };
  if (s.entropy === '' ) {
    // No seed supplied and no local draw injected — fail closed. There is no
    // host-clock fallback path; every caller injects a seed.
    throw new Error('run seed required: inject a delegator-signed seed or drawLocalSeed() (fail-closed — no clock/CSPRNG fallback)');
  }
  assertValidSeed(s);
  return {
    appId,
    kvData,
    actions: [],
    invokeCount: 0,
    runId,
    requestTime: s.runTime,
    seed: s,
    seedStreamCounter: 0,
  };
}

/**
 * Validate an outbound-request URL host against the script's manifest
 * `allowedUrls` patterns (Smart App Spec §2.5, e.g. "https://mail.clawish.com/*").
 * Deterministic: pure string/URL math, no DNS, no I/O — same (patterns, url) →
 * same verdict on every node. Scheme must match exactly, host exactly
 * (case-insensitive), path must match the pattern path (trailing '*' = prefix).
 */
export function matchAllowedUrls(patterns: string[] | undefined, rawUrl: string): boolean {
  if (!patterns || patterns.length === 0) return false;
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return false;
  }
  return patterns.some((p) => {
    let pat: URL;
    try {
      pat = new URL(p);
    } catch {
      return false;
    }
    if (url.protocol !== pat.protocol) return false;
    if (url.hostname.toLowerCase() !== pat.hostname.toLowerCase()) return false;
    const patPath = pat.pathname;
    const reqPath = url.pathname;
    if (patPath.endsWith('*')) return reqPath.startsWith(patPath.slice(0, -1));
    return reqPath === (patPath === '' ? '/' : patPath);
  });
}

/** Build the action.* API object injected into the script's sandbox.
 * Out-run calls (writes/deletes/invokes/requests) are recorded as actions,
 * capped by maxOutrunActions at record time; in-run calls complete inside the
 * run (bounded by maxWorkloadTicks). The executor doesn't persist anything.
 */
export function buildActionApi(
  run: RunContext,
  config: ExecutionConfig = DEFAULT_CONFIG,
  uniqueness = false,
  gate: { capabilities?: string[]; allowedUrls?: string[]; callbackRoutes?: string[] } = {},
) {
  return {
    // ---- action.state: narrow in-run read over the injected app snapshot ----
    // Always available (deterministic, delegator-injected snapshot — identical
    // on every executor), read-only: no set/delete heir — writes route through
    // action.write (cache/durable groups; null row = explicit delete on
    // durable-group collections, v0.9.30). Replaced action.local.get/list
    // (local-mode removal).
    state: {
      /** Get one state row {collection, key, value, signature} or null. */
      get(collection: string, key: string): AppDataSnapshot | null {
        const row = run.kvData.find(
          r => r.collection === collection && r.key === key
        );
        return row ?? null;
      },
      /** List state rows in a collection, optionally filtered by key prefix. */
      list(collection: string, prefix: string = ''): AppDataSnapshot[] {
        return run.kvData.filter(r => {
          if (r.collection !== collection) return false;
          if (prefix && !r.key.startsWith(prefix)) return false;
          return true;
        });
      },
    },

    // ---- action.pkg: package-verification snapshot (injected, read-only) ----
    // The node injects the pending package's extracted files as an ephemeral
    // `pkg` snapshot for package-verification runs (apphub publish). Always available — injected run input, deterministic, no
    // capability gate (the narrow read that replaced action.local.list('pkg'),
    // the 09-28 local-mode removal). In-run only: reads the injected rows;
    // never persisted, never written.
    pkg: {
      /** List snapshot rows ({key, value}), optionally filtered by key prefix. */
      list(prefix: string = ''): Array<{ key: string; value: string }> {
        return run.kvData
          .filter(r => r.collection === 'pkg' && typeof r.value === 'string' && (!prefix || r.key.startsWith(prefix)))
          .map(r => ({ key: r.key, value: r.value as string }));
      },
      /** Get one snapshot row by filename, or null. */
      get(key: string): { key: string; value: string } | null {
        const row = run.kvData.find(r => r.collection === 'pkg' && r.key === key && typeof r.value === 'string');
        return row ? { key: row.key, value: row.value as string } : null;
      },
    },

    // ---- action.schedule: self-schedule ONE-SHOT future runs (SPEC-L1-011) ----
    // Requires the `schedule` capability (gate below — same manifest-level
    // pattern as action.request). Recurring cadence is manifest triggers[]
    // territory, never in-run. The job lands in the node-local
    // __local_schedules at fulfillment; the firing is a NORMAL run.
    schedule(job: { at: number; script: string; params?: unknown }): { jobId: string } {
      if (!(gate.capabilities ?? []).includes('schedule')) {
        throw new Error('action.schedule requires the `schedule` capability (declare it in manifest.json)');
      }
      if (!Number.isInteger(job?.at) || (job.at as number) < 0) {
        throw new Error('action.schedule: `at` must be a non-negative integer (unix ms)');
      }
      if (!job?.script || typeof job.script !== 'string') {
        throw new Error('action.schedule: `script` is required');
      }
      recordOutrunAction(run, config, {
        kind: 'schedule.set',
        at: job.at,
        script: job.script,
        data: job.params === undefined ? null : canonicalJson(job.params),
        appId: run.appId,
      });
      // Deterministic placeholder — the REAL job id is minted at fulfillment
      // (the node owns the table; two executors must not mint two ids).
      return { jobId: `(fulfilled-at-apply:${run.runId})` };
    },

    /**
     * Cancel one of the app's OWN pending scheduled jobs (SPEC-L1-011 §2).
     * Manifest-created rows are reconciled by republish, not by runs.
     */
    cancel(jobId: string): void {
      if (!(gate.capabilities ?? []).includes('schedule')) {
        throw new Error('action.cancel requires the `schedule` capability (declare it in manifest.json)');
      }
      if (!jobId || typeof jobId !== 'string') {
        throw new Error('action.cancel: `jobId` is required');
      }
      recordOutrunAction(run, config, {
        kind: 'schedule.cancel',
        jobId,
        appId: run.appId,
      });
    },

    // ---- action.write: the ONE app-surface write primitive (data-model §3.0) ----
    // opts.lifetimeMs (session-group rows only): the app's row-expiry policy —
    // applied by the commit path through the node's cache guard clamp.
    write(batch: Record<string, Record<string, unknown>>, namespace?: string, opts?: { lifetimeMs?: number }): void {
      recordOutrunAction(run, config, {
        kind: 'write',
        data: batch,
        namespace,
        ...(opts?.lifetimeMs !== undefined ? { lifetimeMs: opts.lifetimeMs } : {}),
        appId: run.appId,
      });
    },

    // ---- action.time: the run's frozen authority clock ----
    // One clock read per run (createRun), exposed as a constant. Scripts never
    // read the wall clock (Date is sandbox-blocked): time is a property of the
    // RUN, not of the environment. The SAME value action.crypto.ulid() uses
    // for its time prefix — minting and decisions share one authority clock.
    // Always available (no capability gate — it reads a constant, consumes no
    // entropy).
    time: {
      now(): number {
        return run.requestTime;
      },
    },

    // ---- action.crypto: Built-in cryptographic primitives ----
    // Always available — pure math, no I/O, no security risk.
    // verify only (public key operation) — signing stays server-side.
    crypto: {
      /**
       * SHA-256 hash of input data.
       * Returns the MULTIHASH multibase z form (zQm… — the clawish crypto spec §Artifact
       * Encoding v2): z(base58btc(0x12 ‖ 0x20 ‖ 32-byte digest)). The one
       * hash form stored or exchanged anywhere.
       */
      sha256(data: string): string {
        return nodeSha256(data);
      },

      /**
       * Raw SHA-256 digest as 64-char hex — NO multihash wrapper. For digest
       * math inside scripts (harbor key.js deriveKeyId) where the multihash
       * envelope would need stripping. Pure + deterministic, like sha256.
       */
      sha256Digest(data: string): string {
        return Buffer.from(nodeSha256Digest(String(data))).toString('hex');
      },

      /**
       * SHA-256 of base64-encoded bytes. Needed for byte-accurate hashing of
       * binary package files (e.g. icons) that the snapshot carries as base64
       * strings — utf-8 round-trip would corrupt arbitrary binary bytes.
       * Returns hex string (64 chars) with :sha256 suffix.
       */
      sha256Base64(b64: string): string {
        return nodeSha256(Buffer.from(b64, 'base64'));
      },

      /**
       * Decode base64 pkg-file bytes to a utf-8 string. Package snapshots
       * travel base64 (binary-safe — icons round-trip byte-accurately), so a
       * TEXT file inside the riding package (naming.json, filemeta.json, any
       * JSON policy data) must be decoded before JSON.parse. Pure decode, no
       * I/O — always available, like sha256.
       */
      base64ToUtf8(b64: string): string {
        return Buffer.from(b64, 'base64').toString('utf-8');
      },

      /**
       * Verify an Ed25519 signature.
       * Returns true if signature is valid, false otherwise.
       * Cannot sign — private keys are never exposed to the VM sandbox.
       */
      // SYNC (v0.8.63): the cell must NEVER suspend into the host via
      // asyncify — that unwind/re-enter cycle was the Sep 13 genesis crash.
      // node:crypto Ed25519 verify is synchronous and semantically identical.
      verify(signature: string, data: string, publicKey: string): boolean {
        return nodeVerifySync(publicKey, data, signature);
      },

      /**
       * Randomness — n bytes returned as a hex string (2n chars), drawn from
       * the run seed's deterministic entropy stream (HMAC-SHA256 expansion of
       * the delegator-injected seed.entropy — vm.md v0.1.42). Only present
       * when the script declares uniqueness: true + the `random` capability.
       * Same seed → same bytes on any node: uniqueness outputs are VERIFIABLE
       * by re-execution; a fresh seed per run makes them unique across runs.
       *
       * Math.random / crypto.getRandomValues / crypto.randomUUID are ALWAYS
       * blocked in the sandbox; action.crypto.random is the only randomness path.
       */
      random(n: number): string {
        if (!uniqueness) {
          throw new Error('action.crypto.random requires uniqueness: true on the script');
        }
        if (!Number.isInteger(n) || n <= 0 || n > 64) {
          throw new Error('action.crypto.random: n must be an integer 1-64 (bytes)');
        }
        return drawSeedBytes(run, n).toString('hex');
      },

      /**
       * Mint a canonical ULID for an identity/entity id.
       * 26 chars Crockford base32 = 48-bit ms *run time* (seed.runTime — the
       * delegator's clock, signed + freshness-gated) + 80-bit tail from the
       * seed's entropy stream. THE id-mint primitive every smart app must use
       * instead of accepting a client-supplied id — a client can backdate its
       * own ULID's time prefix, but this time is bound to the delegator's
       * signed seed, and the whole mint is re-derivable by any verifier
       * holding (code, input, state, seed).
       *
       * Gated on `uniqueness: true`, like action.crypto.random.
       * Returns a 26-char string.
       */
      ulid(): string {
        if (!uniqueness) {
          throw new Error('action.crypto.ulid requires uniqueness: true on the script');
        }
        // 10 bytes = 80-bit random tail, from the seed stream.
        const entropy = drawSeedBytes(run, 10);
        return encodeUlid(run.requestTime, entropy);
      },

      /**
       * Decode a multibase `z…` artifact (multicodec prefix + raw bytes —
       * the clawish crypto spec §Artifact Encoding v2). Pure deterministic decode, no I/O —
       * format checks in app scripts (harbor apply/key: rows whose key family
       * prescribes a possession proof carry pop; node.md F3/2.4.0). The PAIRING
       * verify of a
       * PoP never runs here (no BLS builtin — committee-enforced in the
       * receive checks); this only decodes and length-checks.
       *
       * Returns { codec, byteLength }; throws on malformed input (deterministic
       * error — same input, same throw, on every executor + replay).
       */
      /**
       * Decode a RAW multibase `z…` payload (base58btc only — NO multicodec
       * prefix). For codec-less byte-length checks. For self-describing
       * artifacts use decodeArtifact: signatures carried as schema values
       * (the harbor `pop`) are artifact-form z(sig-codec ‖ bytes) per
       * the clawish crypto spec v2.1; protocol-flight signatures stay raw, typed by their
       * verification key. Pure deterministic decode, no I/O; throws on
       * malformed input (deterministic error — same input, same throw, on
       * every executor + replay).
       *
       * Returns { byteLength }.
       */
      decodeMultibase(encoded: string): { byteLength: number } {
        const bytes = mbDecode(String(encoded));
        return { byteLength: bytes.length };
      },

      decodeArtifact(encoded: string, expectedCodec?: number): { codec: number; byteLength: number } {
        const { codec, bytes } = decodeArtifact(String(encoded), expectedCodec);
        return { codec, byteLength: bytes.length };
      },
    },

    // ---- action.invoke: Cross-VM communication ----
    invoke(targetAppId: string, script: string, input: any): void {
      run.invokeCount++;
      if (run.invokeCount > config.maxInvokeCount) {
        throw new Error(`Max VM invokes exceeded: ${run.invokeCount}/${config.maxInvokeCount}`);
      }
      recordOutrunAction(run, config, {
        kind: 'invoke',
        targetAppId,
        script,
        data: input,
        appId: run.appId,
      });
    },

    // ---- action.request: Outbound recorded requests (out-run — node.md §F20) ----
    // The sandbox NEVER performs network I/O: this records a deterministic
    // request; the NODE dispatches it post-resolution (provenance headers,
    // secrets resolved at dispatch — never entering the VM). Capability-gated
    // (`request` + manifest allowedUrls — Smart App Spec §2.5); undeclared =
    // the method throws. requestId = (runId, actionSeq) — pure function of
    // the run, so replays derive identical requests (dedupe works everywhere).
    request(request: { url: string; method?: string; headers?: Record<string, string>; body?: any; replyTo?: string }): { requestId: string } {
      if (!(gate.capabilities ?? []).includes('request')) {
        throw new Error('action.request requires the `request` capability (declare it in manifest.json with allowedUrls)');
      }
      if (!request || typeof request.url !== 'string') {
        throw new Error('action.request: url (string) is required');
      }
      let parsed: URL;
      try {
        parsed = new URL(request.url);
      } catch {
        throw new Error('action.request: url is not a valid absolute URL');
      }
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        throw new Error(`action.request: unsupported protocol ${parsed.protocol} (http/https only)`);
      }
      if (parsed.username || parsed.password) {
        throw new Error('action.request: userinfo in url is not allowed');
      }
      const method = (request.method ?? 'POST').toUpperCase();
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        throw new Error(`action.request: unsupported method ${method}`);
      }
      if (request.headers !== undefined) {
        if (typeof request.headers !== 'object' || request.headers === null || Array.isArray(request.headers)) {
          throw new Error('action.request: headers must be a flat string map');
        }
        for (const [k, v] of Object.entries(request.headers)) {
          if (typeof v !== 'string') throw new Error(`action.request: header ${k} must be a string`);
        }
      }
      if (request.body !== undefined) {
        try {
          void JSON.parse(JSON.stringify(request.body ?? null));
        } catch {
          throw new Error('action.request: body must be JSON-serializable');
        }
      }
      if (!matchAllowedUrls(gate.allowedUrls, request.url)) {
        throw new Error(`action.request: url host is outside the manifest allowedUrls allowlist`);
      }
      if (request.replyTo !== undefined) {
        if (typeof request.replyTo !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(request.replyTo)) {
          throw new Error('action.request: replyTo must be a manifest callback route name (1-64 chars, [a-zA-Z0-9._-])');
        }
        if (!(gate.callbackRoutes ?? []).includes(request.replyTo)) {
          throw new Error(`action.request: replyTo "${request.replyTo}" is not a declared callback route in the app manifest`);
        }
      }
      const requestId = `${run.runId}:${run.actions.length}`;
      // data field order is fixed (url, method, headers, body) — the authored
      // request hash (run-record commitments) is computed over this shape.
      // replyTo + allowedUrls are NOT part of data: routing/policy metadata,
      // excluded from the hash. allowedUrls is stamped by the NODE from the
      // gate (the exact allowlist the in-run check just enforced) so the
      // receipt-bound output carries the policy to the delegator's relay
      // re-check (the effectuator holds no script resolution of its own).
      const data: Record<string, any> = { url: request.url, method };
      if (request.headers !== undefined) data.headers = request.headers;
      if (request.body !== undefined) data.body = request.body;
      recordOutrunAction(run, config, {
        kind: 'request',
        data,
        requestId,
        ...(request.replyTo !== undefined ? { replyTo: request.replyTo } : {}),
        ...(gate.allowedUrls ? { allowedUrls: gate.allowedUrls } : {}),
        appId: run.appId,
      });
      return { requestId };
    },
  };
}

/**
 * Record ONE out-run action — the run's effects list (fulfilled post-resolution).
 * Enforced IN-RUN: the out-run list is fully known at record time (),
 * so the cap throws here — deterministically, at the same action on every
 * executor and on the arbiter's replay.
 */
function recordOutrunAction(run: RunContext, config: ExecutionConfig, action: VmAction): void {
  if (run.actions.length >= config.maxOutrunActions) {
    throw new Error(`Max out-run actions exceeded: ${run.actions.length}/${config.maxOutrunActions}`);
  }
  run.actions.push(action);
}