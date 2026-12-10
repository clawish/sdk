# Engine Specification — `@clawish/vm`

| | |
|---|---|
| **Updated:** | December 10, 2026 |

This spec is a living document — readers always get the latest from this repository; the history log records what changed and when. It defines the engine contract that `@clawish/vm` implements: the sandboxed script runtime embedded by every consumer (node, client, future hosts). The node's enforcement plane around it — custody routing, task placement, dispute machinery — is network architecture, specified with the node, not here.

## 1. Overview

The engine executes untrusted scripts inside a **cell** — a sandboxed QuickJS context with no network, no filesystem, no clock of its own, and no powers beyond what the host injects. Everything it can do is provided through the host interface (sdk.md §3); the engine itself is capability-blind.

**The determinism contract:** every run is a pure function of (code, input, state, seed, VM_VERSION). Same inputs → byte-identical outputs AND identical workload on every host. This is what makes local dry-run meaningful, verification by re-execution possible, and disputes decidable by recomputation.

## 2. Concepts

| Concept | Name | Meaning |
|---------|------|---------|
| JS execution scope | **`cell`** | the QuickJS context a script executes in — blocks process/fs/network, `eval`/`require`/`Function`; only the whitelisted `action.*` API |
| Per-execution state | **`run`** | host bookkeeping for one execution: injected state rows, the recorded out-run action list, invoke count |
| In-sandbox host API | **`action.*`** | the engine→host surface a script calls |
| Side-effect record | **action** | one out-run effect the script requested; the host applies it after the run resolves |
| Work measure | **`workload`** | the objective, deterministic computation measure — instruction ticks per the pinned VM_VERSION. NOT wall-clock time (hardware-dependent → not comparable across hosts) and NOT cost |
| Execution standard | **`VM_VERSION`** | pins the whole execution standard: engine semantics, builtin behavior, the `action.*` surface, protocol limits, and the workload schedule. Version-stamped on every run; skew = verification failure. The upstream QuickJS version maps INTO VM_VERSION and is never exposed further |
| Run seed | **`seed`** | the frozen run time + entropy bytes injected for ONE run — makes every run a pure function; fresh per run, so scripts using seeded randomness produce unique-per-run outputs that anyone can still re-derive |

**The two action classes — named for where the action completes:**

| Class | Completes | Returns | Recorded? | Methods |
|---|---|---|---|---|
| **In-run action** | inside the run — the host computes the answer from run inputs | a **value**, consumed immediately | no | `crypto.sha256`, `crypto.sha256Base64`, `crypto.base64ToUtf8`, `crypto.verify`, `crypto.random`, `crypto.ulid`, `time.now` |
| **Out-run action** | outside the run — recorded, fulfilled by the host after the run resolves | a **receipt** (proof of request), never the outcome | yes | `schedule`, `cancel`, `write`, `invoke`, `request` |

`request` is the canonical out-run action: an email or webhook is a real-world side effect, so the sandbox records a deterministic request (scoped to the manifest's `allowedUrls`) and the host dispatches it only after the run resolves — never inside the run.

## 3. Protocol Limits

Two categories of limits — the split is the determinism boundary:

| Category | Configurable per host? | Role |
|----------|------------------------|------|
| **Protocol constants** (below) | ❌ No — identical everywhere, changeable only via a VM_VERSION upgrade | determine whether a script succeeds or what is accepted |
| **Operational config** (host's own: worker memory, concurrency, rate windows) | ✅ Yes — hosts differ freely by hardware | bound how much local work a host does; never change a result's correctness |

A host raising its own protocol limit would compute results no other host accepts — that is why the constants live in the engine, not in host configuration.

**Protocol constants (defaults in `packages/vm/src/types.ts`):**

| Constant | Default | Purpose |
|----------|---------|---------|
| `maxScriptWallClock` | 5 s | wall-clock guard for ONE script run (the infinite-loop kill switch) |
| `maxOutrunActions` | 10 | max recorded out-run actions per run — enforced in-run at record time |
| `maxInvokeCount` | 10 | max cross-app `action.invoke` calls per run (sub-cap of the above; bounds call-tree fan-out) |
| `maxCacheValueSize` | 64 KB | max state-row value size |
| `maxCacheRows` | 10,000 | max state rows per app |

Attachment limits (protocol-level): max file 5 MB, max extracted zip 10 MB, max 10 attachments / 10 MB total / 100 extracted files.

**Always blocked, never capability-gated:** `eval`, `Function()`, `import()`/`require()`, `process`, `child_process`, `WebAssembly`, module globals, and — permanently — `Math.random()`, `Date.now()`, `performance.now()`, raw `crypto.getRandomValues`/`randomUUID`. All randomness flows through the signed seed (`action.crypto.random`); all time through the frozen run clock (`action.time.now()`). Timers exist but are capped to the script's wall-clock limit — a timer cannot outlive its own run.

## 4. The `action.*` Surface

### Built in — always available

| API | What it does |
|-----|--------------|
| `action.crypto.sha256(data)` | SHA-256 hash |
| `action.crypto.sha256Base64(b64)` | SHA-256 of base64 bytes (byte-accurate package hashing) |
| `action.crypto.verify(signature, data, publicKey)` | falcon signature verification — verify only; the sandbox can never sign (no private keys) |
| `action.time.now()` | the run's frozen clock (ms epoch) — captured once at run start, identical on every call within the run; reads a run constant, consumes no entropy |

Crypto is built-in because it is pure math — no I/O, no network, no files; gating it would add friction for no security benefit.

### Capability-gated

| Capability | Unlocks |
|------------|---------|
| `random` | `action.crypto.random(n)` — n random bytes drawn from the run seed's entropy stream; requires `uniqueness: true` in the manifest |

No capability re-enables wall-clock randomness or time — those are banned outright, not gated.

### Out-run actions

| API | Effect |
|-----|--------|
| `action.write` | the ONE write primitive — routes a field batch to its declared store, atomically; own-namespace-only by construction (there is no permission system: a script writes only its app's namespace) |
| `action.invoke(appId, script, input)` | cross-app call — compute only: the called script's effects land in the CALLEE's namespace, never a direct write across namespaces |
| `action.schedule` / `action.cancel` | deferred effects, recorded and applied post-resolution |
| `action.request` | an external side effect (email/webhook) — recorded with its `requestId`, dispatched by the host after the run resolves |

## 5. Script Types

| Type | Manifest | Randomness | Time | Use |
|------|----------|-----------|------|-----|
| **Deterministic** (default) | `uniqueness: false` | ❌ none | frozen run clock via `action.time.now()` | validation, ID derivation, hashing, signature verification, state transitions |
| **Uniqueness** | `uniqueness: true` + `random` capability | ✅ `action.crypto.random(n)` from the signed seed | frozen run clock | minting unique IDs, nonces, salts, tokens |

Uniqueness does NOT grant `Math.random` or `Date` — those stay banned unconditionally. The output is still fully reproducible: any host re-running the same (code, input, seed) derives the same output. Across runs the seed is fresh, so users get unique outputs every time.

## 6. Authoring Rules — adding an `action.*` method

Every current and future action MUST:

1. **Be synchronous.** One boundary crossing, one motion — a cell-suspending action cannot be expressed. Expensive or async host work is pre-computed before the run (into inputs/attachments) or recorded as an out-run action applied after settle.
2. **Be deterministic.** Same (code, input, seed, VM_VERSION) → same result. No wall clock, no randomness outside the seed stream, no I/O.
3. **Be metered.** Every call draws from the pinned schedule.
4. **Be capability-gated** where it grants sensitivity.
5. **Record, never apply** (out-run actions): return receipts; the host applies only after the run resolves.

## 7. The Host/Engine Seam

The engine layer is deliberately independent of the host embedding it — the host is not part of the protocol contract:

```
HOST (not part of the contract)                CELL (the contract)
  any process embedding QuickJS                  QuickJS context:
  today: Node via quickjs-emscripten (WASM)      script + action.* surface +
  tomorrow: Bun/JSC — same WASM, zero change     workload ticks + pinned
  endgame: native QuickJS C embed                schedule
```

The seam is a narrow funnel: JSON-serialized `action.*` calls cross into the host (all synchronous), and one settled outcome crosses back. The cell sees no host types, no host globals, no timers; the host sees no cell internals. All consensus-relevant logic — metering, seed stream, action recording — lives in protocol code beside the funnel, not inside any particular host.

**Binding consequences:**

| Rule | Meaning |
|------|---------|
| The host engine is NOT part of VM_VERSION | any host embedding the SAME cell (QuickJS build + schedule) and implementing the funnel produces byte-identical results and workload. Node, Bun, or a native C embed — all valid hosts |
| Host swap ≠ VM_VERSION bump | swapping the host is a deployment change, not an engine change; the host still executes canonical JSON + SHA-256 for every hash, so a swap still re-runs the byte-identity suites (conformance vectors) — it just doesn't re-price the contract |
| Host diversity | hosts verify each other: the agreement surface is the cell, so heterogeneous hosts interoperate |
| Isolation is the HOST's job | the engine memory-sandboxes its guest (QuickJS-in-WASM); hosts layer their own process-level isolation around it (the node, for example, runs each cell in a dedicated worker process) |

**Engine upgrade path:** new engine (or version) → VM_VERSION bump → coordinated upgrade. Historical runs keep their `vm_version` stamp, so past workload stays auditable under the standard that measured it.

**Trade-off, accepted:** QuickJS is ~5–30× slower than JIT engines on pure compute — accepted deliberately: scripts are host-API-bound (engine-independent cost dominates), runs are wall-clock-capped anyway, and honest metering of pure compute is exactly what the pinned schedule provides. Deterministic chains trade speed for byte-exact metering the same way.

## 8. Conformance

The engine artifact family (quickjs-emscripten WASM build) is pinned by VM_VERSION; a mismatch fails closed — refusal, never a warning. The shared vector suite (`tests/conformance/`, sdk.md §4) pins fixed (package, inputs, seed, VM_VERSION) → exact outputs, ticks, and state roots; all consumers run the same suite in the same CI.

## History

| Date | Summary |
|------|---------|
| December 10, 2026 | First release of the spec in this repository — the engine contract of `@clawish/vm` (determinism, cell, VM_VERSION, action surface, script types, protocol limits, host seam), versioned with the package. The node's enforcement plane remains in the network spec tree |
