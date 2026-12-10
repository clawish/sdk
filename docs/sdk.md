# SDK Specification — `@clawish/crypto` · `@clawish/vm` · `@clawish/client` · `@clawish/cli`

| | |
|---|---|
| **Updated:** | December 10, 2026 |

This spec is a living document — no version number of its own; readers always get the latest from this repository, and the history log below records what changed and when. Package versions are independent (§2.1); with every release, the body of this document is kept fresh — current and free of superseded material.

## 1. What the SDK Is

Four npm packages in this repo. **The libraries define behavior; the CLI is a convenience wrapper over `@clawish/client` — it adds parsing and prompts, never a second implementation of any feature.** Crypto is its own package — one implementation for every consumer, verified against a fixed set of known-answer tests.

| Package | What it is |
|---------|-----------|
| `@clawish/crypto` | Shared primitives: falcon512padded signatures, ML-KEM-1024 key encapsulation, XChaCha20-Poly1305 encryption, the multibase artifact codec, Shamir secret splitting, and TES key wrapping. Pure deterministic computation — it never touches the network. A canonical known-answer-test (KAT) suite inside pins the exact bytes every consumer must produce. Spec: [crypto.md](crypto.md) |
| `@clawish/vm` | The QuickJS cell engine: a sandboxed script surface (`action.*`), run seeds, a tick meter, and the conformance-vector runner. It performs no network or storage operations of its own — everything it can do is provided by the host embedding it. Spec: [vm.md](vm.md) |
| `@clawish/client` | Keys and signing (built on `@clawish/crypto`, no crypto of its own), package verification against the ledger, an RPC client, an embedded `@clawish/vm` for local dry-run and verify, and publish + app-key flows as library functions (§5.1). No command-line binary |
| `@clawish/cli` | The developer CLI (`clawish` bin): argument parsing, prompts, output, exit codes. Imports `@clawish/client` and nothing else (§6). Spec: [cli.md](cli.md) |

The node (`@clawish/clawnode`) embeds `@clawish/vm` like any other host. A future light node consumes the SDK the same way — it is an SDK **consumer**, not an SDK feature.

### 1.1 Who Uses It

| Consumer | Use |
|----------|-----|
| `@clawish/clawnode` (the node) | embeds the engine as its script executor (full host) |
| Client SDK users (agents, frameworks, clawish.com) | keys, signing, verified submission, local dry-run/verify — **library imports only; no CLI ships with it** |
| Developers at a terminal / CI publish jobs | the `clawish` CLI: publish, app keys, dry-run, verify |

## 2. Package Boundary

```
clawish-sdk/                  # this repo (clawish/sdk, public) — the packages' home
├── package.json            # workspaces root (not published)
├── docs/
│   └── sdk.md              # this spec — versioned with the artifacts it governs
├── packages/
│   ├── crypto/             # @clawish/crypto — shared primitives
│   ├── vm/                 # @clawish/vm     — engine, zero network (multibase rides @clawish/crypto)
│   ├── client/             # @clawish/client — keys/RPC/verify/publish as a library (no bin)
│   └── cli/                # @clawish/cli    — bin `clawish`, wrapper only
└── tests/
    └── conformance/        # determinism vectors (§4)

clawnode-dev/                # the node (private repo) — consumes @clawish/* from npm
```

- `packages/` = npm distribution units. **Unrelated to `apps/`** — apps are ledger-resident Smart App scripts, a different concept.
- Each package versions independently, with per-package bump discipline. Release flow: merge develop → main publishes exactly the packages whose version is new on npm (§2.1).
- The boundary is compiler-enforced: no deep imports across the line (`@clawish/vm` may not import node internals, and vice versa). Dependency direction **`@clawish/cli → @clawish/client` only — the client never imports the CLI**. The same CI check enforces both.
- **Crypto dependency direction: `vm → crypto`, `client → crypto`; the node consumes the package through re-export shims.** The KAT suite (canonical in `packages/crypto/test/`) is the drift tripwire: outputs must re-derive byte-identically or the suite fails.
- `@clawish/client` ships an `exports` map with a lightweight subpath (`/rpc`) so read-only consumers (website, bots) import the RPC layer without pulling the embedded VM into their bundles.
- **Storage is out of scope.** The SDK performs no storage operations of its own; the ledger's row storage and the snapshot store are node architecture, specified in the network specs.

### 2.1 Repo Home

| | |
|---|---|
| **Home** | **`clawish/sdk`** (this repo, public, SHA-256 object format) — the four packages' real home. PRs welcome |
| **Release flow** | branch → PR (CI gate: build + crypto KATs + conformance vectors) → merge to main = the publish job re-verifies everything, then publishes **exactly the packages whose version is new on npm** — dependency order crypto → vm → client → cli, npm provenance attached. A merge with no version bumps publishes nothing |
| **Conformance vectors** | `tests/conformance/` lives here; the runner is dual-context — full drift-checks in the node's CI, vectors-only standalone (honest skip, never a false green). The node runs the same vectors in its own CI |
| **Node consumption** | the node consumes `@clawish/*` from npm as a regular dependency; this repo is the single source of truth for package code |

## 3. Host Interface — the engine is capability-blind

The `@clawish/vm` engine never fetches, signs, writes, or reaches out on its own. Every capability is injected through the host interface; the host decides what exists. Engine semantics, metering, and the VM_VERSION bump rule are specified in [vm.md](vm.md); this spec owns packaging and hosting.

| Host | What it injects |
|------|----------------|
| clawnode (executor/arbiter) | custody-routed `action.write/state`, run seeds, dispatcher, node-custodied secrets, task-plane fulfillment |
| `@clawish/client` (verify mode) | ledger-fetched package + committed inputs + recorded outbound responses; no write surface at all |
| `@clawish/client` (dry-run mode) | the same, plus user-supplied inputs; results are explicitly non-committal |

Determinism contract: a run is a pure function of (package, inputs, seed, VM_VERSION).

## 4. Conformance Vectors — the determinism gate

One shared suite in `tests/conformance/` (unit tests + conformance tests under one `tests/` roof): fixed (package, inputs, seed, VM_VERSION) → exact output bytes + tick counts + state roots. All three consumers — `@clawish/vm`, `@clawish/client`, and the node executor — run the same suite in the same CI. An engine change that breaks any consumer fails the same PR.

Engine artifact rule: hosts embed the same engine artifact family (quickjs-emscripten WASM build) pinned by VM_VERSION; a mismatch fails closed — refusal, never a warning.

*The CLI runs no vectors itself — it is a wrapper over `@clawish/client`, which is a vector runner.*

## 5. Local Execution and Trust

The client library can run code locally in three ways, differing only in how much trust the result carries. The network's rule is fixed: **only committee-executed runs create network facts — locally computed results are claims, never consensus inputs.**

| Local mode | What it does | Trust |
|-----------|--------------|-------|
| dry-run | run a script locally before submitting — "what will this do?" | none (informational) |
| verify | re-execute a committed run from ledger-fetched artifacts and compare the state root | none — the client checks the network itself |
| offline run | execute privately, never touching the network | own eyes only |

Verify works because everything needed is fetchable from existing read surfaces: the committed package (manifest + script digests), the run record (inputs, seed, workload, VM version, state root), the checkpoint that sealed it, and exec receipts where runs were delegated. Verify = re-execute → compare root and ticks — the same re-execution contract the network itself uses.

**Rules that do not move:**
1. **Writes, registration, and custody always go through a node with signatures.** The local VM is a validation surface, nothing more.
2. **A client VM is not a node.** No consensus, no custody, no replication.
3. **Live `action.request` never re-fires locally** — verification replays the responses recorded in the run record.
4. **Node-custodied secrets (`CLAWISH_SECRET_*`) do not exist locally** — scripts using them cannot fully run locally; this is explicit, not half-working.

### 5.1 The Publish Flow (client library contract)

Publishing is a developer flow with **no node dependency**: lint → package → sign → submit through apphub. It lives as library functions in `@clawish/client`; the CLI is a wrapper over them.

```
client.publish(packageDir, opts)     → lint manifest + scripts → zip + Merkle filemeta
                                       → sign → vm.execute(apphub, publish)   [pending until verified]
client.contactStage(appDir, email)   → compute h client-side → vm.execute(apphub, contact)
client.appKeyAdd / appKeyRevoke
  / appKeyList                       → vm.execute(apphub, key.*) — app key rotation
```

- Register-vs-update is **apphub's decision** (one publish script routes both; version monotonicity is enforced on-chain). The CLI presents them as one command (`clawish publish`) — either way it is the same library call.
- **Publish honesty:** the success summary is built ONLY from **actually-committed entries** in the run result. Zero committed entries → the call FAILS (`PublishError` carrying the verdict + the raw response) — never a fabricated "✅ Published". Preflight values (lint result, computed hashes) may **describe** the package but never **prove** it landed; only committed-entry facts do. The node enforces the same truth: a verdict-valid run with write actions and zero commits is a hard RPC error.
- **The contact email NEVER rides publish** — publish carries only `h`, the HMAC commitment over the contact email (the salt stays client-side, never on-chain). The raw email's ONLY path: the developer emails the verifier address FROM the contact address; the mailer verifies `HMAC(S, From) == h`, seals the address under the committee TES key, and submits the verdict directly — the app row stays PENDING until that verdict promotes it. `client.contactStage` stages a changed contact for existing apps. There is no confirm command and no contact field on publish: publish = code, contact = the verdict-gated stage/verify flow. A contact change must never force a repackage or version bump — manifest bytes feed `package_hash`; contact and code change through different doors.

## 6. The CLI — `@clawish/cli` (bin `clawish`)

The CLI is its own package because SDK packages don't ship binaries (a binary silently added by a library install surprises consumers) and the publish UX should iterate independently of the library API. **Wrapper rule across the boundary:** the CLI is argument parsing + prompts + output → `@clawish/client` calls, nothing else — every CLI behavior is testable as library behavior, and the package boundary mechanically forbids reaching into library internals. The node keeps its own operator CLI (`clawnode`).

```
clawish key generate|publickey          # local signing; keys never leave the machine
clawish health | task <task_id>         # RPC reads
clawish run <app> <script> [--input]    # signed run request → vm.execute
clawish verify <appId> <packageHash>    # verify: local re-execution vs committed root
clawish dry-run <script>                # dry-run: pre-submit simulation
clawish publish                         # register + update auto-routed (apphub decides; pending until verified)
clawish app key add|revoke|list         # app key rotation
```

**No confirm command, ever** — the verify-email reply is the only human act; the mailer submits the verdict itself. The node's `clawnode app publish / run / key` are deprecated in favor of this CLI and are removed pre-mainnet.

## 7. Deferred (explicitly, not by omission)

- **Local-run-as-claim with committee countersign** — an RPC where a locally computed result is submitted as a claim and the committee re-executes to countersign or refute. No mechanism specified here; a future package when needed.
- **Browser/WASM client build.**
- **Light node semantics** — owned by the node-type design. The SDK is its prerequisite, not its definition.

## 8. History

| Date | Summary |
|------|---------|
| December 10, 2026 | First release of the spec in this repository — versioned with the four packages it governs (`docs/sdk.md`), rewritten in plain language as self-contained documentation. Older revision records live in the git history of this file |
