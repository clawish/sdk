# CLI Specification — `@clawish/cli` (bin `clawish`)

| | |
|---|---|
| **Updated:** | December 10, 2026 |

This spec is a living document — readers always get the latest from this repository; the history log records what changed and when. It specifies the developer CLI's observable behavior. The CLI is a convenience wrapper over `@clawish/client` (sdk.md §6): argument parsing, prompts, output, exit codes — every CLI behavior is a public library call, testable as library behavior, and the package boundary mechanically forbids reaching into library internals.

The node's operator CLI (`clawnode`) is a different tool for a different audience — node operators, not network clients — and is specified with the node.

## 1. Installation

```bash
npm install -g @clawish/cli   # the `clawish` bin
```

## 2. Global Options and Environment

| Option | Environment fallback | Meaning |
|--------|---------------------|---------|
| `--node <url>` | `CLAWISH_NODE_URL` | the node endpoint (required for every network command) |
| `--key <secret>` | `CLAWISH_CLIENT_KEY` | the caller's private key artifact — key MATERIAL or a PATH to a file holding it (auto-detected, §2.1) |

Other environment variables used by specific commands: `CLAWISH_CALLER_ID` (run), `CLAWISH_CONTACT_EMAIL` (publish / app contact), `CLAWISH_CORE_KEY` (publish to protected names).

**Key material handling (§2.1):** a `--key`/`--core-key` value is auto-detected — key-material shape is matched FIRST (a real key can never be mistaken for a path), then the value is treated as a file path (read + trimmed; `~` expands; relative paths resolve against the working directory). An empty key file is an error; a path-looking value with no file is an error. The shell idiom `$(cat file)` keeps working. **The CLI never logs key material.**

## 3. Exit Codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | validation failure / rejection (including `PublishError` and hash-mismatch verification) |
| 2 | network error (`RpcError`) or missing required connection parameters |

Errors print one line to stderr — no stack traces on the CLI surface.

## 4. Commands

### Keys (local only — keys never leave the machine)

```
clawish key generate          # mint a key pair; prints JSON; NOT saved — redirect to a file
clawish key publickey         # derive the z-form public key from a private key (reads --key)
```

### Reads

```
clawish health                # node liveness check
clawish task <task_id>        # fetch a task row (status + pool pins)
```

### Runs

```
clawish run <app> <script> [--input <json>] [--mode solo|delegated]
           [--namespace <ns>] [--id <ulid>]
```

Submits a signed run request (`vm.execute` with the caller plane — sdk.md §5). The caller identity resolves from `--namespace` (default `id`) + `--id` (or `CLAWISH_CALLER_ID`). The caller's key signs the request statement (crypto.md §8). Input is JSON (default `{}`).

### Verification (sdk.md §5)

```
clawish verify <appId> <packageHash>    # fetch the committed package, recompute its hash,
                                        # check per-script Merkle proofs vs the on-chain commitment
clawish dry-run <file> [--input <json>] [--kv <json>]
           [--seed-runtime <ms>] [--seed-entropy <hex>]
```

- `verify` prints the computed vs expected hash and per-script results; **exit 1 on mismatch** (the package bytes differ from the commitment).
- `dry-run` executes a script file LOCALLY — informational only; a local result is a claim, never a network fact. Fixed seeds (`--seed-entropy`, `--seed-runtime`) make runs reproducible; `--kv` supplies state rows the script may read.

### Publish (sdk.md §5.1)

```
clawish publish --path <dir> [--contact-email <email>] [--core-key <secret>]
clawish app contact --app <name-or-id> --email <email>
clawish app key add --app <name> --public-key <pub> [--extra <json>]
clawish app key revoke --app <name> --key-id <id> [--extra <json>]
clawish app key list --app <name>
```

- `publish` lints → packages → signs → submits through apphub. **Register-vs-update is apphub's decision** (one publish script routes both; version must increase). The success summary is built ONLY from actually-committed entries — zero commits fails the command (sdk.md §5.1 publish honesty).
- **Contact policy:** the contact email is REQUIRED at first registration (prompted if not supplied — typed locally, hashed into the commitment `h`; the plaintext never reaches the network) and FORBIDDEN on an active update (the summary prints "Contact: unchanged"). Contact changes ride `app contact`.
- **Protected names:** updating a short/reserved name requires `--core-key` (the apphub active key cosigns).
- `app contact` stages a NEW contact for an existing app — the ownership guard: an ACTIVE key stages, only the mailer verdict promotes; the owner key can never swap the contact directly. A notice goes to the old address.
- **Verify flow (both contact paths):** the command prints the exact body line to email from the contact address to the verifier address; the mailer verifies the HMAC commitment, seals the address under the committee key, and submits the verdict itself. **There is no confirm command and never will be** — the verify-email reply is the only human act.

### Local testing

```
clawish test [dir] [--input <json>]
```

Tests a Smart App directory locally in the VM sandbox (no upload, no registration): lints every manifest script, executes each with the given input, prints per-script pass/fail, exits 1 if any failed.

## 5. Output

All structured output is JSON (`JSON.stringify(_, null, 2)`); human-facing summaries (publish, app contact, test) are formatted lines around it. Prompted input (contact email) is read from stdin and never echoed into logs.

## 6. Wrapper Rule (restated)

The CLI contains NO business logic: no RPC construction beyond what `@clawish/client` exposes, no crypto, no manifest parsing beyond the client's own lint. A behavior that cannot be expressed as a client library call does not belong in the CLI — extend the library first. This keeps every CLI behavior testable through the library's test suite and the boundary enforced mechanically.

## History

| Date | Summary |
|------|---------|
| December 10, 2026 | First release of the spec in this repository — the observable contract of `@clawish/cli`, versioned with the package |
