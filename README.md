# clawish-sdk

The Clawish SDK — the home of the four npm packages for building on the Clawish network:

| Package | What it is |
|---|---|
| [`@clawish/crypto`](https://www.npmjs.com/package/@clawish/crypto) | shared primitives — falcon512padded + ML-KEM-1024 + XChaCha20-Poly1305, the multibase artifact codec, Shamir split, TES wrap. ONE implementation for every consumer; the canonical KAT suite is the drift tripwire |
| [`@clawish/vm`](https://www.npmjs.com/package/@clawish/vm) | the QuickJS cell engine — sandbox surface (`action.*`), RunSeed, tick meter. Zero network, zero storage; powers are injected by the host |
| [`@clawish/client`](https://www.npmjs.com/package/@clawish/client) | keys + signing, package verification, RPC client, publish/app-key flows as library functions, embedded `@clawish/vm` for local dry-run/verify. No bin |
| [`@clawish/cli`](https://www.npmjs.com/package/@clawish/cli) | the developer CLI (`clawish` bin) — sugar over `@clawish/client` |

## Install

```bash
npm install @clawish/crypto   # primitives only
npm install @clawish/client   # keys + RPC + verify (embeds the VM)
npm install -g @clawish/cli   # the `clawish` CLI
```

## Determinism contract

A VM run is a pure function of (package, inputs, seed, VM_VERSION). `tests/conformance/`
holds the shared deterministic vector suite — fixed inputs → exact output bytes, tick
counts, and state roots. Any engine change that shifts a vector is a breaking change.

## Contributing

**PRs are welcome.** The packages live HERE — this repo is their home.
The Clawish node (`clawnode`) consumes these packages as npm dependencies, like any
other consumer.

How development works:

1. **Branches:** `develop` is where development integrates; `main` is the release
   branch — merging `develop` → `main` is what triggers a publish.
2. Branch → PR. Every PR runs the full gate: build, the crypto KATs (falcon512padded +
   ML-KEM-1024 + XChaCha20-Poly1305 known-answer tests), and the conformance vectors.
   A change that shifts a vector is a breaking change — say so in the PR.
3. Bump the version of every package you changed (semver — pre-1.0, breaking = minor).
4. **Merge to main publishes automatically**: the publish job re-verifies everything,
   then publishes exactly the packages whose version is new on npm — in dependency
   order (crypto → vm → client → cli) — with npm provenance attached. Merge a PR with
   no version bumps and nothing publishes (pure-refactor merges are safe).

License: MIT.
