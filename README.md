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

License: MIT.
