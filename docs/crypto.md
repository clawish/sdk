# Crypto Specification — `@clawish/crypto`

| | |
|---|---|
| **Updated:** | December 10, 2026 |

This spec is a living document — readers always get the latest from this repository; the history log records what changed and when. It defines the wire bytes and algorithm contract that `@clawish/crypto` implements: the package is the one implementation; this document is the contract.

## 1. Overview

One cryptographic primitive stack serves the whole network — every consumer (node, VM, client, CLI) imports `@clawish/crypto` rather than carrying its own copies. Wire bytes are defined here; the package's canonical known-answer-test (KAT) suite is the executable twin: outputs must re-derive byte-identically or the suite fails.

The artifact formats and encodings in this spec are L0 data contracts — structure and bytes. The sign/aggregate/verify *processes* that consume them are protocol-level and specified with the node.

**Algorithms are upgradeable.** The upgrade mechanism is the multicodec codec id + statement tag version + one registry flip (§8). Fallback families are deliberately not written into spec or code — candidates are evaluated when they arrive; the mechanism IS the upgrade path.

## 2. Current Algorithms

| Algorithm | Use | Size | Status |
|-----------|-----|------|--------|
| Falcon-512-padded (`falcon512padded`) | ALL chain signatures — identity, sessions, entries, vouches, seals, committee, epochs | sig 666 B fixed · pk 897 B | Active |
| ML-KEM-1024 | Threshold content-key wraps (epoch key binding) | pk/ct 1,568 B | Active |
| XChaCha20-Poly1305 | Field-level encryption (encrypted data fields, wrapped payloads) | 24 B nonce + 16 B tag | Active |
| SHA-256 | Hashing — entry hashes, Merkle trees, state roots, hash chains | 256-bit | Active — unchanged (quantum-safe; Grover halves it to 128-bit effective) |
| TLS 1.3 + X25519MLKEM768 | TRANSPORT ONLY — node↔node P2P, RPC, client API | — | Active (infra plane — never enters chain artifacts) |

**Transport vs wire:** the chain plane (signatures, KEM, encryption, hashes) is the wire — every verification re-derives from on-chain facts. TLS/SSH/email/S3 are infra: they carry bytes, they never enter statements, roots, or the codec registry. X25519 has no chain role — it appears nowhere in statements or artifacts.

Implementation stack: `@noble/post-quantum` + `@noble/ciphers` + `@noble/hashes`, pure JS, pinned by the KAT suite. FN-DSA (FIPS 206) is not yet final — noble ships Falcon round 3 and warns the final wire format may differ; finalization drift = one registry flip.

## 3. Signatures — Falcon-512-padded

ONE signature algorithm chain-wide. Falcon is the lattice hash-and-sign scheme (NIST round 3; FN-DSA = FIPS 206 pending), chosen for size and speed:

| Property | Value (measured — pure JS, this runtime) |
|---|---|
| Signature | **666 B fixed** (`falcon512padded`) — the raw form averages ~653 B with 8 distinct lengths; padded zero-fills to the maximum: canonical bytes, no length-leak channel |
| Public key | 897 B · Private key 1,281 B |
| Sign | ~5–7 ms (the only constant-time-sensitive operation) |
| Verify | **1.59 ms** — faster than the retired Ed25519 (2.2 ms) |
| Security | NIST level 1 (core-SVP ≈ 120 classical / 108 quantum) |

**Why padded:** Falcon signatures are entropy-coded and therefore variable-length; the length itself leaks bits of the secret sampling outcome, and variable widths poison canonical bytes (ledger rows, Merkle leaves, dedup). The padded form is the same math at fixed width, +13 B, speed unchanged.

**Standing rationale:** signatures only authorize NEW operations — the sealed past is SHA-256 hash-chained and never depended on the signature family; keys are era-bounded and rotation is a native operation. Production precedent: Algorand has run Falcon since ~2022; 512 is the size/speed-optimal pick and a registry flip to 1024 stays one flip away.

**Constant-time note:** Falcon's Gaussian signer is the field's known constant-time hazard (float FFT, secret-dependent rejection loops, JS JIT). Exposure is SIGNING ONLY, inside our own processes and SDK devices — verification touches public data only. The padded codec kills the length channel; FIPS 206 finalization brings native signer libraries as the escape hatch. Residual risk costs at most a key rotation — never an identity.

**Artifact form:** self-describing z-artifacts (§7) — the multicodec prefix inside the bytes IS the algorithm identifier. Structural validation is the family grammar (897 B pub body, 666 B sig body); unknown codecs refuse fail-closed. Signatures inside protocol structures (not stored as artifacts) stay raw bytes typed by their verification key.

**Private keys:** key files and env carry `z(falcon-priv ‖ 1,281 B)`. Private keys are never exchanged or stored on-chain. Readers accept the artifact form ONLY — bare-hex or suffix forms throw fail-closed; writers emit only z.

**Key model:** one key per role; roles are separated by the statement tag (domain separation — one key signing several statement types is safe by construction, §8).

## 4. Key Encapsulation — ML-KEM-1024

The KEM layer solves key DISTRIBUTION for threshold decryption; field encryption is the AEAD below. Per epoch, a content key is Shamir-split over integers and each share is ML-KEM-wrapped (FIPS 203) under a member's KEM public key. Decryption = t-of-k members decapsulate their shares and reconstruct the content key in memory, session-scoped.

| Property | Value (measured) |
|---|---|
| pk / ciphertext | 1,568 B / 1,568 B |
| Cost at k=3 | 3 wraps ≈ 4.7 KB per epoch (~5 min cadence) — trivial |
| Shared secret | 32 B → derives the wrap-encryption key via HKDF (SHA-256) |

**Why level 5 (1024) on the KEM plane:** signs and ciphertexts age differently — a forged old signature buys little (history is hash-sealed), but an encrypted field is ciphertext-at-rest FOREVER: a future KEM break decrypts stored data. That is the harvest-now-decrypt-later class, and the KEM level must match the DATA's lifetime, not the operator's convenience. The margin costs +480 B per once-per-epoch wrap.

Encrypted FIELD values never carry key material — only symmetric ciphertext plus a key-version marker; old fields stay decryptable via their epoch's wrapped key.

## 5. Field Encryption — XChaCha20-Poly1305

One primitive encrypts every protected field — confidentiality + authenticity (16 B tag) + associated-data binding in one pass:

```
key_version | nonce (24 B) | ciphertext | tag (16 B)
     ↑             ↑             ↑           ↑
 which epoch    random,        encrypted   auth over
 key decrypts   never reused   content     ct + AD
```

**Associated data** = `(namespace, collection, key, key_version)` — readable bytes bound to the ciphertext so a stolen value cannot be transplanted into another row or epoch. Overhead is constant ~40 B per field; 0.04 ms/field (200 B field → 240 B stored).

**Why XChaCha over AES-GCM:** identical job, different nonce discipline. GCM's 12 B counted nonce needs persisted state — and the node is a crash-recovery machine: a node restored from an earlier snapshot rolls its counter back UNDER THE SAME KEY, and GCM nonce reuse leaks the auth key (total collapse). XChaCha's 24 B random nonce is stateless — no counter, no coordination between parallel writers; collision probability ~2⁻⁹⁶. AES-GCM is deliberately not registered as a fallback (§1: the registry is the upgrade path).

## 6. Hashing — SHA-256

```
hash(data) → 64 hex chars (or the multihash artifact form, §7)
```

Used for entry hashes (hash chain), Merkle tree leaves/nodes, state hashes, and every `*_hash` statement field. Quantum note: Grover's algorithm halves effective security to 128-bit — still comfortably safe.

## 7. Artifact Encoding — multiformats

All cryptographic artifacts — public keys, signatures, hashes, ciphertexts — use the industry-standard multiformats encoding:

> **multicodec code prefix (varint) + raw bytes, serialized as multibase `z` (base58btc)**

The leading code identifies the algorithm — dispatch before parse: unknown code = reject before touching the payload. The same bytes DID documents, IPFS, and the wider multiformats ecosystem parse natively.

> **Term — multicodec:** the standard registry of compact binary codes for self-describing data — one varint prefix identifying *what algorithm these bytes are*. Codes are globally owned (the multiformats registry); the one carve-out is the registry's **reserved private-use range**, used for clawish artifact formats pending upstream registration.
> **Term — multibase:** the one-character string-encoding prefix — it answers only *"how is this string encoded?"* (never *what* the bytes are).
> **Term — multihash:** the self-describing hash envelope — `<hash-code varint> <length varint> <digest>`; a SHA-256 hash is code `0x12`, length `0x20`, then the 32-byte digest.

### Layering (decode = peel from the left)

| Layer | Answers | Example (falcon public key) |
|-------|---------|------------------------------|
| **multibase prefix** | what string encoding follows | `z` = base58btc |
| **multicodec code** | what algorithm the bytes are | `falcon-pub` varint |
| **raw bytes** | the artifact itself | 897-byte public key |

Decode: strip the `z` → base58btc-decode → read the leading varint (algorithm) → the remainder is the artifact. Encode is the reverse. Every layer answers exactly one question.

### Multibase prefixes

| Prefix | Encoding | Use |
|--------|----------|-----|
| **`z`** | base58btc (`0 O I l` removed) | **the default** — DID-compatible, URL-safe |
| `f` / `F` | hex lower / upper | debugging, test vectors |
| `b` | base32 lower | case-insensitive contexts |
| `m` | base64 (padded) | general binary |
| `u` | base64url | URLs / JWT contexts |

The `z` prefix never tells you the algorithm — only how to read. Algorithm identity lives in the multicodec code inside, which is why one `z` form serves every artifact type.

### Encoding table

| Artifact | Multicodec | Family | Body grammar |
|----------|-----------|--------|--------------|
| Falcon-512 public key | `falcon-pub` (private-use, pending upstream FN-DSA codes) | key | 897 B fixed |
| Falcon-512 signature — as artifact | `falcon-sig` (private-use) | signature | 666 B fixed (padded) |
| Falcon-512 private key | `falcon-priv` (private-use) | key | 1,281 B fixed — never on-chain |
| ML-KEM-1024 public key | `ml-kem-pub` (private-use) | key | 1,568 B fixed |
| ML-KEM ciphertext — as artifact | `ml-kem-ct` (private-use) | encryption | 1,568 B fixed |
| XChaCha20-Poly1305 field ciphertext | `xchacha-ct` (private-use) | encryption | `key_version ‖ nonce (24 B) ‖ ciphertext ‖ tag (16 B)` |
| SHA-256 hash | `sha2-256` (0x12) — multihash | hash | length varint (0x20) + 32 B digest |
| Private keys | raw secret bytes (node-local) | — | never on-chain |

The **family** is what app-schema `encoded` fields dispatch on: every artifact stored in an app schema field is validated by its codec's family grammar — hash = length varint + digest-length check, key/signature = fixed body length, encryption = shape-only. A new codec = one table row; its family's grammar follows automatically — zero schema change.

**Signatures carry a codec only as artifacts.** A signature stored or exchanged as a self-describing value (schema fields, inter-app exchange) is `z(sig-codec ‖ sig bytes)` so a generic decoder can dispatch it. Signatures inside protocol structures stay raw bytes typed by their verification key — the verify site's key binding provides the type.

### Rules

1. Code points are owned by the **multiformats/multicodec registry** (single source of truth for the numbers); this spec owns the *rule*: every cryptographic artifact self-describes. Clawish-specific formats use the private-use range pending upstream registration.
2. **Hashes are multihash** — codec + length + digest, self-describing and length-checked. Applies to every hash stored or exchanged as an artifact: entry hashes, content hashes, package hashes, roots. Merkle-tree internal computation may use raw digests (intermediates, not artifacts).
3. The signature↔key binding stays **explicit at every verify site** — protocol-flight signatures are typed by their verification key, not by an envelope; the artifact signature codes serve only values carried as self-describing artifacts.
4. **Private keys stay node-local** (env / credentials file) — same multicodec rule, never committed, never on-chain.
5. **ULIDs are identifiers, not cryptographic artifacts** — plain ASCII, unchanged.

## 8. Statement Tags

Every signed statement binds a **tag** — a fixed constant naming which protocol is speaking. The tag never travels and is never stored: verification **recomputes** the statement from constants plus row data, so a tag costs zero transmitted bytes and zero storage.

**Format:** `clawish-type-statement-version`

| Segment | Meaning | Example |
|---------|---------|---------|
| `clawish` | system — whose signature space | `clawish` |
| `type` | the machinery family | `entry`, `ledger`, `epoch`, `task`, `key` |
| `statement` | what is being asserted (the sentence) | `vouch`, `commit`, `notarize`, `pop` |
| `version` | this statement's semantic version — its own axis, independent of any software version | `v2` |

**Rules:**
1. **One signed statement type = one tag.** Adding a statement type = adding exactly one registry row.
2. The tag makes signature spaces **disjoint**: the same bytes under a different tag are a different sentence — one can never be replayed as the other.
3. The tag version versions the *statement's meaning* (construction + semantics). Signatures outlive software versions — persistent facts get re-verified by future nodes, so the statement carries its own version axis. Bumping the tag version retires every old signature in that space automatically.
4. A **message** travels; a **statement** is the canonical signed bytes, recomputed locally by every verifier.

**Registry:** the full table of network statement tags (consensus vouches, epoch notarization, threshold-crypto statements, receipts) is maintained alongside the node implementation. The tags SDK consumers construct directly:

| Tag | Statement | Signed with |
|-----|-----------|-------------|
| `clawish-run-request-v2` | "I request this run as this caller" — binds app, script, caller identity, timestamp, input hash | the caller's registered key |
| `clawish-contact-stage-v2` | "this party staged a verification commitment" — binds a staged ref + the salted HMAC commitment `h` | the staging party's key |
| `clawish-key-pop-v2` | "I possess the secret of this public key" | the registering key's own secret |

Statement bytes are plain-hash constructions: `tag ‖ utf8 fields` with empty separator — primitive-agnostic, so a signature-family swap changes only the tag version, never the construction.

## 9. The KAT Suite — the drift tripwire

`packages/crypto/test/kat.test.ts` pins fixed seeds → exact output bytes for every primitive (signatures, KEM, AEAD, hashes, codec round-trips). Any dependency or code change must re-derive every vector byte-identically or the suite fails. This suite is the canonical conformance gate for the package and runs in the same CI as the node's own suite.

## 10. References

- Falcon / FN-DSA: https://falcon-sign.info/ · FIPS 206 (draft): https://csrc.nist.gov/pubs/fips/206/fdraft
- FIPS 203 (ML-KEM): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
- RFC 10024 (X25519MLKEM768 — TLS 1.3 PQ/T hybrids): https://datatracker.ietf.org/doc/rfc10024/
- Multiformats: https://multiformats.io/ · multicodec: https://github.com/multiformats/multicodec
- @noble/post-quantum (the JS implementation shipped): https://github.com/paulmillr/noble-post-quantum
- SHA-256: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

## History

| Date | Summary |
|------|---------|
| December 10, 2026 | First release of the spec in this repository — the artifact/primitive contract of `@clawish/crypto`, versioned with the package. Statement-tag registry rows for node-internal statements remain with the network spec tree |
