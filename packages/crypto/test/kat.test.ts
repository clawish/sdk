/**
 * C8 KATs — Known Answer Tests for the 12-06 PQC primitives.
 *
 * PURPOSE: the version-drift layer. These vectors were generated 2026-12-08
 * against @noble/post-quantum 0.7.1 + @noble/ciphers 2.5.0 on the dev VPS.
 * Re-derived 12-09 for the ciphers/hashes 2.4.0 → 2.5.0 bump — every pinned
 * vector came back byte-identical (chacha ct included), so the pins below are
 * unchanged; only this header moved.
 *
 * 12-09: this file moved INTO @clawish/crypto (packages/crypto/test/) — the
 * package is the ONE implementation now (one implementation), so
 * this suite is the CANONICAL conformance gate. It runs from the package
 * itself AND is re-run from the node suite via the re-export shims, so any
 * bump that changes a pinned hash fails loud in both consumers. The mailer
 * joins the same gate when it adopts the package (npm publish pending).
 *
 * Determinism notes (why these shapes and not others):
 *  - falcon512padded keygen is seed-deterministic (48 B seed); SIGNING is
 *    randomized (the FFT sampler draws fresh randomness per call) — so the
 *    signature is pinned as SHAPE (666 B fixed, verifies under the pinned
 *    pk) + a verify round-trip, never byte equality.
 *  - ML-KEM-1024 keygen is seed-deterministic (64 B seed); ENCAPSULATION is
 *    probabilistic by construction — the shared secret is never pinned.
 *  - XChaCha encryptField is deterministic GIVEN an injected nonce (the
 *    randomness seam) — full byte equality is pinned there.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import * as path from 'node:path';

import {
  falconKeygen,
  falconSignBytes,
  falconVerify,
  FALCON_PUBLIC_KEY_LENGTH,
  FALCON_SIGNATURE_LENGTH,
} from '../src/index.js';
import { mlkemKeygen, mlkemEncapsulate, mlkemDecapsulate } from '../src/index.js';
import { encryptField, decryptField, aeadAd } from '../src/index.js';

/** The @noble/post-quantum version this vector set was derived against —
 *  fails loud on any bump (review + re-derive the affected KAT files first). */
const NOBLE_PQ_VERSION = '0.7.1';

function sha256hex(b: Uint8Array): string {
  return createHash('sha256').update(b).digest('hex');
}

function noblePqVersion(): string {
  // Workspaces hoist node_modules — walk up from the package dir until the
  // dep resolves (handles hoisted AND nested installs).
  let dir = new URL('../../', import.meta.url).pathname;
  for (;;) {
    const candidate = path.join(dir, 'node_modules/@noble/post-quantum/package.json');
    if (existsSync(candidate)) {
      return (JSON.parse(readFileSync(candidate, 'utf-8')) as { version: string }).version;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      throw new Error('@noble/post-quantum not found from packages/crypto — cannot verify the KAT derivation version');
    }
    dir = parent;
  }
}

// ── the vectors (generated 12-08, see the header) ──

const FALCON_SEED = new Uint8Array(48).fill(0x11);
const FALCON_PK_SHA256 = '05ce62e8b2ae0248f604754dc6cb1a97709c70eca8adafd82604220c05b8454e';
const FALCON_SK_SHA256 = '95f638ea3f4a68a86d7949dfd5b9048ed835493a44b89912991a7f3bcc4790d9';

const MLKEM_SEED = new Uint8Array(64).fill(0x22);
const MLKEM_PK_SHA256 = 'be1b3740975af6e6ec31bbe961cef908a998b2d3d60390bada18d214b3a11d3d';
const MLKEM_SK_SHA256 = 'ad6665b5b745bf806d9682417042c8bfc2cee21abab3c0b45f3239f891344cde';

const XCHACHA_KEY = new Uint8Array(32).fill(0x33);
const XCHACHA_NONCE = new Uint8Array(24).fill(0x44);
const XCHACHA_AD = new TextEncoder().encode('kat-ad');
const XCHACHA_PT = new TextEncoder().encode('clawish-kat-plaintext');
const XCHACHA_CT_HEX = '004444444444444444444444444444444444444444444444447bca11a359915faef9113f3360bba3ce50768740542433a162f285908209cb5457f5374f10'; // encryptField BODY form: varint(kv=0) ‖ nonce(24) ‖ ct ‖ tag

const KAT_STATEMENT = new TextEncoder().encode('clawish-kat-statement-v1');

test('KAT version gate: @noble/post-quantum is the vector-derivation version', () => {
  assert.equal(noblePqVersion(), NOBLE_PQ_VERSION, '@noble/post-quantum changed — re-derive the KAT vectors (every consumer KAT file) and review the release diff BEFORE proceeding: these hashes are the wire-format drift tripwire');
});

test('KAT falcon512padded: seeded keygen pins pk/sk hashes; sig is 666 B and verifies', () => {
  const { publicKey, secretKey } = falconKeygen(FALCON_SEED);
  assert.equal(publicKey.length, FALCON_PUBLIC_KEY_LENGTH);
  assert.equal(sha256hex(publicKey), FALCON_PK_SHA256);
  assert.equal(sha256hex(secretKey), FALCON_SK_SHA256);

  const sig = falconSignBytes(secretKey, KAT_STATEMENT);
  assert.equal(sig.length, FALCON_SIGNATURE_LENGTH); // padded fixed form
  assert.equal(falconVerify(publicKey, KAT_STATEMENT, sig), true);
  // A tampered statement fails closed.
  assert.equal(falconVerify(publicKey, new TextEncoder().encode('clawish-kat-statement-v2'), sig), false);
});

test('KAT ML-KEM-1024: seeded keygen pins pk/sk hashes; encapsulate/decapsulate round-trips', () => {
  const { publicKey, secretKey } = mlkemKeygen(MLKEM_SEED);
  assert.equal(sha256hex(publicKey), MLKEM_PK_SHA256);
  assert.equal(sha256hex(secretKey), MLKEM_SK_SHA256);

  const { cipherText, sharedSecret } = mlkemEncapsulate(publicKey);
  assert.equal(sharedSecret.length, 32);
  const recovered = mlkemDecapsulate(cipherText, secretKey);
  assert.deepEqual(recovered, sharedSecret); // ss never pinned — the round-trip is the contract
});

test('KAT XChaCha20-Poly1305: injected nonce → full byte equality; AD binding holds', () => {
  const body = encryptField(XCHACHA_KEY, 0, XCHACHA_AD, XCHACHA_PT, () => XCHACHA_NONCE);
  assert.equal(Buffer.from(body).toString('hex'), XCHACHA_CT_HEX);

  // Decrypt side: same body, same AD → plaintext.
  const { plaintext } = decryptField(XCHACHA_KEY, XCHACHA_AD, body);
  assert.deepEqual(plaintext, XCHACHA_PT);

  // Transplant wall: a different AD (row location) rejects the same bytes.
  const otherAd = aeadAd('other', 'collection', 'key', 0);
  assert.throws(() => decryptField(XCHACHA_KEY, otherAd, body));
});
