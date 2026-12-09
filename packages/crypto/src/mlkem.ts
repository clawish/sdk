// ─────────────────────────────────────────────────────────────────────────────
// ML-KEM-1024 — the TES wrap KEM (crypto.md §KEM, 12-06 PQC wire stack;
// 1024 chosen for margin).
//
// Role: key DISTRIBUTION only. The TES ceremony Shamir-splits a field's
// content key and ML-KEM-wraps each share to ONE member's `tes_kem` public
// key; decryption = t members decapsulate their shares and Lagrange-reconstruct
// in memory (session-scoped — the recorded B1 trade-off). Field encryption is
// the AEAD (crypto/aead.ts); this module never touches plaintexts.
//
// Level choice rationale (crypto.md): encrypted fields are ciphertext-at-rest
// FOREVER — the KEM level matches the DATA's lifetime (harvest-now-decrypt-
// later class), hence L5. Cost at k=3: 3 × 1,568 B ≈ 4.7 KB per wrap record.
//
// FIPS 203 final ✓ (@noble/post-quantum 0.7.1, pure JS). HQC (code-based, the
// NIST 2025 backup pick) is the registry's designated KEM fallback family —
// NOT written in (12-06 ruling: the codec registry IS the upgrade path).
//
// Artifact form: z(ML_KEM_PUB ‖ 1,568 B) / z(ML_KEM_PRIV ‖ 3,168 B) /
// z(ML_KEM_CT ‖ 1,568 B) — private-use codes, crypto.md §Artifact Encoding.
// ─────────────────────────────────────────────────────────────────────────────

import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { CODEC, encodeArtifact, decodeArtifact } from "./multibase.js";

export const ML_KEM_PUBLIC_KEY_LENGTH = 1568;
export const ML_KEM_SECRET_KEY_LENGTH = 3168;
export const ML_KEM_CIPHERTEXT_LENGTH = 1568;
export const ML_KEM_SHARED_SECRET_LENGTH = 32;
/** ML-KEM keygen seed (64 B — noble's keygen seed; optional, deterministic tests). */
export const ML_KEM_SEED_LENGTH = 64;

export interface MlKemKeypair {
  publicKey: Uint8Array; // 1,568 B
  secretKey: Uint8Array; // 3,168 B
}

export interface MlKemEncapsulation {
  cipherText: Uint8Array; // 1,568 B — ships to the key holder
  sharedSecret: Uint8Array; // 32 B — the wrapped-material key (HKDF input)
}

/** Keygen. With a fixed 64-byte seed the keypair is deterministic (tests). */
export function mlkemKeygen(seed?: Uint8Array): MlKemKeypair {
  if (seed !== undefined && seed.length !== ML_KEM_SEED_LENGTH) {
    throw new Error(
      `ml-kem keygen: seed must be ${ML_KEM_SEED_LENGTH} bytes, got ${seed.length}`,
    );
  }
  const { publicKey, secretKey } = ml_kem1024.keygen(seed ?? randomBytes(ML_KEM_SEED_LENGTH));
  return { publicKey, secretKey };
}

/** Encapsulate against a member's tes_kem public key → {ct, ss}. Fresh per
 *  piece — ML-KEM encapsulation is probabilistic by construction. */
export function mlkemEncapsulate(publicKey: Uint8Array): MlKemEncapsulation {
  if (publicKey.length !== ML_KEM_PUBLIC_KEY_LENGTH) {
    throw new Error(
      `ml-kem encapsulate: expected ${ML_KEM_PUBLIC_KEY_LENGTH}-byte pk, got ${publicKey.length}`,
    );
  }
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
  return { cipherText, sharedSecret };
}

/** Decapsulate — the member recovers the same 32 B shared secret from the
 *  ciphertext with its tes_kem secret. Malformed input throws (the caller
 *  owns the door check); the KEM itself has no validity oracle by design. */
export function mlkemDecapsulate(
  cipherText: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  if (cipherText.length !== ML_KEM_CIPHERTEXT_LENGTH) {
    throw new Error(
      `ml-kem decapsulate: expected ${ML_KEM_CIPHERTEXT_LENGTH}-byte ct, got ${cipherText.length}`,
    );
  }
  if (secretKey.length !== ML_KEM_SECRET_KEY_LENGTH) {
    throw new Error(
      `ml-kem decapsulate: expected ${ML_KEM_SECRET_KEY_LENGTH}-byte sk, got ${secretKey.length}`,
    );
  }
  return ml_kem1024.decapsulate(cipherText, secretKey);
}

// ── z-artifact forms (crypto.md §Artifact Encoding — private-use codes) ──

/** 1,568 B public key → z(ML_KEM_PUB ‖ pk). */
export function mlkemPublicKeyToZ(publicKey: Uint8Array): string {
  return encodeArtifact(CODEC.ML_KEM_PUB, publicKey);
}

/** z(ML_KEM_PUB ‖ pk) → 1,568 B raw bytes (fail-closed). */
export function mlkemPublicKeyFromZ(raw: string): Uint8Array {
  return decodeArtifact(raw, CODEC.ML_KEM_PUB).bytes;
}

/** ML-KEM ciphertext as an artifact (schema fields, wrap-record JSON). */
export function mlkemCtToZ(cipherText: Uint8Array): string {
  return encodeArtifact(CODEC.ML_KEM_CT, cipherText);
}

/** z(ML_KEM_CT ‖ ct) → 1,568 B raw bytes (fail-closed). */
export function mlkemCtFromZ(raw: string): Uint8Array {
  return decodeArtifact(raw, CODEC.ML_KEM_CT).bytes;
}

/** 3,168 B secret → z(ML_KEM_PRIV ‖ sk) — node-local secret FILE form (v2.2
 *  grammar). Never on-chain, never exchanged. */
export function mlkemSecretToZ(secretKey: Uint8Array): string {
  return encodeArtifact(CODEC.ML_KEM_PRIV, secretKey);
}

/** Secret from the node-local artifact form — z form ONLY (fail-closed). */
export function mlkemSecretFromZ(raw: string): Uint8Array {
  return decodeArtifact(raw, CODEC.ML_KEM_PRIV).bytes;
}
