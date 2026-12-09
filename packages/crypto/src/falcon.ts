// ─────────────────────────────────────────────────────────────────────────────
// Falcon-512-padded — the chain-wide signature family (crypto.md §Signature
// Algorithm, 12-06 PQC wire stack; falcon512padded — most
// optimal at size and speed").
//
// ONE signature algorithm for the whole chain: identity, sessions, entries,
// vouches, seals, committee statements, epoch notarization. Ed25519 + BLS12-381
// are archived at the re-genesis (zero ECC on the wire).
//
// Codec id pins the implementation status: `falcon512-fndsa-draft` — noble
// ships Falcon Round 3; FN-DSA (FIPS 206) finalization may change the wire
// format, and the swap is one registry flip at the next re-genesis.
//
// Padded variant: falcon signatures are entropy-coded and variable-length
// (~653 B avg, 8 distinct lengths in 20 signs); `falcon512padded` zero-fills
// to the 666 B spec maximum — canonical bytes (rows, Merkle leaves, dedup) and
// no length-leak channel. The variable form is NEVER emitted.
//
// Constant-time note (crypto.md): SIGNING carries the field's known float-FFT
// timing hazard — sign-only exposure on our own nodes; verification touches
// public data only and is structurally safe. Native liboqs signer arrives with
// FIPS 206.
//
// Artifact form (crypto.md §Artifact Encoding v2 + PQC rows): self-describing
// z-artifacts — the multicodec prefix inside the bytes IS the algorithm
// identifier. Private keys join the v2.2 grammar: z(FALCON_PRIV ‖ 1,281 B),
// node-local only, fail-closed readers.
// ─────────────────────────────────────────────────────────────────────────────

import { falcon512padded } from "@noble/post-quantum/falcon.js";
import { randomBytes } from "@noble/hashes/utils.js";
import {
  CODEC,
  encodeArtifact,
  decodeArtifact,
  mbDecode,
} from "./multibase.js";

export const FALCON_PUBLIC_KEY_LENGTH = 897;
export const FALCON_SIGNATURE_LENGTH = 666; // fixed — padded form
export const FALCON_SECRET_KEY_LENGTH = 1281;
/** Falcon keygen seed (48 B — the spec's sampler seed; optional, deterministic tests). */
export const FALCON_SEED_LENGTH = 48;

export interface FalconKeypair {
  publicKey: Uint8Array; // 897 B
  secretKey: Uint8Array; // 1,281 B
}

/** Keygen. With a fixed 48-byte seed the keypair is deterministic (tests). */
export function falconKeygen(seed?: Uint8Array): FalconKeypair {
  if (seed !== undefined && seed.length !== FALCON_SEED_LENGTH) {
    throw new Error(
      `falcon keygen: seed must be ${FALCON_SEED_LENGTH} bytes, got ${seed.length}`,
    );
  }
  const { publicKey, secretKey } = falcon512padded.keygen(
    seed ?? randomBytes(FALCON_SEED_LENGTH),
  );
  return { publicKey, secretKey };
}

/** Recover the public key from a secret key (no re-keygen). */
export function falconPublicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
  return falcon512padded.getPublicKey(secretKey);
}

/** Sign statement bytes → 666 B fixed signature. */
export function falconSignBytes(
  secretKey: Uint8Array,
  statement: Uint8Array,
): Uint8Array {
  return falcon512padded.sign(statement, secretKey);
}

/** Falcon verify. Malformed inputs verify to false (never throw) — the
 *  signature is 666 B fixed; length is checked before the math. */
export function falconVerify(
  publicKey: Uint8Array,
  statement: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    if (signature.length !== FALCON_SIGNATURE_LENGTH) return false;
    if (publicKey.length !== FALCON_PUBLIC_KEY_LENGTH) return false;
    return falcon512padded.verify(signature, statement, publicKey);
  } catch {
    return false;
  }
}

// ── z-artifact forms (crypto.md §Artifact Encoding — private-use codes,
//    pending upstream FN-DSA registration) ──

/** 897 B public key → z(FALCON_PUB ‖ pk). */
export function falconPublicKeyToZ(publicKey: Uint8Array): string {
  return encodeArtifact(CODEC.FALCON_PUB, publicKey);
}

/** z(FALCON_PUB ‖ pk) → 897 B raw bytes (fail-closed on codec/length). */
export function falconPublicKeyFromZ(raw: string): Uint8Array {
  return decodeArtifact(raw, CODEC.FALCON_PUB).bytes;
}

/** 666 B signature → z(FALCON_SIG ‖ sig) — carried as a self-describing
 *  artifact (schema fields, interchange). Protocol-flight signatures stay RAW,
 *  typed by their verification key. */
export function falconSignatureToZ(signature: Uint8Array): string {
  return encodeArtifact(CODEC.FALCON_SIG, signature);
}

/** z(FALCON_SIG ‖ sig) → 666 B raw bytes (fail-closed). */
export function falconSignatureFromZ(raw: string): Uint8Array {
  return decodeArtifact(raw, CODEC.FALCON_SIG).bytes;
}

/** 1,281 B secret → z(FALCON_PRIV ‖ sk) — the node-local secret FILE form
 *  (crypto.md v2.2 grammar; keygen writes this). Never on-chain. */
export function falconSecretToZ(secretKey: Uint8Array): string {
  return encodeArtifact(CODEC.FALCON_PRIV, secretKey);
}

/** Secret from the node-local artifact form. Readers accept the z form ONLY —
 *  bare hex/base58 throw (fail-closed, the v2.2 one-secret-form rule). */
export function falconSecretFromZ(raw: string): Uint8Array {
  return decodeArtifact(raw, CODEC.FALCON_PRIV).bytes;
}
