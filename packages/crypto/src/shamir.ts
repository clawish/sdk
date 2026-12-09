// ─────────────────────────────────────────────────────────────────────────────
// Integer Shamir secret sharing — the TES threshold primitive (crypto.md §KEM,
// tes.md §3.1; 12-06 PQC wire stack).
//
// The polynomial math is family-agnostic: shares live over the integers mod a
// 256-bit prime, no pairing field, no elliptic-curve semantics. The prime is
// secp256k1's base-field prime (2^256 − 2^32 − 977) — chosen purely for
// well-known 256-bit primality; NO curve operations happen here.
//
// Canonical secret form: secrets are reduced mod p at mint time (a uniform
// 32-byte value exceeds p with probability ≈ 2^-224, but the canonical form
// makes split/combine exact). Combine = Lagrange interpolation at 0 over the
// delivered shares → the content key, in memory, session-scoped.
//
// Share index convention (node-governance §5.10): member at seating slot s has
// share index s+1 (1-based — index 0 would hold the secret itself).
//
// The threshold property: t−1 shares reveal NOTHING (information-theoretic —
// each share is a uniform group element of ℤ_p); t shares reconstruct exactly.
// ─────────────────────────────────────────────────────────────────────────────

import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils.js";

/** The sharing prime: 2^256 − 2^32 − 977 (well-known 256-bit prime; no curve
 *  semantics — integers only). */
export const SHAMIR_PRIME =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;

export const SHAMIR_SECRET_LENGTH = 32;

export interface ShamirShare {
  /** share index — slot + 1 (1-based; ≥ 1, never 0) */
  x: number;
  /** the share value — 32 B big-endian, < p */
  y: Uint8Array;
}

const bytesToBigInt = (b: Uint8Array): bigint =>
  BigInt("0x" + bytesToHex(b));

const bigIntToBytes = (v: bigint): Uint8Array => {
  const hex = v.toString(16).padStart(64, "0");
  return hexToBytes(hex);
};

/** Canonical mint: reduce a 32-byte value mod p (split/combine stay exact). */
export function shamirCanonicalSecret(secret: Uint8Array): Uint8Array {
  if (secret.length !== SHAMIR_SECRET_LENGTH) {
    throw new Error(
      `shamir: secret must be ${SHAMIR_SECRET_LENGTH} bytes, got ${secret.length}`,
    );
  }
  const v = bytesToBigInt(secret) % SHAMIR_PRIME;
  return bigIntToBytes(v);
}

function mod(v: bigint): bigint {
  const r = v % SHAMIR_PRIME;
  return r >= 0n ? r : r + SHAMIR_PRIME;
}

/** Split a (canonical) secret into k shares, t-of-k threshold. Coefficients
 *  a₁…a_{t−1} are uniform mod p (randomness injectable for deterministic
 *  tests). a₀ = the secret itself. */
export function shamirSplit(
  secret: Uint8Array,
  t: number,
  k: number,
  randomness?: (n: number) => Uint8Array,
): ShamirShare[] {
  if (secret.length !== SHAMIR_SECRET_LENGTH) {
    throw new Error(`shamir split: secret must be 32 bytes, got ${secret.length}`);
  }
  if (!Number.isInteger(t) || !Number.isInteger(k) || t < 1 || k < 1 || t > k) {
    throw new Error(`shamir split: invalid (t=${t}, k=${k})`);
  }
  const rand = randomness ?? ((n: number) => randomBytes(n));
  const s = bytesToBigInt(secret);
  if (s >= SHAMIR_PRIME) {
    throw new Error("shamir split: secret not canonical — run shamirCanonicalSecret first");
  }
  // coefficients a₀=secret, a₁…a_{t−1} uniform mod p
  const coeffs: bigint[] = [s];
  for (let i = 1; i < t; i++) {
    coeffs.push(mod(bytesToBigInt(rand(32))));
  }
  // share i = f(i) for i = 1..k (1-based — index 0 would hold the secret)
  const shares: ShamirShare[] = [];
  for (let x = 1; x <= k; x++) {
    let acc = 0n;
    // Horner from the highest degree down
    for (let d = t - 1; d >= 0; d--) {
      acc = mod(acc * BigInt(x) + coeffs[d]!);
    }
    shares.push({ x, y: bigIntToBytes(acc) });
  }
  return shares;
}

/** Lagrange interpolation at 0 over exactly t shares → the secret.
 *  Weights are public constants (whoever holds t shares can combine); the
 *  protected resource is the SHARES, never the combining arithmetic. */
export function shamirCombine(shares: ShamirShare[]): Uint8Array {
  if (shares.length < 1) throw new Error("shamir combine: no shares");
  const xs = shares.map((s) => s.x);
  if (new Set(xs).size !== xs.length) {
    throw new Error("shamir combine: duplicate share indices");
  }
  let acc = 0n;
  for (let i = 0; i < shares.length; i++) {
    // λᵢ = ∏_{j≠i} x_j / (x_j − x_i)  mod p
    let num = 1n;
    let den = 1n;
    for (let j = 0; j < shares.length; j++) {
      if (j === i) continue;
      const xi = BigInt(shares[i]!.x);
      const xj = BigInt(shares[j]!.x);
      num = mod(num * xj);
      den = mod(den * mod(xj - xi));
    }
    // den^{-1} mod p — Fermat (p prime): den^(p−2)
    const denInv = modPow(den, SHAMIR_PRIME - 2n);
    acc = mod(acc + mod(bytesToBigInt(shares[i]!.y) * mod(num * denInv)));
  }
  return bigIntToBytes(acc);
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}
