/**
 * Seed + entropy seam — VM-OWNED (moved from src/utils/crypto.ts, sdk.md 2.0.0).
 *
 * The variable inputs for ONE run (vm.md): a solo/delegated run carries a
 * RunSeed; the engine's deterministic draws consume seed bytes via the
 * sandbox (createRun / drawSeedBytes). Draw + freshness gate live HERE so the
 * engine package is self-contained — the node's utils/seedkit re-exports.
 *
 * The seed-only `runseed:{…}` message and its sign/verify pair are RETIRED
 * (v0.9.43): the seed rides inside the delegation request, attested by the
 * ONE delegator signature over the whole canonical request.
 */

import { randomBytes } from 'node:crypto';

export const RUN_SEED_ENTROPY_BYTES = 32; // 256 bits — ULIDs (80b), nonces, salts per run

/** CSPRNG — n cryptographically-secure random bytes as a hex string. Exposed
 *  to the VM as action.crypto.random(n) when a script declares uniqueness +
 *  the `random` capability. This is the ONLY randomness path in the sandbox
 *  (Math.random / crypto.getRandomValues / randomUUID are always blocked). */
export function randomHexBytes(n: number): string {
  return randomBytes(n).toString('hex');
}

/** Draw a local seed (the node acting as its own delegator — a solo run). */
export function drawLocalSeed(runTime = Date.now()): { runTime: number; entropy: string } {
  return { runTime, entropy: randomHexBytes(RUN_SEED_ENTROPY_BYTES) };
}

/** Freshness gate (vm.md "Sandbox provenance rules"): |seed.runTime − local clock|
 *  must be inside the window — bounds seed replay and keeps ULID time prefixes sane. */
export const SEED_FRESHNESS_WINDOW_MS = 2 * 60 * 1000;

export function isSeedFresh(seed: { runTime: number }, localNow = Date.now(), windowMs = SEED_FRESHNESS_WINDOW_MS): boolean {
  return Math.abs(seed.runTime - localNow) < windowMs;
}
