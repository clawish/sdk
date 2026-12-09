/**
 * Custom, dependency-free ULID encoding — the canonical in-VM mint.
 *
 * The npm `ulid` package is deliberately NOT usable inside the VM sandbox:
 * its entropy layer (crypto.randomBytes / crypto.getRandomValues) is blocked
 * for determinism, and a script bundle cannot import node_modules. So the
 * sandbox exposes `action.crypto.ulid()` built on this pure encoder + the VM's
 * CSPRNG (`action.crypto.random`), with the timestamp bound to the *request
 * time* at the accepting authority (not a client-supplied, backdatable value).
 *
 * Byte layout matches the ULID spec (and npm's output) so ids remain
 * interoperable: 26 chars Crockford base32 = 10 chars (48-bit ms time) + 16
 * chars (80-bit random). `decodeTime`/crockford interop is verified against
 * the npm package in ulid.test.ts.
 */

import { ulid as ulidFactory, decodeTime } from 'ulid';
import { randomBytes as nodeRandomBytes, createHash } from 'crypto';

export const ulid = ulidFactory;

export { decodeTime };

/** Crockford base32 alphabet (excludes I, L, O, U) — order-preserving. */
const ENCODING = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const TIME_LEN = 10;
const RANDOM_LEN = 16;
const TIME_MAX = Math.pow(2, 48) - 1;

/**
 * Encode a 48-bit millisecond timestamp as 10 Crockford base32 chars
 * (most-significant-first). Identical to the ULID spec / npm `encodeTime`.
 */
function encodeTime(now: number): string {
  if (Number.isNaN(now)) throw new Error(`${now} must be a number`);
  if (now > TIME_MAX) throw new Error('cannot encode time greater than ' + TIME_MAX);
  if (now < 0) throw new Error('time must be positive');
  if (!Number.isInteger(Number(now))) throw new Error('time must be an integer');
  let str = '';
  let rem = now;
  for (let len = TIME_LEN; len > 0; len--) {
    const mod = rem % 32;
    str = ENCODING.charAt(mod) + str;
    rem = (rem - mod) / 32;
  }
  return str;
}

/**
 * Encode 80 bits of entropy (10 bytes) as 16 Crockford base32 chars,
 * 5 bits per char, most-significant-first.
 */
function encodeRandom(entropy: Uint8Array): string {
  if (entropy.length !== 10) throw new Error('entropy must be exactly 10 bytes (80 bits)');
  let str = '';
  // 80 bits packed into 16 × 5-bit chars; read the 80-bit big-endian stream
  // from the least significant char upward so the string is MSB-first.
  let acc = 0n;
  for (const b of entropy) acc = (acc << 8n) | BigInt(b);
  for (let i = RANDOM_LEN - 1; i >= 0; i--) {
    const shift = BigInt(i * 5);
    const chunk = Number((acc >> shift) & 0x1fn);
    str = ENCODING.charAt(chunk) + str;
  }
  return str;
}

/**
 * Pure ULID encoder: deterministic, dependency-free. Builds a 26-char ULID
 * from an explicit 48-bit time + 10 bytes of entropy. This is the canonical
 * mint primitive used by `action.crypto.ulid()` in the VM sandbox.
 */
export function encodeUlid(timeMs: number, entropy: Uint8Array): string {
  return encodeTime(timeMs) + encodeRandom(entropy);
}

/**
 * Node-side convenience: mint a ULID from now + OS CSPRNG (10 bytes).
 * For tooling/tests only — the in-VM authority path must use
 * `action.crypto.ulid()` so the timestamp binds to the request.
 */
export function ulidNow(): string {
  return encodeUlid(Date.now(), nodeRandomBytes(10));
}

export function isUlid(id: string): boolean {
  return /^[0-7][0-9A-HJ-KM-NP-TV-Z]{25}$/.test(id);
}

/**
 * DETERMINISTIC ULID mint — the anchor/fold identity primitive (DSC §4.3,
 * ILC §7.1). Same `(timeMs, seed)` → byte-identical ULID on every node: the
 * 48-bit time is caller-provided (a round-derived time, never wall-clock) and
 * the 80-bit random tail is `sha256(seed)` truncated to 10 bytes (a content
 * function, never a CSPRNG draw). This is what makes a folded/anchored entry
 * cross-node identical, so the Order root can reach 2/3.
 *
 * `seed` should include everything that pins the identity — e.g. the anchor
 * uses `stateRoot`; the ILC fold uses `` `namespace|key|round` ``.
 */
export function deterministicUlid(timeMs: number, seed: string): string {
  const digest = createHash('sha256').update(seed).digest();
  return encodeUlid(timeMs, new Uint8Array(digest.subarray(0, 10)));
}

/**
 * Big-endian ULID comparator (spec §9.2).
 *
 * A ULID is a 128-bit value (Crockford base32, 26 chars): primary = 48-bit ms
 * timestamp, secondary = 80-bit random tail. Comparing the two ULIDs as one
 * unsigned 128-bit big-endian integer gives the canonical, byte-identical
 * ordering on every node.
 *
 * Because the base32 alphabet is order-preserving (0-9 then A-Z minus I,L,O,U),
 * a plain lexicographic string compare is equivalent; this comparator is kept
 * explicit and documented so the ordering rule is pinned in one place.
 *
 * Returns negative if a < b, 0 if equal, positive if a > b.
 */
export function compareUlid(a: string, b: string): number {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a[i];
    const cb = b[i];
    if (ca !== cb) {
      // lexicographic byte (char) order == numeric order for base32 digits
      return ca === undefined ? -1 : cb === undefined ? 1 : (ca < cb ? -1 : 1);
    }
  }
  return 0;
}

/** Sort ULIDs ascending (stable, deterministic). */
export function sortUlids(ids: string[]): string[] {
  return [...ids].sort(compareUlid);
}
