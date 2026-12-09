/**
 * Hash + sync-verify seam — VM-OWNED (moved from src/utils/crypto.ts, sdk.md 2.0.0).
 *
 * The subset of crypto the engine needs, with NO noble/signing surface:
 *   - sha256Digest / sha256: SHA-256 as digest + multihash zQm form
 *   - verifySync: SYNCHRONOUS falcon verify — the sandbox crypto.verify path
 *
 * The sync verify is LOAD-BEARING for determinism (v0.8.63, the Sep 13 genesis
 * crash fix): the VM cell's crypto.verify used to cross into the host through
 * an ASYNCIFIED function — the only asyncify unwind in the engine. Asyncify
 * state lives in the shared WASM module; overlapping unwind/re-enter cycles
 * across sequential cells corrupted it (quickjs.c js_free_shape0 /
 * free_zero_refcount aborts mid-run). Node's crypto.verify is the SAME
 * Ed25519 (RFC 8032) with the same accept/reject semantics — synchronous, so
 * the cell never suspends inside the WASM module at all.
 */

import { createHash } from 'node:crypto';
import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { CODEC, decodeArtifact, mbDecode, encodeSha256Multihash } from './multibase.js';

/** Raw 32-byte SHA-256 digest — internal derivation (key_id) and the sandbox
 *  sha256Digest surface. Not an exchange format. */
export function sha256Digest(...parts: (string | Buffer | null | undefined)[]): Uint8Array {
  const hash = createHash('sha256');
  for (const part of parts) {
    if (part !== null && part !== undefined) {
      hash.update(part);
    }
  }
  return new Uint8Array(hash.digest());
}

/** SHA-256 MULTIHASH (crypto.md §Artifact Encoding v2):
 *  z(base58btc(0x12 ‖ 0x20 ‖ digest)) — the zQm… form. The one hash form
 *  stored or exchanged anywhere (contact_hash, entry.hash, key hashes). */
export function sha256(...parts: (string | Buffer | null | undefined)[]): string {
  return encodeSha256Multihash(sha256Digest(...parts));
}

/**
 * SYNCHRONOUS falcon verify over the artifact form (12-06 PQC — the identity
 * family is falcon512padded chain-wide; the Ed25519 SPKI form is archived).
 * noble's falcon verify is pure-JS SYNCHRONOUS — the asyncify discipline
 * holds unchanged (the cell never suspends inside the WASM module).
 * (Full doc: the asyncify note above + utils/crypto.ts verifySync.)
 */
export function verifySync(publicKey: string, message: string, signature: string): boolean {
  try {
    const pubKeyBytes = decodeArtifact(publicKey, CODEC.FALCON_PUB).bytes;
    if (pubKeyBytes.length !== 897) return false;
    // Signatures travel as z(FALCON_SIG ‖ 666 B) ARTIFACTS — decodeArtifact
    // strips the codec prefix (mbDecode keeps it; a 669-byte "sig" fails the
    // fixed-width check, which is exactly the bug the C5 gate caught).
    const sigBytes = decodeArtifact(signature, CODEC.FALCON_SIG).bytes;
    const messageBytes = Buffer.from(message, 'utf-8');
    if (sigBytes.length !== 666) return false; // falcon512padded — fixed width
    return falcon512padded.verify(sigBytes, messageBytes, pubKeyBytes);
  } catch {
    return false;
  }
}
