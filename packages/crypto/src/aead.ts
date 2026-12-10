// ─────────────────────────────────────────────────────────────────────────────
// XChaCha20-Poly1305 — the field-plane AEAD (the clawish crypto spec; xchacha).
//
// One primitive encrypts every protected field: confidentiality + authenticity
// (16 B tag) + associated-data binding in one pass. Why XChaCha over AES-GCM:
// the 24 B RANDOM nonce is stateless — no counter to persist, and DSC is a
// crash-restore machine (a restored node rolling a counted nonce back under
// the same key = GCM nonce reuse = keystream cancel + auth-key leak). Random
// 192-bit nonces make reuse a ~2⁻⁹⁶ event. GCM is deliberately NOT registered
// as a fallback — the codec registry is the upgrade path.
//
// Field value grammar (the `xchacha-ct` artifact body, the clawish crypto spec §Artifact
// Encoding — codec 0x30000a, VARIABLE length — no fixed-length registry row):
//
//   body = varint_u32(key_version) ‖ nonce (24 B) ‖ ciphertext ‖ tag (16 B)
//
// Associated data = (namespace, collection, key, key_version) — bound at
// encrypt time; a stolen value transplanted into another row/epoch fails
// authentication (ciphertext transplant closed). Overhead ≈ 40 B/field flat.
// ─────────────────────────────────────────────────────────────────────────────

import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { varintEncode, varintRead, mbEncode, mbDecode, MULTIBASE_PREFIX, CODEC } from "./multibase.js";

export const AEAD_NONCE_LENGTH = 24;
export const AEAD_TAG_LENGTH = 16;
export const AEAD_KEY_LENGTH = 32;

/** Compose the AD bytes for a field location (canonical order — the exact
 *  bytes must match on both sides; key_version binds the epoch). */
export function aeadAd(
  namespace: string,
  collection: string,
  key: string,
  keyVersion: number,
): Uint8Array {
  const enc = new TextEncoder();
  const ns = enc.encode(namespace);
  const col = enc.encode(collection);
  const k = enc.encode(key);
  const kv = varintEncode(keyVersion);
  const out = new Uint8Array(ns.length + 1 + col.length + 1 + k.length + 1 + kv.length);
  let o = 0;
  out.set(ns, o); o += ns.length; out[o++] = 0x00; // NUL separators — unambiguous
  out.set(col, o); o += col.length; out[o++] = 0x00;
  out.set(k, o); o += k.length; out[o++] = 0x00;
  out.set(kv, o);
  return out;
}

/** Encrypt a field → the `xchacha-ct` BODY bytes
 *  (varint(kv) ‖ nonce ‖ ct ‖ tag). Fresh 24 B random nonce per call. */
export function encryptField(
  contentKey: Uint8Array,
  keyVersion: number,
  ad: Uint8Array,
  plaintext: Uint8Array,
  randomness?: (n: number) => Uint8Array,
): Uint8Array {
  if (contentKey.length !== AEAD_KEY_LENGTH) {
    throw new Error(`aead encrypt: key must be ${AEAD_KEY_LENGTH} bytes, got ${contentKey.length}`);
  }
  if (!Number.isInteger(keyVersion) || keyVersion < 0) {
    throw new Error(`aead encrypt: key_version must be a non-negative integer, got ${keyVersion}`);
  }
  const nonce = (randomness ?? ((n: number) => randomBytes(n)))(AEAD_NONCE_LENGTH);
  const ct = xchacha20poly1305(contentKey, nonce, ad).encrypt(plaintext);
  const kv = varintEncode(keyVersion);
  const out = new Uint8Array(kv.length + nonce.length + ct.length);
  out.set(kv, 0);
  out.set(nonce, kv.length);
  out.set(ct, kv.length + nonce.length);
  return out;
}

/** Decrypt a field body → plaintext. Tampered bytes / wrong AD / wrong key
 *  all fail authentication (throws — the door owns the error path). */
export function decryptField(
  contentKey: Uint8Array,
  ad: Uint8Array,
  body: Uint8Array,
): { keyVersion: number; plaintext: Uint8Array } {
  const { value: keyVersion, length } = varintRead(body);
  if (!Number.isInteger(keyVersion) || keyVersion < 0) {
    throw new Error(`aead decrypt: malformed key_version varint`);
  }
  const nonce = body.slice(length, length + AEAD_NONCE_LENGTH);
  if (nonce.length !== AEAD_NONCE_LENGTH) {
    throw new Error("aead decrypt: body too short for nonce");
  }
  const ct = body.slice(length + AEAD_NONCE_LENGTH);
  if (ct.length <= AEAD_TAG_LENGTH) {
    throw new Error("aead decrypt: body too short for ciphertext+tag");
  }
  const plaintext = xchacha20poly1305(contentKey, nonce, ad).decrypt(ct);
  return { keyVersion, plaintext };
}

// ── z-artifact wrapper (carried as a self-describing value — schema fields) ──

/** Body bytes → z(XCHACHA_CT ‖ body) — the stored field value form. */
export function encodeXchachaCt(body: Uint8Array): string {
  const prefix = varintEncode(CODEC.XCHACHA_CT);
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix, 0);
  out.set(body, prefix.length);
  return mbEncode(out);
}

/** z(XCHACHA_CT ‖ body) → body bytes (fail-closed on codec; length variable
 *  by design — the body carries its own key_version/nonce/ct/tag framing). */
export function decodeXchachaCt(raw: string): Uint8Array {
  const s = String(raw ?? "").trim();
  if (!s.startsWith(MULTIBASE_PREFIX)) {
    throw new Error("xchacha-ct: expected a z(0x30000a ‖ …) artifact");
  }
  const bytes = mbDecode(s);
  const { value: codec, length } = varintRead(bytes);
  if (codec !== CODEC.XCHACHA_CT) {
    throw new Error(`xchacha-ct: expected codec 0x${CODEC.XCHACHA_CT.toString(16)}, got 0x${codec.toString(16)}`);
  }
  return bytes.slice(length);
}
