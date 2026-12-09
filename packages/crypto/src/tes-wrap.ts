// ─────────────────────────────────────────────────────────────────────────────
// TES wrap records — the key-material plane (tes.md §3.1, 12-06 PQC wire
// stack). ONE implementation, TWO producers (the byte-compat rule):
//   • the genesis bootstrap (Birth v2 §5 — the operator provisions their own
//     contact, solo k=1/t=1 self-wrap)
//   • the runtime encryptor (apps sealing fields via @clawish/vm)
// and ONE consumer: the TES door (C4 — t members unwrap shares, the requester
// reconstructs in memory).
//
// Shape (tes.md §3.1):
//   wrap record = {
//     row_ref: {namespace, collection, key}   // the encrypted data row
//     key_version                              // the epoch the key was minted under
//     threshold                                // t for this wrap
//     share_count                              // k members wrapped
//     wraps[]:   {slot, ct: z(ML_KEM_CT), share_ct: hex, salt: hex}
//                — the Shamir share, ML-KEM-1024-wrapped to the member's
//                tes_kem pubkey, then XChaCha-bound (AD = the row location;
//                share_ct = the full AEAD body, self-framing)
//     commitments[]: {slot, digest}            // H(share ‖ salt) — the VSS set
//     key_commitment                           // H(content_key) — the invariant anchor
//     encryptor_signature                      // z(falcon-sig) — attribution
//   }
//
// Invariants (tes.md):
//   • the content key is never STORED unwrapped and never TRANSMITTED
//     unwrapped — split at encryption, wrapped per member, zeroized locally
//   • one content key per (row_ref, key_version); re-encrypt = new
//     key_version + new wrap record (owner-local rotation)
//   • commitments make a garbage unwrap PROVABLY malicious (blamable)
//
// This module is CRYPTO only — it never touches the DB. Persistence (which
// collection holds the record) belongs to the write path (C4/C6).
// ─────────────────────────────────────────────────────────────────────────────

import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils.js";
import {
  falconSignBytes,
  falconSecretFromZ,
  falconSignatureToZ,
} from "./falcon.js";
import {
  mlkemEncapsulate,
  mlkemDecapsulate,
  mlkemCtToZ,
  mlkemCtFromZ,
  ML_KEM_PUBLIC_KEY_LENGTH,
} from "./mlkem.js";
import {
  shamirCanonicalSecret,
  shamirSplit,
  shamirCombine,
} from "./shamir.js";
import {
  aeadAd,
  encryptField,
  decryptField,
  AEAD_KEY_LENGTH,
} from "./aead.js";
import { utf8, decodeArtifact } from "./multibase.js";

/** Domain prefix for the wrap record's attribution signature — a NON-STATEMENT
 *  domain string (payload-flight class, like TES_PIECE_TAG): the record is a
 *  plain signed record, not a registry statement. */
export const TES_WRAP_DOMAIN = "clawish-tes-wrap-v1";
/** HKDF info for the per-wrap share-encryption key. */
export const TES_WRAP_INFO = "clawish-tes-wrap-share-hkdf-v1";
/** Content-key length (32 B — the XChaCha key). */
export const TES_CONTENT_KEY_LENGTH = 32;

export interface WrapRowRef {
  namespace: string;
  collection: string;
  key: string;
}

export interface WrapEntry {
  slot: number;
  /** z(ML_KEM_CT ‖ 1,568 B) — the KEM ciphertext for this member */
  ct: string;
  /** hex — the FULL AEAD body: varint(key_version) ‖ nonce (24 B) ‖
   *  ciphertext ‖ tag (16 B) — one self-framing blob (the committed spec
   *  shape: wraps[] = { slot, ml_kem_ct, aead_ct }; no separate nonce field
   *  to mis-split on multi-byte varints). */
  share_ct: string;
  /** hex — the commitment salt (16 B, public) */
  salt: string;
}

export interface WrapCommitment {
  slot: number;
  /** hex(32) — H(share ‖ salt) */
  digest: string;
}

export interface WrapRecord {
  row_ref: WrapRowRef;
  key_version: number;
  threshold: number;
  share_count: number;
  wraps: WrapEntry[];
  commitments: WrapCommitment[];
  /** hex(32) — H(content key) */
  key_commitment: string;
  /** z(falcon-sig) — the encryptor's attribution signature */
  encryptor_signature: string;
}

const hex = bytesToHex;
const unhex = (h: string): Uint8Array => hexToBytes(h);

/** The wrap record's signed bytes (attribution statement — positional, no
 *  field names): DOMAIN ‖ utf8(ns) ‖ 0 ‖ utf8(collection) ‖ 0 ‖ utf8(key) ‖ 0 ‖
 *  utf8(key_version) ‖ utf8(threshold) ‖ utf8(share_count) ‖ hex(key_commitment). */
export function wrapStatementBytes(r: Omit<WrapRecord, "encryptor_signature">): Uint8Array {
  const enc = new TextEncoder();
  const parts: Uint8Array[] = [
    utf8(TES_WRAP_DOMAIN),
    enc.encode(r.row_ref.namespace), new Uint8Array([0]),
    enc.encode(r.row_ref.collection), new Uint8Array([0]),
    enc.encode(r.row_ref.key), new Uint8Array([0]),
    enc.encode(String(r.key_version)), new Uint8Array([0]),
    enc.encode(String(r.threshold)), new Uint8Array([0]),
    enc.encode(String(r.share_count)), new Uint8Array([0]),
    enc.encode(r.key_commitment),
  ];
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export interface WrapMember {
  slot: number;
  /** z(falcon-pub)? NO — z(ml-kem-pub): the member's tes_kem public key */
  tesKemPkZ: string;
}

/** Build a wrap record for one content key (tes.md §3.1). Splits the key
 *  t-of-k, ML-KEM-wraps each share, hash-commits each piece, signs. The
 *  content key exists ONLY as an argument here — the caller zeroizes it after
 *  use; this module never retains it. */
export function buildWrapRecord(
  contentKey: Uint8Array,
  keyVersion: number,
  rowRef: WrapRowRef,
  members: WrapMember[],
  threshold: number,
  encryptorSecretZ: string,
): WrapRecord {
  if (contentKey.length !== TES_CONTENT_KEY_LENGTH) {
    throw new Error(`tes-wrap: content key must be ${TES_CONTENT_KEY_LENGTH} bytes, got ${contentKey.length}`);
  }
  if (!Number.isInteger(keyVersion) || keyVersion < 0) {
    throw new Error(`tes-wrap: key_version must be a non-negative integer, got ${keyVersion}`);
  }
  if (!Array.isArray(members) || members.length < 1) {
    throw new Error("tes-wrap: at least one member required");
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > members.length) {
    throw new Error(`tes-wrap: threshold must be in [1, ${members.length}], got ${threshold}`);
  }
  const slots = members.map((m) => m.slot);
  if (new Set(slots).size !== slots.length) {
    throw new Error("tes-wrap: duplicate member slots");
  }
  const canonical = shamirCanonicalSecret(contentKey);
  const shares = shamirSplit(canonical, threshold, members.length);

  const wraps: WrapEntry[] = [];
  const commitments: WrapCommitment[] = [];
  const ad = aeadAd(rowRef.namespace, rowRef.collection, rowRef.key, keyVersion);
  for (let i = 0; i < members.length; i++) {
    const member = members[i]!;
    const share = shares.find((s) => s.x === member.slot + 1);
    if (!share) {
      throw new Error(`tes-wrap: no share index for slot ${member.slot} (share index = slot + 1)`);
    }
    const pkBytes = decodeArtifact(member.tesKemPkZ).bytes; // codec-checked below
    if (pkBytes.length !== ML_KEM_PUBLIC_KEY_LENGTH) {
      throw new Error(`tes-wrap: member ${member.slot} pk is not an ML-KEM key (${pkBytes.length} B)`);
    }
    const { cipherText, sharedSecret } = mlkemEncapsulate(pkBytes);
    // share-encryption key: HKDF(ss, salt = the KEM ct, info = TES_WRAP_INFO)
    // noble hkdf (RFC 5869, SHA-256) — byte-identical to node:crypto hkdfSync
    // (equivalence PoC'd 12-09 during the @clawish/crypto extraction).
    const shareKey = hkdf(sha256, sharedSecret, cipherText, utf8(TES_WRAP_INFO), AEAD_KEY_LENGTH);
    const salt = randomBytes(16);
    // The FULL AEAD body ships as one self-framing blob — decryptField parses
    // the varint on the way back (no byte-offset assumptions; a ≥128
    // key_version's 2-byte varint would break any fixed split).
    const body = encryptField(shareKey, keyVersion, ad, share.y, (n) => randomBytes(n));
    wraps.push({
      slot: member.slot,
      ct: mlkemCtToZ(cipherText),
      share_ct: hex(body),
      salt: hex(salt),
    });
    commitments.push({ slot: member.slot, digest: hex(sha256(new Uint8Array([...share.y, ...salt]))) });
  }

  const keyCommitment = hex(sha256(canonical));
  const unsigned = { row_ref: rowRef, key_version: keyVersion, threshold, share_count: members.length, wraps, commitments, key_commitment: keyCommitment };
  const encryptor_signature = falconSignatureToZ(
    falconSignBytes(falconSecretFromZ(encryptorSecretZ), wrapStatementBytes(unsigned)),
  );
  return { ...unsigned, encryptor_signature };
}

/** Structural gate (receive checks / the door — shape-only, content-blind):
 *  field presence + slot coherence + threshold bounds. Throws on any
 *  malformed form. */
export function verifyWrapRecordShape(r: WrapRecord): void {
  if (!r.row_ref?.namespace || !r.row_ref?.collection || !r.row_ref?.key) {
    throw new Error("tes-wrap: row_ref requires (namespace, collection, key)");
  }
  if (!Number.isInteger(r.key_version) || r.key_version < 0) throw new Error("tes-wrap: bad key_version");
  if (!Number.isInteger(r.threshold) || r.threshold < 1) throw new Error("tes-wrap: bad threshold");
  if (!Array.isArray(r.wraps) || r.wraps.length < 1) throw new Error("tes-wrap: no wraps");
  if (!Array.isArray(r.commitments) || r.commitments.length !== r.wraps.length) {
    throw new Error("tes-wrap: commitments must be per-wrap");
  }
  if (r.share_count !== r.wraps.length) throw new Error("tes-wrap: share_count ≠ wraps");
  if (r.threshold > r.share_count) throw new Error("tes-wrap: threshold > share_count");
  const wrapSlots = new Set(r.wraps.map((w) => w.slot));
  if (wrapSlots.size !== r.wraps.length) throw new Error("tes-wrap: duplicate wrap slots");
  for (const c of r.commitments) {
    if (!wrapSlots.has(c.slot)) throw new Error(`tes-wrap: commitment for unknown slot ${c.slot}`);
    if (!/^[0-9a-f]{64}$/.test(c.digest)) throw new Error("tes-wrap: bad commitment digest");
  }
  if (!/^[0-9a-f]{64}$/.test(r.key_commitment)) throw new Error("tes-wrap: bad key_commitment");
  if (!r.encryptor_signature || typeof r.encryptor_signature !== "string") {
    throw new Error("tes-wrap: missing encryptor_signature");
  }
}

/** Member-side unwrap (the door's serve step): decapsulate the member's own
 *  KEM ct, open the share, VERIFY the commitment (a garbage unwrap is
 *  provably malicious — blamable). Throws on any failure. */
export function unwrapShare(
  r: WrapRecord,
  slot: number,
  tesKemSecret: Uint8Array,
): Uint8Array {
  verifyWrapRecordShape(r);
  const w = r.wraps.find((x) => x.slot === slot);
  if (!w) throw new Error(`tes-wrap: no wrap for slot ${slot}`);
  const commitment = r.commitments.find((c) => c.slot === slot)!;
  const ctBytes = mlkemCtFromZ(w.ct);
  const ss = mlkemDecapsulate(ctBytes, tesKemSecret);
  const shareKey = hkdf(sha256, ss, ctBytes, utf8(TES_WRAP_INFO), AEAD_KEY_LENGTH);
  const ad = aeadAd(r.row_ref.namespace, r.row_ref.collection, r.row_ref.key, r.key_version);
  // The stored body IS the full encryptField framing — decryptField parses
  // the varint key_version on the way back (symmetric with buildWrapRecord).
  // COHERENCE: the body's embedded marker must match the record's
  // key_version — a mutated varint would otherwise decrypt silently (the
  // pointer discipline: the marker is the only in-body epoch binding).
  const parsed = decryptField(shareKey, ad, unhex(w.share_ct));
  if (parsed.keyVersion !== r.key_version) {
    throw new Error(`tes-wrap: wrap ${slot} key_version incoherent (body ${parsed.keyVersion} ≠ record ${r.key_version}) — tampered`);
  }
  const share = parsed.plaintext;
  const digest = hex(sha256(new Uint8Array([...share, ...unhex(w.salt)])));
  if (digest !== commitment.digest) {
    throw new Error(`tes-wrap: commitment MISMATCH for slot ${slot} — the served contribution is provably wrong (blamable)`);
  }
  return share;
}

/** Requester-side reconstruct (t contributions → the content key, in memory).
 *  Belt check: H(K) must equal the record's key_commitment. Zeroize is the
 *  caller's job (this module never retains). */
export function reconstructKey(r: WrapRecord, contributions: Array<{ slot: number; share: Uint8Array }>): Uint8Array {
  verifyWrapRecordShape(r);
  if (contributions.length < r.threshold) {
    throw new Error(`tes-wrap: reconstruct needs ${r.threshold} contributions, got ${contributions.length}`);
  }
  const seen = new Set(contributions.map((c) => c.slot));
  if (seen.size !== contributions.length) throw new Error("tes-wrap: duplicate contribution slots");
  const K = shamirCombine(contributions.map((c) => ({ x: c.slot + 1, y: c.share })));
  if (hex(sha256(K)) !== r.key_commitment) {
    throw new Error("tes-wrap: reconstructed key fails the key_commitment check");
  }
  return K;
}
