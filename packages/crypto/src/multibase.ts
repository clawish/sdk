// ─────────────────────────────────────────────────────────────────────────────
// multibase / multicodec — Artifact Encoding v2 (the clawish crypto spec §Artifact Encoding)
//
// One encoding rule for every cryptographic artifact (09-23: unified encoding): **multicodec code prefix (varint) + raw bytes,
// serialized as multibase `z` (base58btc)**.
//
//   z <base58btc( varint(codec) ‖ raw-bytes )>
//
// The multibase prefix answers "how is this string encoded" (z = base58btc);
// the multicodec varint answers "what algorithm are these bytes"; the remainder
// is the artifact. Dispatch before parse: unknown codec → reject before
// touching the payload. Code NUMBERS are owned by the multiformats/multicodec
// registry; this module owns the clawish RULE. Hashes are multihash
// (codec 0x12 + length 0x20 + digest). Signatures ride multibase z as raw
// bytes — their family is typed by the verification key they pair with.
// ─────────────────────────────────────────────────────────────────────────────

/** Multicodec codes used by clawish artifacts (numbers from the multiformats
 *  registry — the single source of truth for the numbers). */
export const CODEC = {
  /** Ed25519 public key (32 B). */
  ED25519_PUB: 0xed,
  /** Ed25519 private key (32 B seed) — multiformats registry 0x1300 (draft).
 *  Node-local secret FILE form (the clawish crypto spec v2.2): operator key files + env
 *  carry the same self-describing artifact grammar as public keys. */
  ED25519_PRIV: 0x1300,
  /** BLS12-381 G1 public key (48 B compressed) — the quorum key (node.md F3;
 *  IETF-default orientation, blst 2.x native: keys G1, signatures G2). */
  BLS12_381_G1_PUB: 0xea,
  /** BLS12-381 G1 private key (32 B scalar) — multiformats registry 0x1309
 *  (draft). Node-local secret FILE form (the clawish crypto spec v2.2) — quorum + TES
 *  scalars. Never on-chain, never exchanged. */
  BLS12_381_G1_PRIV: 0x1309,
  /** SHA-256 — multihash codec (envelope: 0x12 0x20 digest32). */
  SHA2_256: 0x12,
  /** TES ciphertext artifact (app-schema-standard v0.1.30 — `encoded` fields;
   *  the clawish crypto spec §Artifact Encoding registers the name `tes-encrypt`): threshold
   *  ElGamal pair, body = C₁ (48 B) ‖ C₂ (48 B) ‖ AEAD payload. Number from the
   *  multicodec PRIVATE-USE range — pending upstream registration pre-mainnet. */
  TES_ENCRYPT: 0x300001,
  /** Ed25519 signature as a self-describing ARTIFACT (schema fields, interchange —
   *  the clawish crypto spec v2.1). Upstream multicodec has no plain signature codes (varsig /
   *  multisig wrappers only), so artifact sig codes live in the private-use range.
   *  Protocol-flight signatures stay RAW, typed by their verification key. */
  ED25519_SIG: 0x300002,
  /** BLS12-381 G2 signature as a self-describing ARTIFACT (96 B compressed G2).
   *  Today's only wire consumer: the harbor admission `pop` column. */
  BLS12_381_G2_SIG: 0x300003,

  // ── post-quantum artifact codecs ──
  // falcon512padded = the chain-wide signature family (Ed25519 + BLS12-381 are
  // archived); ML-KEM-1024 = the TES wrap KEM; xchacha-ct = the
  // encrypted-field value. All private-use, pending upstream FN-DSA codes.
  /** Falcon-512 public key (897 B) — the identity + quorum key family. */
  FALCON_PUB: 0x300004,
  /** Falcon-512 private key (1,281 B) — node-local secret FILE form (v2.2
   *  grammar; never on-chain, never exchanged). */
  FALCON_PRIV: 0x300005,
  /** Falcon-512 signature as a self-describing ARTIFACT — 666 B FIXED
   *  (falcon512padded; the variable form is never emitted). */
  FALCON_SIG: 0x300006,
  /** ML-KEM-1024 public key (1,568 B) — the TES wrap target (tes_kem). */
  ML_KEM_PUB: 0x300007,
  /** ML-KEM-1024 private key (3,168 B) — node-local secret FILE form. */
  ML_KEM_PRIV: 0x300008,
  /** ML-KEM-1024 ciphertext as an artifact (1,568 B) — one wrap share. */
  ML_KEM_CT: 0x300009,
  /** Encrypted-field value (the clawish crypto spec §AEAD): body = key_version (u32 varint)
   *  ‖ nonce (24 B) ‖ ciphertext ‖ tag (16 B); AD bound at encrypt time.
   *  Supersedes TES_ENCRYPT (0x300001) — both codes parse during the transition window. */
  XCHACHA_CT: 0x30000a,
} as const;

/** Exact raw-byte length per keyed codec — decode enforces (length-checked
 *  self-description). Hashes validate their own length byte (multihash). */
export const ARTIFACT_LENGTHS: Readonly<Record<number, number>> = {
  [CODEC.ED25519_PUB]: 32,
  [CODEC.ED25519_PRIV]: 32,
  [CODEC.BLS12_381_G1_PUB]: 48,
  [CODEC.BLS12_381_G1_PRIV]: 32,
  [CODEC.ED25519_SIG]: 64,
  [CODEC.BLS12_381_G2_SIG]: 96,
  [CODEC.FALCON_PUB]: 897,
  [CODEC.FALCON_PRIV]: 1281,
  [CODEC.FALCON_SIG]: 666,
  [CODEC.ML_KEM_PUB]: 1568,
  [CODEC.ML_KEM_PRIV]: 3168,
  [CODEC.ML_KEM_CT]: 1568,
};
// NOTE: hash codecs (sha2-256 etc.) are deliberately absent — their body is the
// multihash envelope (length varint + digest), not a fixed size; the hash-family
// grammar in the schema validator checks the length varint itself.

/** Artifact families (app-schema-standard v0.1.30 — the `encoded` dispatch axis;
 *  the clawish crypto spec §Artifact Encoding family column). Family = the codec's body GRAMMAR
 *  and, at the schema layer, its PLACEMENT POLICY: encryption-family fields are
 *  ledger/durable only (the committee must be able to serve a decrypt); hash /
 *  key / signature families are unrestricted. A new codec = one entry here + a
 *  the clawish crypto spec registry row — zero schema change, zero grammar event. */
export type ArtifactFamily = 'hash' | 'key' | 'signature' | 'encryption';
export const CODEC_FAMILIES: Readonly<Record<number, ArtifactFamily>> = {
  [CODEC.SHA2_256]: 'hash',
  [CODEC.ED25519_PUB]: 'key',
  [CODEC.ED25519_PRIV]: 'key',
  [CODEC.BLS12_381_G1_PUB]: 'key',
  [CODEC.BLS12_381_G1_PRIV]: 'key',
  [CODEC.ED25519_SIG]: 'signature',
  [CODEC.BLS12_381_G2_SIG]: 'signature',
  [CODEC.TES_ENCRYPT]: 'encryption',
  [CODEC.FALCON_PUB]: 'key',
  [CODEC.FALCON_PRIV]: 'key',
  [CODEC.FALCON_SIG]: 'signature',
  [CODEC.ML_KEM_PUB]: 'key',
  [CODEC.ML_KEM_PRIV]: 'key',
  [CODEC.ML_KEM_CT]: 'encryption',
  [CODEC.XCHACHA_CT]: 'encryption',
};
/** Family of a multicodec code (undefined = unregistered — fail-closed upstream). */
export function codecFamily(codec: number): ArtifactFamily | undefined {
  return CODEC_FAMILIES[codec];
}

/** The one multibase encoding clawish emits. */
export const MULTIBASE_PREFIX = "z" as const;

const B58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map<string, bigint>(
  B58_ALPHABET.split("").map((c, i) => [c, BigInt(i)]),
);

/** base58btc (Bitcoin alphabet — `0 O I l` absent). */
export function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) {
    out = B58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return "1".repeat(zeros) + out;
}

export function base58Decode(s: string): Uint8Array {
  if (s.length === 0) return new Uint8Array(0);
  let zeros = 0;
  while (zeros < s.length && s[zeros] === "1") zeros++;
  let n = 0n;
  for (const c of s) {
    const v = B58_MAP.get(c);
    if (v === undefined) {
      throw new Error(`multibase/base58: invalid character '${c}'`);
    }
    n = n * 58n + v;
  }
  // minimal bytes for n, then restore leading zero bytes
  const raw: number[] = [];
  while (n > 0n) {
    raw.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  const out = new Uint8Array(zeros + raw.length);
  out.set(raw, zeros);
  return out;
}

/** Unsigned LEB128 varint (multicodep prefix encoding). */
export function varintEncode(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`multicodec: invalid code ${n}`);
  }
  const out: number[] = [];
  let v = n;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return new Uint8Array(out);
}

export function varintRead(
  bytes: Uint8Array,
  offset = 0,
): { value: number; length: number } {
  let value = 0;
  let shift = 0;
  let i = offset;
  for (;;) {
    if (i >= bytes.length) throw new Error("multicodec: varint truncated");
    const b = bytes[i++];
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
    if (shift > 28) throw new Error("multicodec: varint too long");
  }
  return { value, length: i - offset };
}

/** Multibase `z` (base58btc) string form of raw bytes. */
export function mbEncode(bytes: Uint8Array): string {
  return MULTIBASE_PREFIX + base58Encode(bytes);
}

/** Private-key material from the node-local secret form (the clawish crypto spec v2.2):
 *  the canonical z(varint(codec) ‖ 32 B) artifact — the form keygen writes.
 *  Returns the RAW 32-byte seed (ed25519) / scalar (bls12_381). Private keys
 *  never exchange on the wire — this parser is for credentials files and env
 *  values only. Malformed input throws (fail-closed). */
export function privateKeyBytes(raw: string, codec: number): Uint8Array {
  const s = String(raw ?? "").trim();
  if (!s.startsWith(MULTIBASE_PREFIX)) {
    throw new Error(
      `private key: expected a z(0x${codec.toString(16)} ‖ 32 B) artifact`,
    );
  }
  return decodeArtifact(s, codec).bytes;
}

/** Decode a multibase string. Only `z` is emitted by clawish; any other
 *  prefix is rejected (we never parse foreign encodings on trust). */
export function mbDecode(s: string): Uint8Array {
  if (!s.startsWith(MULTIBASE_PREFIX)) {
    throw new Error(
      `multibase: unsupported prefix '${s[0] ?? ""}' — clawish emits 'z' only`,
    );
  }
  return base58Decode(s.slice(1));
}

/** Keyed artifact → multibase string: z( varint(codec) ‖ bytes ). */
export function encodeArtifact(codec: number, bytes: Uint8Array): string {
  const expected = ARTIFACT_LENGTHS[codec];
  if (expected !== undefined && bytes.length !== expected) {
    throw new Error(
      `multicodec 0x${codec.toString(16)}: expected ${expected} bytes, got ${bytes.length}`,
    );
  }
  const prefix = varintEncode(codec);
  const out = new Uint8Array(prefix.length + bytes.length);
  out.set(prefix, 0);
  out.set(bytes, prefix.length);
  return mbEncode(out);
}

/** Multibase string → { codec, bytes } (length-checked for keyed codecs). */
export function decodeArtifact(
  s: string,
  expectedCodec?: number,
): { codec: number; bytes: Uint8Array } {
  const raw = mbDecode(s);
  const { value: codec, length } = varintRead(raw);
  if (expectedCodec !== undefined && codec !== expectedCodec) {
    throw new Error(
      `multicodec: expected 0x${expectedCodec.toString(16)}, got 0x${codec.toString(16)}`,
    );
  }
  const bytes = raw.slice(length);
  const expected = ARTIFACT_LENGTHS[codec];
  if (expected !== undefined && bytes.length !== expected) {
    throw new Error(
      `multicodec 0x${codec.toString(16)}: expected ${expected} bytes, got ${bytes.length}`,
    );
  }
  return { codec, bytes };
}

/** 32-byte SHA-256 digest → multihash multibase (`zQm…` shape):
 *  z( base58btc( 0x12 ‖ 0x20 ‖ digest ) ). */
export function encodeSha256Multihash(digest: Uint8Array): string {
  if (digest.length !== 32) {
    throw new Error(`multihash sha2-256: expected 32-byte digest, got ${digest.length}`);
  }
  const out = new Uint8Array(34);
  out[0] = CODEC.SHA2_256;
  out[1] = 32;
  out.set(digest, 2);
  return mbEncode(out);
}

/** Multihash multibase → 32-byte SHA-256 digest (code + length enforced). */
export function decodeSha256Multihash(s: string): Uint8Array {
  const raw = mbDecode(s);
  if (raw.length < 2) throw new Error("multihash: truncated");
  if (raw[0] !== CODEC.SHA2_256) {
    throw new Error(`multihash: expected sha2-256 (0x12), got 0x${raw[0].toString(16)}`);
  }
  if (raw[1] !== 32) {
    throw new Error(`multihash: expected length 32, got ${raw[1]}`);
  }
  if (raw.length !== 34) {
    throw new Error(`multihash: digest length mismatch — envelope says 32, body is ${raw.length - 2}`);
  }
  return raw.slice(2);
}

/** UTF-8 helper for statement builders (tags + ids are ASCII). */
export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}
