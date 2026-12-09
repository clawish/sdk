/**
 * App Schema Standard — the single, declarative source of truth for the app
 * data schema language protocol (data-model §8).
 *
 * This module IS the standard: the whitelists (field types, residence flags,
 * `items`, field keys, per-type allowed keys), the L1/L2/L3 size limits
 * (casing/shell/field, with the durable 64 KB casing distinct from the 8 KB
 * ledger casing), and the per-type rules (size bound, byte cost, ceiling) all
 * live here, declared as one versioned object. Validation (`validateAppSchema` / `validateEntryData` in
 * `definition.ts`) reads against this standard — it holds no rules of its own.
 *
 * The standard is versioned by `APP_SCHEMA_VERSION` (consensus-relevant,
 * integer, distinct from `CONSENSUS_VERSION` — the consensus layer — and from
 * the node's own DB schema, tracked by schema-migration.md). A future model
 * bump edits THIS structure on a new version.
 *
 * See data-model §8.3 (whitelists + per-type convention), §8.4 (size model).
 */
import {
  APP_SCHEMA_VERSION,
  APP_SCHEMA_SUPPORTED_FROM,
  appSchemaVersionSupported,
  ENTRY_MAX_SIZE,
} from './constants.js';

// ---------------------------------------------------------------------------
// Protocol versioning
// ---------------------------------------------------------------------------

/** The version of this app schema language standard (consensus-relevant). */
export const SCHEMA_STANDARD_VERSION: number = APP_SCHEMA_VERSION;

/** Lowest schema standard version this node still supports at runtime. */
export const SCHEMA_STANDARD_SUPPORTED_FROM: number = APP_SCHEMA_SUPPORTED_FROM;

// ---------------------------------------------------------------------------
// Vocabulary (the whitelists)
// ---------------------------------------------------------------------------

/** Supported field value types (extensible whitelist — extend = model bump). */
export type FieldType = 'string' | 'int' | 'float' | 'bool' | 'json' | 'ulid' | 'encoded';

/** Cross-store residence: `durable` is the projection flag (§8.1), legal on
 *  ledger-group fields ONLY. A durable field is either projected from a ledger
 *  entry carrying `"durable": true`, or standalone durable-only (never logged).
 *  There is no `ledger` flag — the single origin is the ledger itself. */
export type ResidenceFlag = 'durable';
/** Constraint flags (SPEC v0.1.28 — unified table model):
 *  - `primary`: exactly ONE field per collection (mandatory); the row's slot id
 *    MUST equal this field's value (node cross-check at the write gate, re-validated
 *    on replay). Implies required + unique — never declare those on it. string|ulid only.
 *  - `required`: the field must be present in every row write (NOT NULL analogue).
 *  - `unique`: the node maintains a derived (namespace,collection,field,value)→row_id
 *    map — a uniqueness constraint enforced in ILC apply order, AND the index read
 *    through by existingQuery { collection, by, value }. Scalar types only. */
export type ConstraintFlag = 'primary' | 'required' | 'unique';
export type FieldSchemaFlags = {
  readonly durable?: true;
  readonly primary?: true;
  readonly required?: true;
  readonly unique?: true;
};

/** The four store families a field may live in (data-model §8). */
export type StoreKind = 'ledger' | 'durable' | 'session' | '__local_state';

/** All permitted field-type values. Anything else is a hard reject. */
export const FIELD_TYPES: readonly FieldType[] = [
  'string', 'int', 'float', 'bool', 'json', 'ulid', 'encoded',
];

/** The one self-describing artifact type (v0.1.30 — app-schema-standard.md §`encoded`).
 *  A value is multibase `z` + multicodec varint + family body; the codec's FAMILY
 *  (crypto.md §Artifact Encoding — key / signature / hash / encryption) drives both
 *  the per-value grammar (validateField) and the placement policy (typeRule.stores
 *  below applies to the encryption family). Three-layer law: type = artifact class,
 *  field name = usage, codec = format. No codec parameter on any type. */
export const ARTIFACT_TYPE: FieldType = 'encoded';

/** The registered encryption-family codec at this model version: XChaCha20-
 *  Poly1305 field ciphertext (tes.md §3, 12-06 PQC — `xchacha-ct`, codec
 *  0x30000a; the threshold-ElGamal `tes-encrypt` 0x300001 is retired at the
 *  re-genesis). A row value under a different code is valid AS an artifact
 *  but has NO committee decrypt path (tes.md §6 door step 2: refuse before
 *  grant checks — access for other codes is key possession, off-chain).
 *  Wire identity: multicodec code, private-use range, registered in crypto.md. */
export const TES_ENCRYPT_CODEC_NAME = 'xchacha-ct';
/** Minimum artifact byte size for an encryption-family value: codec varint(1)
 *  + key_version varint(≥1) + nonce(24) + AEAD tag(16) = 42 B floor (a
 *  non-empty plaintext adds its own bytes; the content key NEVER ships —
 *  it lives Shamir-split + ML-KEM-wrapped in the co-located wrap record,
 *  tes.md §3.1 — the pointer discipline: the field stores only key_version). */
export const ENCRYPTED_MIN_BYTES = 42;

/** All permitted residence-flag keys — each allowed on ONE group only (§8.1):
 *  'ledger'  → durable-group fields (also keeps a ledger audit trail via the split)
 *  'durable' → ledger-group fields (also folds into durable under event-commit) */
/** Only permitted residence flag — `durable`: a projection flag on
 *  ledger-group fields (also reflects into the durable latest-state view).
 *  The `ledger` flag is removed: the ledger is the single origin. */
export const RESIDENCE_FLAGS: readonly ResidenceFlag[] = ['durable'];
/** A residence flag must be EXACTLY true when present (false is a reject — omit instead). */
export function isValidResidenceFlag(v: unknown): boolean {
  return v === true;
}
/** Which group a residence flag may appear on. */
export function flagHomeGroup(flag: ResidenceFlag): StoreKind {
  return 'ledger'; // 'durable' is a projection flag on ledger-group fields only
}

/** All permitted constraint flags (v0.1.28). */
export const CONSTRAINT_FLAGS: readonly ConstraintFlag[] = ['primary', 'required', 'unique'];
/** A constraint flag must be EXACTLY true when present (false is a reject — omit instead). */
export function isValidConstraintFlag(v: unknown): boolean {
  return v === true;
}
/** Field types eligible to be a collection's primary key (slot coordinate).
 *  `encoded` joins (v0.1.30): a key-family value as row id IS content-derived
 *  addressing — the keys-table pattern (node.md 2.5.0: id = multibase pubkey =
 *  row id). Encryption-family values are excluded by family policy at the write
 *  gate (randomized ciphertext uniqueness is meaningless). */
export const PRIMARY_TYPES: readonly FieldType[] = ['string', 'ulid', 'encoded'];
/** Field types eligible for `unique` (scalar, indexable). `encoded` joins —
 *  same family carve-out as primary (write-gate enforced). */
export const UNIQUE_TYPES: readonly FieldType[] = ['string', 'int', 'float', 'ulid', 'encoded'];

/** All store groups a field may be declared under (top-level blocks). */
export const STORE_KINDS: readonly StoreKind[] = ['ledger', 'durable', 'session', '__local_state'];

/** All permitted field-spec keys (typo guard — reject unknown/typo'd keys). */
export const FIELD_KEYS: readonly string[] = [
  'type', 'durable', 'primary', 'required', 'unique', 'minLength', 'maxLength', 'min', 'max', 'enum', 'maxBytes',
];
/** The `items` nested-array grammar is REMOVED (v0.1.28): multi-record data is rows.
 *  Any schema carrying `items` is a hard reject. */
export const REMOVED_FIELD_KEYS: readonly string[] = ['items'];

// ---------------------------------------------------------------------------
// Three-level size limits (§8.4)
// ---------------------------------------------------------------------------

/** L1 casing: whole ledger/cache-app/__local_state row incl. envelope (bytes).
 *  8 KB ceiling — single source of truth in ../protocol/constants.js. */
/** Reserved for the node-owned envelope (bytes), uniform across stores. */
export const ENVELOPE_RESERVE = 2 * 1024;                     // 2048 B (2 KB)
/** L2 shell budget for ledger rows = casing − envelope. Binding record-sum cap. */
export const SHELL_MAX_SIZE = ENTRY_MAX_SIZE - ENVELOPE_RESERVE; // 6144 B (6 KB)

/** L1 casing for the durable store + durable-pending cache rows (entity snapshot). */
export const DURABLE_CASING_MAX_SIZE = 64 * 1024;            // 65536 B (64 KB)
/** L2 shell budget for durable rows = durable casing − envelope (62 KB). */
export const DURABLE_SHELL_MAX_SIZE = DURABLE_CASING_MAX_SIZE - ENVELOPE_RESERVE; // 63488 B (62 KB)

/** Worst-case UTF-8 bytes per char (string fields). */
const BYTES_PER_CHAR = 4;

/** Worst-case artifact framing overhead for self-describing artifact values
 *  (z prefix + codec varint + C₁ 48 B; the mask pk^r never ships — ECIES shape, tes.md §3.2 — base58 expansion ~1.4×; 160 stays the generous headroom) —
 *  used by the `encoded` byteCost so the L2 shell-binding check accounts
 *  for the envelope the plaintext travels in. */
export const ARTIFACT_OVERHEAD_BYTES = 160;

/** Whole-casing budget per sized type (L3 ceiling, bytes) — all = the ledger shell. */
const CONTENT_BUDGET: number = SHELL_MAX_SIZE;

// ---------------------------------------------------------------------------
// Per-type rules — the declarative heart of the standard
// ---------------------------------------------------------------------------

export interface TypeRule {
  /** Constraint keys this type may use (besides `type`/residence flags). Empty = none. */
  allowedKeys: readonly string[];
  /** Whether residence flags are permitted on this field type (typed ledger/durable fields). */
  residenceAllowed: boolean;
  /** Size bound key, if the type is sized. */
  sizeBound?: 'maxLength' | 'maxBytes';
  /** Whether the size bound is mandatory on this type. */
  sizeBoundRequired?: boolean;
  /** Worst-case byte cost of a field of this type from its declared bounds. */
  byteCost: (f: Record<string, unknown>) => number;
  /** L3 per-field ceiling (bytes); undefined for fixed-size types. */
  ceiling: (f: Record<string, unknown>) => number | undefined;
  /** Whether `min`/`max` are meaningful (numeric types). */
  numeric?: boolean;
  /** Whether `enum` is meaningful (scalars). */
  enumAllowed?: boolean;
  /** Fixed-size scalar (bool / ulid) — no bounds, no byte cost. */
  fixed?: boolean;
  /** Stores this type may be declared under (v0.1.30 — registry-driven placement).
   *  Undefined = every store. For `encoded` this is the ENCRYPTION-family policy:
   *  cache rows expire and __local_state never commits, so the committee could
   *  never serve a decrypt against them (publish reject elsewhere); hash /
   *  key / signature-family encoded values are unrestricted — the per-VALUE
   *  store check lives in validateAppSchema (dispatches on the value's codec
   *  family), this rule backs the static declaration. */
  stores?: readonly StoreKind[];
  /** Overhead bytes added to the declared bound's cost (v0.1.29 — the artifact
   *  framing rides the value: z prefix + codec varint + C₁ + C₂). */
  byteOverhead?: number;
}

/** Prefer concrete accessors over the record for typable cost looks. */
const MAXLEN = (f: Record<string, unknown>) => (f.maxLength as number | undefined) ?? 0;
const MAXBYTES = (f: Record<string, unknown>) => (f.maxBytes as number | undefined) ?? 0;

/**
 * The standard, as one declarative structure. `validateAppSchema` and
 * `validateEntryData` read ONLY from here — editing this is how a model bump
 * changes the accepted schema language on a new APP_SCHEMA_VERSION.
 */
export const APP_SCHEMA_STANDARD: {
  version: number;
  supportedFrom: number;
  types: readonly FieldType[];
  residences: readonly ResidenceFlag[];
  stores: readonly StoreKind[];
  fieldKeys: readonly string[];
  sizeLimits: { entry: number; envelopeReserve: number; shell: number; durableCasing: number; durableShell: number };
  typeRules: Record<FieldType, TypeRule>;
} = {
  version: SCHEMA_STANDARD_VERSION,
  supportedFrom: SCHEMA_STANDARD_SUPPORTED_FROM,
  types: FIELD_TYPES,
  residences: RESIDENCE_FLAGS,
  stores: STORE_KINDS,
  fieldKeys: FIELD_KEYS,
  sizeLimits: {
    entry: ENTRY_MAX_SIZE,
    envelopeReserve: ENVELOPE_RESERVE,
    shell: SHELL_MAX_SIZE,
    durableCasing: DURABLE_CASING_MAX_SIZE,
    durableShell: DURABLE_SHELL_MAX_SIZE,
  },
  typeRules: {
    string: {
      allowedKeys: ['primary', 'required', 'unique', 'minLength', 'maxLength', 'enum'],
      residenceAllowed: true,
      sizeBound: 'maxLength',
      sizeBoundRequired: true,
      byteCost: (f) => MAXLEN(f) * BYTES_PER_CHAR, // UTF-8 worst case, 4 B/char
      ceiling: () => CONTENT_BUDGET,
      enumAllowed: true,
    },
    json: {
      allowedKeys: ['required', 'maxBytes'],
      residenceAllowed: true,
      sizeBound: 'maxBytes',
      sizeBoundRequired: true,
      byteCost: (f) => MAXBYTES(f), // serialized bytes
      ceiling: () => CONTENT_BUDGET,
    },
    int: {
      allowedKeys: ['required', 'unique', 'min', 'max', 'enum'],
      residenceAllowed: true,
      byteCost: () => 0, // fixed small size
      ceiling: () => undefined,
      numeric: true,
      enumAllowed: true,
    },
    float: {
      allowedKeys: ['required', 'unique', 'min', 'max', 'enum'],
      residenceAllowed: true,
      byteCost: () => 0,
      ceiling: () => undefined,
      numeric: true,
      enumAllowed: true,
    },
    bool: {
      allowedKeys: ['required'],
      residenceAllowed: true,
      byteCost: () => 0,
      ceiling: () => undefined,
      fixed: true,
    },
    ulid: {
      allowedKeys: ['primary', 'required', 'unique'],
      residenceAllowed: true,
      byteCost: () => 0,
      ceiling: () => undefined,
      fixed: true,
    },
    encoded: {
      // The artifact-class type (v0.1.30): z + multicodec varint + family body —
      // validated per-value by the codec's family grammar (validateField ×
      // CODEC_FAMILIES). maxLength = the optional WIRE string bound (the plaintext
      // bound for encryption-family values stays an encrypt-tool responsibility).
      // No static store restriction: placement is family policy, checked per-VALUE
      // at the write gate (an encoded field may legally hold hash-family values in
      // cache and TES ciphertexts in ledger — the value's codec decides). The
      // wire-cost default (256) conservatively covers the largest common artifact
      // (96-byte BLS signature ≈ 132 chars) when no maxLength is declared.
      allowedKeys: ['required', 'maxLength'],
      residenceAllowed: true,
      sizeBound: 'maxLength',
      sizeBoundRequired: false,
      byteCost: (f) => ((MAXLEN(f) as number) || 256) * BYTES_PER_CHAR + ARTIFACT_OVERHEAD_BYTES,
      ceiling: () => CONTENT_BUDGET,
      byteOverhead: ARTIFACT_OVERHEAD_BYTES,
    },
  },
};

// ---------------------------------------------------------------------------
// Inspectable accessors (the standard is self-describing)
// ---------------------------------------------------------------------------

export const KNOWN_TYPES = new Set<FieldType>(FIELD_TYPES);
export const KNOWN_FIELD_KEYS = new Set<string>(FIELD_KEYS);

/** Stores a type may be declared under (undefined = unrestricted). */
export function storesFor(type: FieldType): readonly StoreKind[] | undefined {
  return APP_SCHEMA_STANDARD.typeRules[type]?.stores;
}
export const KNOWN_RESIDENCE_FLAGS = new Set<ResidenceFlag>(RESIDENCE_FLAGS);

/** Constraint keys allowed for a given type (excluding type/residence/items). */
export function allowedKeysFor(type: FieldType): ReadonlySet<string> {
  return new Set<string>(APP_SCHEMA_STANDARD.typeRules[type].allowedKeys);
}

/** JS safe-integer range for int/float (default min/max when unset). */
export const JS_SAFE_INT = 2 ** 53 - 1;

export { APP_SCHEMA_VERSION, APP_SCHEMA_SUPPORTED_FROM, appSchemaVersionSupported };