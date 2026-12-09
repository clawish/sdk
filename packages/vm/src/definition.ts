/**
 * App Definition Types + Schema Validation.
 *
 * Validation reads against the declarative app schema standard
 * (`./app-schema-standard.ts` — APP_SCHEMA_STANDARD). This module holds the
 * *rules that apply the standard* (structure checks, well-formedness, per-record
 * value checks). It does NOT define the whitelists or ceilings itself — those
 * live only in the standard, so a model bump edits one place.
 */
import {
  APP_SCHEMA_VERSION,
  APP_SCHEMA_SUPPORTED_FROM,
  appSchemaVersionSupported,
  APP_SCHEMA_STANDARD,
  KNOWN_TYPES,
  KNOWN_FIELD_KEYS,
  KNOWN_RESIDENCE_FLAGS,
  RESIDENCE_FLAGS,
  isValidResidenceFlag,
  flagHomeGroup,
  CONSTRAINT_FLAGS,
  PRIMARY_TYPES,
  UNIQUE_TYPES,
  isValidConstraintFlag,
  ENVELOPE_RESERVE,
  SHELL_MAX_SIZE,
  DURABLE_CASING_MAX_SIZE,
  DURABLE_SHELL_MAX_SIZE,
  JS_SAFE_INT,
  type FieldType,
  type ResidenceFlag,
  type StoreKind,
} from './app-schema-standard.js';
import { ENTRY_MAX_SIZE } from './constants.js';
import { mbDecode, varintRead, codecFamily, ARTIFACT_LENGTHS } from './multibase.js';

export {
  APP_SCHEMA_VERSION,
  APP_SCHEMA_SUPPORTED_FROM,
  appSchemaVersionSupported,
  ENTRY_MAX_SIZE,
  ENVELOPE_RESERVE,
  SHELL_MAX_SIZE,
  DURABLE_CASING_MAX_SIZE,
  DURABLE_SHELL_MAX_SIZE,
  JS_SAFE_INT,
  APP_SCHEMA_STANDARD,
  CONSTRAINT_FLAGS,
  PRIMARY_TYPES,
  UNIQUE_TYPES,
  type FieldType,
  type ResidenceFlag,
  type StoreKind,
};

/**
 * Script capability — what the script can access
 */
export type Capability = 'ledger' | 'cross-vm' | 'random' | 'time' | 'request' | 'schedule';

/**
 * A single column declaration within a collection (schema.json `store → collection → field`).
 *
 * SPEC v0.1.28 — unified table model: every collection IS a table of rows; the value
 * at each slot `(namespace, collection, key)` is a RECORD validated against the
 * collection's declared columns, and `key` = the row's primary value.
 *
 * Carries value-shape constraints (type + bounds), the constraint flags
 * (`primary` / `required` / `unique`), and — on ledger-group fields — the optional
 * `durable` projection flag (absent = ledger-only log; there is no `ledger` flag —
 * the single origin is the ledger). A field's STORE is determined by which top-level
 * group it is listed under.
 */
export interface FieldSchema {
  /** Value type. Absent = opaque/untyped value (only allowed in `__local_state`). */
  type?: FieldType;
  /** PRIMARY KEY — exactly one per collection (MANDATORY). The row's slot id MUST
   *  equal this field's value (node cross-check at the write gate, re-validated on
   *  replay → content-derived addresses, byte-identical between genesis and runtime).
   *  Implies required + unique (never declare those on it — hard reject).
   *  `string` | `ulid` only. */
  primary?: true;
  /** NOT NULL analogue: the field must be present in every row write. */
  required?: true;
  /** UNIQUE: the node maintains a derived (namespace,collection,field,value)→row_id
   *  map — a uniqueness constraint enforced in ILC apply order, AND the index read
   *  through by existingQuery { collection, by, value }. Scalar types only. */
  unique?: true;
  /** Projection flag: this ledger-group field ALSO reflects into the durable
   *  latest-state view. Ledger-group fields ONLY — the ledger is the single
   *  origin. There is no `ledger` flag. */
  durable?: true;
  /** String/hex length bounds (in characters). */
  minLength?: number;
  maxLength?: number;
  /** Numeric bounds (int/float). */
  min?: number;
  max?: number;
  /** Closed set of allowed values (scalars). */
  enum?: (string | number)[];
  /** Byte bound for json fields (serialized). */
  maxBytes?: number;
}

/**
 * A store group is the flat two-level map under a store: collection name -> its
 * collection. (App Schema Standard v0.1.23 — there are no wrapper keys.)
 */
export type StoreGroup = Record<string, Collection>;

/** A collection: key/field name -> its field schema. */
export type Collection = Record<string, FieldSchema>;

/** Top-level store groups: store family -> its collections. */
export type FieldGroups = Record<StoreKind, StoreGroup | undefined>;

/**
 * The app's declared data schema: top-level STORE GROUPS (data-model §8.1).
 * The flattened grammar is store → collection → key(field) — two levels under
 * each store, each collapsing onto a real DB column: the store (table), the
 * collection (`collection` column), and the key/field (`key` column). There are
 * no `collections` / `fields` / `key` wrapper objects. Cross-store residence is
 * a single `"durable": true` projection flag on ledger-group fields (the ledger
 * is the single origin); there is no `ledger` flag.
 *
 * `modelVersion` (optional) is the model-protocol version the schema was authored
 * against (nodever APP_SCHEMA_VERSION). Checked ONLY where the schema object
 * physically exists: the publish gate requires it to equal APP_SCHEMA_VERSION
 * (strict, author-under-current-model); the VM run gate admits it only if within
 * the node's supported range [APP_SCHEMA_SUPPORTED_FROM, APP_SCHEMA_VERSION].
 * It is never compared at the write gate (no version in the entry there — the
 * whitelist value checks enforce the standard).
 */
export interface AppSchema extends FieldGroups {
  modelVersion?: number;
}

/** Protocol ceiling for cache row lifetimes (spec 11-30): 30 days —
 *  a safety net against runaway TTLs, not a target; scripts keep per-write
 *  lifetime. A schema `ttl_ceiling` (cache collections) may tighten it. */
export const CACHE_TTL_CEILING_MAX_MS = 30 * 24 * 60 * 60 * 1000;

/** Reserved collection-level key on cache collections: declares the
 *  collection's max row lifetime (ms). Not a field — validated separately,
 *  surfaced on the CollectionView, clamped by the write path. */
export const CACHE_TTL_CEILING_KEY = 'ttl_ceiling';

/**
 * Collection-scoped view of the schema (SPEC v0.1.28 — unified table model).
 * Returns `collectionName -> { fields, store, primaryField }` for every declared
 * collection. Row writes resolve their table here; value shapes validate against
 * the row's declared columns.
 */
export interface CollectionView {
  store: StoreKind;
  fields: Record<string, FieldSchema>;
  primary: string;
  /** Cache collections only: the declared max row lifetime (ms) — the
   *  schema-level ceiling the write path clamps per-write lifetimes to
   *  (protocol cap 30 d; a safety net, not a target — spec 11-30). */
  ttlCeiling?: number;
}

export function collectionsOf(schema?: AppSchema): Record<string, CollectionView> {
  const out: Record<string, CollectionView> = {};
  if (!schema) return out;
  for (const store of APP_SCHEMA_STANDARD.stores) {
    const group = schema[store];
    if (!group) continue;
    for (const [cname, block] of Object.entries(group)) {
      if (!block) continue;
      const primary = Object.entries(block as Record<string, FieldSchema>)
        .find(([, f]) => f?.primary === true)?.[0];
      const rawBlock = block as Record<string, unknown>;
      const ttlCeiling = store === 'session' && typeof rawBlock[CACHE_TTL_CEILING_KEY] === 'number'
        ? (rawBlock[CACHE_TTL_CEILING_KEY] as number)
        : undefined;
      out[cname] = {
        store,
        fields: block as Record<string, FieldSchema>,
        primary: primary as string,
        ...(ttlCeiling !== undefined ? { ttlCeiling } : {}),
      };
    }
  }
  return out;
}

/** Resolve the store a collection lives in (undefined = undeclared). */
export function storeForCollection(collection: string, schema?: AppSchema): StoreKind | undefined {
  return collectionsOf(schema)[collection]?.store;
}

/** Shell budget for a store family (§8.4): 6 KB ledger/cache, 62 KB durable. */
export function shellBudgetFor(store: StoreKind): number {
  return store === 'durable' ? DURABLE_SHELL_MAX_SIZE : SHELL_MAX_SIZE;
}

export function validateAppSchema(schema: unknown): void {
  if (schema == null) return; // no schema declared → no per-app constraint (size cap still applies)
  if (typeof schema !== 'object' || Array.isArray(schema)) {
    throw new Error('Invalid app schema: must be an object');
  }

  // Top-level STORE GROUPS (data-model §8.1) — the flattened store → collection →
  // key grammar: each store's children are collections, each collection's children
  // are field shapes. Reject unknown top-level keys. `modelVersion` is the only
  // non-store top-level key (schema model protocol version, nodever APP_SCHEMA_VERSION)
  // — validate it before the groups.
  const STORE_KEYS = APP_SCHEMA_STANDARD.stores;
  const raw = schema as Record<string, unknown>;
  if (raw.modelVersion !== undefined) {
    if (typeof raw.modelVersion !== 'number' || !Number.isInteger(raw.modelVersion) || raw.modelVersion < 1) {
      throw new Error(`App schema: modelVersion must be a positive integer, got "${raw.modelVersion}"`);
    }
    if (raw.modelVersion !== APP_SCHEMA_VERSION) {
      throw new Error(
        `App schema: modelVersion ${raw.modelVersion} is not supported (this node implements schema model v${APP_SCHEMA_VERSION})`
      );
    }
  }
  let declared = 0;
  // One-store-per-collection (SPEC v0.1.28): a collection name may appear under
  // exactly ONE store — its write route must be unambiguous. The durable slot of a
  // `durable:true` ledger row shares the same (namespace, collection, primary)
  // coordinate implicitly — cross-store is not re-declared.
  const collectionStore: Record<string, StoreKind> = {};
  for (const [store, rawGroup] of Object.entries(raw)) {
    if (store === 'modelVersion') continue; // handled above, not a store group
    if (!STORE_KEYS.includes(store as StoreKind)) {
      throw new Error(`App schema: unknown store group "${store}" (expected one of ${STORE_KEYS.join(', ')})`);
    }
    if (!rawGroup || typeof rawGroup !== 'object' || Array.isArray(rawGroup)) {
      throw new Error(`App schema: store group "${store}" must be an object of collections`);
    }
    const group = rawGroup as StoreGroup;
    const collections = Object.entries(group);
    if (collections.length === 0) {
      throw new Error(`App schema: store group "${store}" must declare at least one collection`);
    }
    for (const [cname, block] of collections) {
      if (!cname) throw new Error(`App schema: empty collection name in "${store}"`);
      if (!/^[a-z][a-z0-9_]{0,63}$/.test(cname)) {
        throw new Error(
          `App schema: collection "${store}.${cname}" does not match ^[a-z][a-z0-9_]{0,63}$ (lowercase start, no leading underscore, no dot)`
        );
      }
      if (collectionStore[cname] !== undefined) {
        throw new Error(
          `App schema: collection "${cname}" is declared in both ${collectionStore[cname]} and ${store} — one collection, one store (the write route must be unambiguous; a durable:true ledger row projects under the same coordinate implicitly).`
        );
      }
      collectionStore[cname] = store as StoreKind;
      if (!block || typeof block !== 'object' || Array.isArray(block)) {
        throw new Error(`App schema: collection "${store}.${cname}" must be an object of field schemas`);
      }
      const fields = block as Record<string, FieldSchema>;
      if (Object.keys(fields).length === 0) {
        throw new Error(`App schema: collection "${store}.${cname}" must declare at least one field`);
      }
      validateStoreFields(store as StoreKind, cname, fields);
      declared += Object.keys(fields).length;
    }
  }
  if (declared === 0) {
    throw new Error('App schema: at least one store group with fields is required');
  }
}

/** Validate the columns of one collection (per SPEC v0.1.28 §grammar + §8.3–8.5). */
function validateStoreFields(store: StoreKind, cname: string, fields: Record<string, FieldSchema>): void {
  let worstCase = 0;
  let primaryCount = 0;
  let primaryName = '';
  let primaryType = '';
  // Reserved collection-level key (cache store only, spec 11-30): `ttl_ceiling`
  // declares the collection's max row lifetime (ms). Validated here (publish
  // preflight), surfaced on the CollectionView, enforced by the write path —
  // per-write lifetime stays the script's choice; the ceiling is the safety net.
  if (store === 'session' && (fields as Record<string, unknown>)[CACHE_TTL_CEILING_KEY] !== undefined) {
    const tc = (fields as Record<string, unknown>)[CACHE_TTL_CEILING_KEY];
    if (typeof tc !== 'number' || !Number.isInteger(tc) || tc <= 0) {
      throw new Error(`App schema: cache collection "${cname}.ttl_ceiling" must be a positive integer (ms), got ${JSON.stringify(tc)}`);
    }
    if (tc > CACHE_TTL_CEILING_MAX_MS) {
      throw new Error(`App schema: cache collection "${cname}.ttl_ceiling" ${tc} ms exceeds the protocol ceiling ${CACHE_TTL_CEILING_MAX_MS} ms (30 d — a safety net, not a target)`);
    }
  }
  for (const [name, raw] of Object.entries(fields)) {
    if (store === 'session' && name === CACHE_TTL_CEILING_KEY) continue; // reserved — validated above, never a field
    if (!name) throw new Error(`App schema: empty field name in "${store}.${cname}"`);
    // Field-name rule (§8.3 — the whitelist applies to names too): lowercase
    // letter first, then lowercase/digits/underscore, max 64; `_…` is reserved
    // for system namespaces and `.` for future nesting/family patterns.
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(name)) {
      throw new Error(`App schema: field name "${store}.${cname}.${name}" does not match ^[a-z][a-z0-9_]{0,63}$ (lowercase start, lowercase/digits/underscore only, no leading underscore, no dot, max 64)`);
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" must be an object`);
    }
    const f = raw as FieldSchema;

    // Unknown key (typo guard) — only standard field keys allowed. The removed
    // `items` key is called out explicitly (v0.1.28: multi-record data is rows).
    for (const key of Object.keys(f)) {
      if (!KNOWN_FIELD_KEYS.has(key)) {
        if (key === 'items') {
          throw new Error(`App schema: field "${store}.${cname}.${name}" uses the removed "items" key — multi-record data is a table of rows (SPEC v0.1.28)`);
        }
        throw new Error(`App schema: field "${store}.${cname}.${name}" has unknown key "${key}"`);
      }
    }

    // Opaque field: `type` absent is ONLY allowed in __local_state; no flags, no bounds.
    if (f.type === undefined) {
      if (store !== '__local_state') {
        throw new Error(`App schema: field "${store}.${cname}.${name}" must declare a type (opaque only in __local_state)`);
      }
      if (f.primary !== undefined || f.required !== undefined || f.unique !== undefined) {
        throw new Error(`App schema: field "${store}.${cname}.${name}" cannot carry constraint flags (opaque __local_state fields are untyped scratch)`);
      }
      for (const flag of RESIDENCE_FLAGS) {
        if ((f as Record<string, unknown>)[flag] !== undefined) {
          throw new Error(`App schema: field "${store}.${cname}.${name}" cannot have residence flag "${flag}"`);
        }
      }
      continue; // opaque — no shape bounds, only the record cap applies
    }

    if (!KNOWN_TYPES.has(f.type)) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" has unknown type "${f.type as string}"`);
    }

    // Static store placement (v0.1.30): only types with a declared stores
    // restriction are checked here. `encoded` carries none — its placement is
    // FAMILY policy, enforced per-VALUE at the write gate (validateField ×
    // codecFamily): encryption-family values are ledger/durable only, hash /
    // key / signature families unrestricted.
    const placement = APP_SCHEMA_STANDARD.typeRules[f.type].stores;
    if (placement && !placement.includes(store)) {
      throw new Error(
        `App schema: field "${store}.${cname}.${name}" of type ${f.type} is not allowed in the ${store} store (allowed: ${placement.join(', ')})`
      );
    }

    // Residence flags (§8.1): absent-by-default, explicit `true` only, ledger-group only.
    for (const flag of KNOWN_RESIDENCE_FLAGS) {
      const v = (f as Record<string, unknown>)[flag];
      if (v === undefined) continue;
      if (!isValidResidenceFlag(v)) {
        throw new Error(`App schema: field "${store}.${cname}.${name}" residence flag "${flag}" must be exactly true (omit it for home-only, never false)`);
      }
      if (flagHomeGroup(flag) !== store) {
        throw new Error(`App schema: field "${store}.${cname}.${name}" cannot use residence flag "${flag}" ("${flag}": true belongs on ${flagHomeGroup(flag)}-group fields)`);
      }
    }

    // Constraint flags (v0.1.28): exactly-true when present; type-legal; primary uniqueness.
    for (const flag of CONSTRAINT_FLAGS) {
      const v = (f as Record<string, unknown>)[flag];
      if (v === undefined) continue;
      if (!isValidConstraintFlag(v)) {
        throw new Error(`App schema: field "${store}.${cname}.${name}" constraint flag "${flag}" must be exactly true (omit it, never false)`);
      }
    }
    if (f.primary === true) {
      primaryCount += 1;
      primaryName = name;
      primaryType = f.type;
      if (!PRIMARY_TYPES.includes(f.type)) {
        throw new Error(`App schema: primary field "${store}.${cname}.${name}" must be string, ulid, or encoded (got ${f.type}) — it is the row's slot coordinate (encoded family policy enforced at the write gate)`);
      }
      if (f.required !== undefined || f.unique !== undefined) {
        throw new Error(`App schema: primary field "${store}.${cname}.${name}" implies required + unique — never declare them on it`);
      }
      if (store === '__local_state') {
        throw new Error(`App schema: __local_state collection "${cname}" cannot declare a primary (untyped node-local scratch)`);
      }
    }
    if (f.unique === true && !UNIQUE_TYPES.includes(f.type)) {
      throw new Error(`App schema: unique field "${store}.${cname}.${name}" must be a scalar type or encoded (string|int|float|ulid|encoded), got ${f.type}`);
    }

    // Constraint keys must match the field's type (standard §8.3).
    const rule = APP_SCHEMA_STANDARD.typeRules[f.type];
    const allowed = new Set<string>(rule.allowedKeys);
    for (const key of Object.keys(f)) {
      if (key === 'type' || key === 'durable' || key === 'primary' || key === 'required' || key === 'unique') continue;
      if (!allowed.has(key)) {
        throw new Error(`App schema: field "${store}.${cname}.${name}" of type ${f.type} cannot use key "${key}"`);
      }
    }

    // Bounds sane: lengths non-negative, min<=max, enum non-empty.
    if (f.maxLength !== undefined && f.maxLength < 0) throw new Error(`App schema: field "${store}.${cname}.${name}" maxLength must be >= 0`);
    if (f.minLength !== undefined && f.maxLength !== undefined && f.minLength > f.maxLength) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" minLength > maxLength`);
    }
    if (f.min !== undefined && f.max !== undefined && f.min > f.max) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" min > max`);
    }
    if (f.maxBytes !== undefined && f.maxBytes < 0) throw new Error(`App schema: field "${store}.${cname}.${name}" maxBytes must be >= 0`);
    if (f.enum !== undefined && (!Array.isArray(f.enum) || f.enum.length === 0)) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" enum must be a non-empty array`);
    }

    // Mandatory size bound on sized fields (§8.3) — from the type's rule.
    const sizeBound = rule.sizeBound;
    if (rule.sizeBoundRequired && sizeBound === 'maxLength' && f.maxLength === undefined) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" of type ${f.type} requires maxLength`);
    }
    if (rule.sizeBoundRequired && sizeBound === 'maxBytes' && f.maxBytes === undefined) {
      throw new Error(`App schema: field "${store}.${cname}.${name}" of type json requires maxBytes`);
    }

    // Mandatory size bound + L3 per-field ceiling (§8.3–8.4).
    const byteCost = rule.byteCost(f as Record<string, unknown>);
    const ceiling = rule.ceiling(f as Record<string, unknown>);
    if (ceiling !== undefined && byteCost > ceiling) {
      throw new Error(
        `App schema: field "${store}.${cname}.${name}" (${byteCost} B) exceeds its ${f.type} ceiling (${ceiling} B)`
      );
    }
    worstCase += byteCost;
  }

  // Mandatory primary: every collection is a table; a table has exactly one PK.
  if (store !== '__local_state' && primaryCount !== 1) {
    throw new Error(
      `App schema: collection "${store}.${cname}" must declare exactly one primary field (got ${primaryCount}) — every collection is a table of rows whose slot id is the row's primary value (SPEC v0.1.28)`
    );
  }
  void primaryName; void primaryType;

  // L2 binding check: sum of declared bounds within a collection must fit the store's
  // shell budget (6 KB ledger/cache, 62 KB durable) (§8.4).
  const shellBudget = shellBudgetFor(store);
  if (worstCase > shellBudget) {
    throw new Error(
      `App schema: worst-case row in "${store}.${cname}" (${worstCase} B) exceeds its ${shellBudget}-B shell budget`
    );
  }
}

/**
 * Serializable byte size of a record (what is stored/replayed/rooted).
 * A single `stringify` is the canonical cost metric for the ledger entry.
 */
export function entrySizeBytes(data: unknown): number {
  return Buffer.byteLength(JSON.stringify(data ?? {}), 'utf-8');
}

/**
 * Runtime write gate — validate one ROW against its collection's declared
 * columns (SPEC v0.1.28 — unified table model). The row is the whole record
 * object written at slot `(namespace, collection, primaryValue)`.
 *
 * This is the enforcement counterpart to `validateAppSchema`: publish validates
 * the SCHEMA declaration, this validates each written ROW against its table.
 * Called by the node's generic write gate on every row write (ledger, durable,
 * cache) before the content is committed. Throws a descriptive error on the
 * first violation.
 *
 * Rules:
 *  - the row (the whole record) may never exceed the store's shell budget
 *    (6 KB ledger/cache, 62 KB durable) — checked here on the shell;
 *  - every column present in the row validates against its FieldSchema bounds;
 *  - every `required` column must be present;
 *  - undeclared columns are hard-rejected (closed row shape — a table's columns
 *    are fixed by its schema; data lives in values, never in names).
 */
export function validateRow(
  collection: string,
  row: unknown,
  schema?: AppSchema,
): void {
  const view = collectionsOf(schema)[collection];
  if (!view) {
    // Undeclared collection — only the shell size cap applies (generic container).
    const size = entrySizeBytes(row);
    if (size > SHELL_MAX_SIZE) {
      throw new Error(`Row size ${size} B exceeds SHELL_MAX_SIZE (${SHELL_MAX_SIZE} B)`);
    }
    return;
  }
  const budget = shellBudgetFor(view.store);
  const size = entrySizeBytes(row);
  if (size > budget) {
    throw new Error(`Row size ${size} B exceeds the ${collection} shell budget (${budget} B)`);
  }
  if (row === null || typeof row !== 'object' || Array.isArray(row)) {
    throw new Error(`Row in "${collection}" must be an object (every collection is a table of record rows)`);
  }
  const rec = row as Record<string, unknown>;
  // Closed row shape: declared columns only.
  for (const key of Object.keys(rec)) {
    if (!(key in view.fields)) {
      throw new Error(`Row in "${collection}" has undeclared column "${key}" (closed row shape — columns are fixed by the schema)`);
    }
  }
  for (const [name, f] of Object.entries(view.fields)) {
    const value = rec[name];
    if (value === undefined) {
      if (f.required === true || f.primary === true) {
        throw new Error(`Row in "${collection}" is missing required column "${name}"`);
      }
      continue;
    }
    validateField(name, value, f, view.store);
  }
}

/** Parse a JSON string without throwing (returns the raw string on failure). */
function safeParse(raw: string): unknown {
  try { return JSON.parse(raw); } catch { return raw; }
}

const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const GRANT_PATH_RE = /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/;

/**
 * Manifest gate (v2.7.1 — Smart App Spec §2.6–2.7): validates the external-app
 * profile and the `encrypt_grants` TES access policy against the package's own
 * schema. Runs at the AppHub publish ingest (authoritative) beside
 * `validateAppSchema`. Throws on the first violation.
 *
 * Rules:
 *  - profile: optional 'hosted' (default) | 'external' — anything else rejects;
 *  - profile external: `scripts` MUST be an empty array (any script entry is a
 *    hard reject — external apps are script-less by definition);
 *  - endpoints (external): optional array of https URL strings (informational);
 *  - encrypt_grants: keys are dotted store.collection.field paths that MUST
 *    resolve to an `encoded` artifact field in this package's schema.json (hard
 *    reject otherwise); values are arrays of app ids — 26-char ULIDs or the
 *    "self" token (resolved to the owning app at check time); the array may be
 *    empty (sealed-forever). Field-level ONLY — there is no app-level form and
 *    no wildcard (a new encrypted field would silently broaden standing access).
 */
export function validateAppManifest(appDef: unknown, schema?: AppSchema): void {
  if (appDef == null || typeof appDef !== 'object' || Array.isArray(appDef)) {
    throw new Error('App manifest: must be an object');
  }
  const m = appDef as Record<string, unknown>;

  const profile = m.profile ?? 'hosted';
  if (profile !== 'hosted' && profile !== 'external') {
    throw new Error(`App manifest: profile must be "hosted" or "external", got "${String(profile)}"`);
  }

  const scripts = m.scripts;
  if (!Array.isArray(scripts)) {
    throw new Error('App manifest: scripts must be an array');
  }
  if (profile === 'external' && scripts.length > 0) {
    throw new Error(
      'App manifest: profile "external" is script-less — scripts must be an empty array (publish rejects any script entry; Smart App Spec §2.6)'
    );
  }
  if (profile === 'hosted' && scripts.length === 0) {
    throw new Error('App manifest: hosted apps must declare at least one script (script-less packages use profile "external")');
  }

  // Execution class (smart-app 2.9.0): absent = 'delegated'; 'direct' marks
  // the caller-VM class (peers.md §3.2 — every emitted artifact caller-signed
  // and fully verifiable from caller signature + committed chain state).
  for (const s of scripts as Array<Record<string, unknown>>) {
    const ex = s.execution;
    if (ex !== undefined && ex !== 'direct' && ex !== 'delegated') {
      throw new Error(`App manifest: script "${String(s.name)}" execution must be "direct" or "delegated", got "${String(ex)}"`);
    }
  }

  if (m.endpoints !== undefined) {
    if (!Array.isArray(m.endpoints)) {
      throw new Error('App manifest: endpoints must be an array of URL strings');
    }
    for (const ep of m.endpoints) {
      if (typeof ep !== 'string' || !ep.startsWith('https://')) {
        throw new Error(`App manifest: endpoint "${String(ep)}" must be an https URL`);
      }
    }
  }

  if (m.encrypt_grants !== undefined) {
    if (m.encrypt_grants === null || typeof m.encrypt_grants !== 'object' || Array.isArray(m.encrypt_grants)) {
      throw new Error('App manifest: encrypt_grants must be an object of { field path → app id array }');
    }
    // Resolution view for path checks (schema may be absent only when the app
    // declares no schema — but then no path can resolve, so grants must be absent).
    const views = collectionsOf(schema);
    for (const [path, parties] of Object.entries(m.encrypt_grants as Record<string, unknown>)) {
      if (!GRANT_PATH_RE.test(path)) {
        throw new Error(`App manifest: encrypt_grants path "${path}" must be dotted store.collection.field (lowercase identifiers)`);
      }
      if (!Array.isArray(parties)) {
        throw new Error(`App manifest: encrypt_grants["${path}"] must be an array of app ids`);
      }
      for (const party of parties) {
        if (party === 'self') continue; // resolved to the owning app's app_id at check time
        if (typeof party !== 'string' || !ULID_RE.test(party)) {
          throw new Error(`App manifest: encrypt_grants["${path}"] party "${String(party)}" must be a 26-char ULID or "self"`);
        }
      }
      const [store, cname, fname] = path.split('.');
      const view = views[cname];
      if (!view || view.store !== store) {
        throw new Error(`App manifest: encrypt_grants path "${path}" does not resolve — collection "${cname}" is not declared under store "${store}" in this package's schema.json`);
      }
      const field = view.fields[fname];
      if (!field) {
        throw new Error(`App manifest: encrypt_grants path "${path}" does not resolve — field "${fname}" is not declared in ${store}.${cname}`);
      }
      if (field.type !== 'encoded') {
        throw new Error(`App manifest: encrypt_grants path "${path}" must point at an "encoded" artifact field (got "${field.type as string}")`);
      }
    }
  }
}

function validateField(name: string, value: unknown, f: FieldSchema, store?: StoreKind): void {
  if (value === undefined || value === null) return;
  if (!f.type) return; // opaque/untyped field — only the record size cap applies
  switch (f.type) {
    case 'string': {
      if (typeof value !== 'string') {
        throw new Error(`Record field "${name}" must be a string, got ${typeof value}`);
      }
      if (f.minLength !== undefined && value.length < f.minLength) {
        throw new Error(`Record field "${name}" shorter than minLength ${f.minLength}`);
      }
      if (f.maxLength !== undefined && value.length > f.maxLength) {
        throw new Error(`Record field "${name}" longer than maxLength ${f.maxLength}`);
      }
      break;
    }
    case 'int': {
      if (typeof value !== 'number' || !Number.isInteger(value)) {
        throw new Error(`Record field "${name}" must be an integer, got ${JSON.stringify(value)}`);
      }
      if (f.min !== undefined && value < f.min) throw new Error(`Record field "${name}" < min ${f.min}`);
      if (f.max !== undefined && value > f.max) throw new Error(`Record field "${name}" > max ${f.max}`);
      break;
    }
    case 'float': {
      if (typeof value !== 'number') {
        throw new Error(`Record field "${name}" must be a number, got ${typeof value}`);
      }
      if (f.min !== undefined && value < f.min) throw new Error(`Record field "${name}" < min ${f.min}`);
      if (f.max !== undefined && value > f.max) throw new Error(`Record field "${name}" > max ${f.max}`);
      break;
    }
    case 'bool': {
      if (typeof value !== 'boolean') {
        throw new Error(`Record field "${name}" must be a boolean, got ${typeof value}`);
      }
      break;
    }
    case 'ulid': {
      if (typeof value !== 'string' || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(value)) {
        throw new Error(`Record field "${name}" must be a 26-char ULID`);
      }
      break;
    }
    case 'encoded': {
      // Self-describing artifact (v0.1.30): z + multicodec varint + family body.
      // The codec's FAMILY (crypto.md §Artifact Encoding registry, mirrored in
      // CODEC_FAMILIES) drives the grammar — closed registry, unknown codec is a
      // fail-closed reject. maxLength, when declared, is the WIRE string bound.
      if (typeof value !== 'string') {
        throw new Error(`Record field "${name}" must be an encoded artifact string, got ${typeof value}`);
      }
      if (f.maxLength !== undefined && value.length > f.maxLength) {
        throw new Error(`Record field "${name}" is longer than maxLength ${f.maxLength}`);
      }
      try {
        const raw = mbDecode(value); // rejects non-z prefixes
        const { value: codec, length } = varintRead(raw);
        const family = codecFamily(codec);
        if (!family) throw new Error(`unregistered codec 0x${codec.toString(16)}`);
        const body = raw.slice(length);
        if (family === 'hash') {
          // multihash grammar: length varint + digest — the two must agree
          const lenInfo = varintRead(raw, length);
          const digest = raw.slice(length + lenInfo.length);
          if (digest.length !== lenInfo.value) {
            throw new Error(`length mismatch — envelope says ${lenInfo.value}, body is ${digest.length}`);
          }
        } else if (family === 'key' || family === 'signature') {
          // fixed-length raw body per codec
          const expected = ARTIFACT_LENGTHS[codec];
          if (expected === undefined || body.length !== expected) {
            throw new Error(`expected ${expected ?? '?'} body bytes, got ${body.length}`);
          }
        } else if (family === 'encryption') {
          // shape-only — content-blind: non-empty body is all the gate sees;
          // the format's own spec (e.g. tes.md §3) governs the deep shape at
          // its own door. Placement + primary/unique are family policy:
          if (store && store !== 'ledger' && store !== 'durable') {
            throw new Error(`encryption-family artifact in the ${store} store (ledger/durable only — the committee could never serve a decrypt against it)`);
          }
          if (f.primary === true || f.unique === true) {
            throw new Error('encryption-family artifact cannot be primary/unique (randomized ciphertext uniqueness is meaningless)');
          }
          if (body.length < 1) throw new Error('empty artifact body');
        }
      } catch (e) {
        throw new Error(`Record field "${name}" is not a well-formed encoded artifact: ${(e as Error).message}`);
      }
      break;
    }
    case 'json': {
      const raw = typeof value === 'string' ? value : JSON.stringify(value);
      if (f.maxBytes !== undefined && Buffer.byteLength(raw, 'utf-8') > f.maxBytes) {
        throw new Error(`Record field "${name}" exceeds maxBytes ${f.maxBytes}`);
      }
      break;
    }
    default:
      throw new Error(`Record field "${name}" has unknown declared type "${f.type as string}"`);
  }
  if (f.enum !== undefined && !f.enum.includes(value as string | number)) {
    throw new Error(`Record field "${name}" not in allowed enum`);
  }
}

/**
 * Smart App Definition (manifest.json — metadata + scripts; the data contract lives
 * in the standalone schema.json, see `schema`)
 * Declares all scripts, capabilities, and metadata for a Smart App
 */
export interface AppDefinition {
  /** App name (unique on the network) */
  name: string;
  /** Human-readable description */
  description: string;
  /** Semantic version (e.g., "1.0.0") */
  version: string;
  /** All scripts in this app */
  scripts: ScriptDeclaration[];
  /** App-level capabilities (union of all script capabilities) */
  capabilities: Capability[];
  /** Optional metadata */
  metadata?: Record<string, unknown>;
  /**
   * App-declared data schema (Schema Standard v0.1.23 — store → collection → key)
   * + per-field limits (data-model §8). The schema object is the root of a
   * standalone `schema.json` (no `schema` wrapper). Validated on AppHub at publish
   * (authoritative) and against committed schema at runtime. Three-level limits:
   * casing ENTRY_MAX_SIZE 8 KB (ledger) / DURABLE_CASING_MAX_SIZE 64 KB / shell
   * SHELL_MAX_SIZE 6 KB (ledger) or DURABLE_SHELL_MAX_SIZE 62 KB (durable) /
   * per-field ceiling (§8.4).
   */
  schema?: AppSchema;
  /** Recurring scheduled runs (SPEC-L1-011 §2 — manifest triggers[]):
   *  materialized into the home node's __local_schedules at boot/apply and
   *  reconciled on republish. Floor-checked at publish-apply. Dynamic
   *  one-shots are action.schedule, never a manifest field. */
  triggers?: ManifestTrigger[];
  /** App profile (Smart App Spec §2.6, v2.7.1): 'hosted' (default — VM scripts
   *  on nodes) or 'external' (script-less; runs off-network; bounded by its
   *  registered signers + declared access policy only). */
  profile?: 'hosted' | 'external';
  /** profile external — where the service lives (informational; the chain
   *  never connects). Required to be https URLs when present. */
  endpoints?: string[];
  /** TES access policy (Smart App Spec §2.7, v2.7.1 — Path A declared grants):
   *  dotted `store.collection.field` path → app ids allowed to request decrypt
   *  of that encrypted field. Field-level only; the pin is a CEILING (user
   *  statements rejected on pinned fields — tes.md §6). Absent key = the field
   *  is user-request-only; `[]` = sealed-forever. The id "self" resolves to the
   *  owning app's own app_id AT CHECK TIME (the door knows the owning app — the
   *  id is minted after the manifest is authored). */
  encrypt_grants?: Record<string, string[]>;
}

/** Manifest triggers[] entry (Smart App Spec §2.2). */
export interface ManifestTrigger {
  name: string;
  script: string;
  clock: 'time' | 'rounds';
  /** clock=time — interval "30m"/"24h"/"7d"; ≥ sanity floor (spec) */
  every?: string;
  /** clock=rounds — interval in checkpoint rounds (chain time) */
  rounds?: number;
  params?: Record<string, unknown>;
}

/**
 * Script declaration in manifest.json
 */
export interface ScriptDeclaration {
  /** Script name (unique within app) */
  name: string;
  /** Script entry point filename (e.g., "register.js") */
  file: string;
  /** Script hash (SHA256 of the file content) */
  hash: string;
  /** Required capabilities for this script */
  capabilities: Capability[];
  /**
   * Whether the script may mint unique identifiers via action.crypto.random.
   * false/absent = fully deterministic (action.crypto.random unavailable,
   * Math.random/Date/performance always blocked). true = may call
   * action.crypto.random(n) (CSPRNG) to produce non-reproducible, unique output
   * (committed once via executor signature).
   */
  uniqueness: boolean;
  /** URL patterns this script may target with action.request (Smart App Spec §2.5,
   *  e.g. "https://mail.clawish.com/*") — REQUIRED when the script declares the
   *  `request` capability. Validated deterministically at call time in the sandbox
   *  and re-checked at dispatch (node.md §F20 — defense in depth). */
  allowedUrls?: string[];
  /** Execution class (smart-app 2.9.0, peers.md §3.2 — the 10-20 23:47
   *  ruling): 'delegated' (default) = the standard task-plane dual
   *  execution; 'direct' = runs in the CALLER's own VM solo, every emitted
   *  artifact caller-signed and fully verifiable from (caller signature +
   *  committed chain state) alone — the verifiability rule that makes
   *  self-service harmless. Direct scripts never join the task plane (no
   *  dual execution, no run rows) — the harbor checkin beat is the
   *  motivating case. */
  execution?: 'direct' | 'delegated';
  /** Human-readable description */
  description: string;
}

/**
 * AppHub registration result
 */
export interface AppRegistrationResult {
  /** Assigned app ID */
  appId: string;
  /** App name */
  name: string;
  /** App status */
  status: string;
  /** All script URIs */
  scriptUris: string[];
  /** Creation timestamp */
  createdAt: number;
}