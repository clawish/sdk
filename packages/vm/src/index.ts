/**
 * @clawish/vm — the Clawish VM engine (sdk.md 2.0.0).
 *
 * Zero network, zero storage: the host injects every power. The QuickJS cell
 * is the deterministic core; RunSeed + tick meter pin workload; the sandbox
 * surface (`action.*`) is the only world a script sees.
 *
 * Engine semantics authority: specs/layer1/vm.md. Packaging/hosting: sdk.md.
 */

// Engine (QuickJS cell)
export { runScriptInQuickJS, compileCheckInCell, type EngineRunResult } from './engine.js';

// Sandbox surface (RunContext, seed draws, action API builder)
export {
  createRun,
  buildActionApi,
  assertValidSeed,
  drawSeedBytes,
  matchAllowedUrls,
  type RunContext,
} from './sandbox.js';

// Types (the run contract)
export {
  DEFAULT_CONFIG,
  type ExecutionConfig,
  type ScriptInfo,
  type VmActionKind,
  type VmAction,
  type EngineWorkload,
  type RunOutput,
  type VMResult,
  type DelegationMode,
  type RunSeed,
  type TaskSelection,
  type AppDataSnapshot,
  type PoolMember,
  type PoolStats,
} from './types.js';

// Manifest/schema validation
export {
  validateAppSchema,
  validateAppManifest,
  collectionsOf,
  storeForCollection,
  shellBudgetFor,
  entrySizeBytes,
  CACHE_TTL_CEILING_KEY,
  CACHE_TTL_CEILING_MAX_MS,
  type Capability,
  type FieldSchema,
  type StoreGroup,
  type Collection,
  type FieldGroups,
  type AppSchema,
  type CollectionView,
  validateRow,
} from './definition.js';

export {
  SCHEMA_STANDARD_VERSION,
  SCHEMA_STANDARD_SUPPORTED_FROM,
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

// Outbound request commitments (canonical bytes)
export {
  canonicalJson,
  authoredRequestLine,
  authoredRequestHash,
  outboundRequestsOf,
  type OutboundRequestCommitment,
} from './outbound.js';

// Output/input/executor-set hashes (delegation commitments)
export {
  canonicalOutputHash,
  canonicalInputHash,
  executorSetHash,
} from './output-hash.js';

// Hash + sync-verify seam (the sandbox crypto paths)
export { sha256, sha256Digest, verifySync } from './hash.js';

// Seed + entropy seam
export {
  RUN_SEED_ENTROPY_BYTES,
  SEED_FRESHNESS_WINDOW_MS,
  randomHexBytes,
  drawLocalSeed,
  isSeedFresh,
} from './entropy.js';

// ULID (canonical in-VM mint + deterministic fold identity)
export {
  ulid,
  decodeTime,
  encodeUlid,
  ulidNow,
  isUlid,
  deterministicUlid,
  compareUlid,
  sortUlids,
} from './ulid.js';

// Multibase/multicodec artifacts (the clawish crypto spec §Artifact Encoding v2)
export {
  CODEC,
  ARTIFACT_LENGTHS,
  CODEC_FAMILIES,
  codecFamily,
  MULTIBASE_PREFIX,
  base58Encode,
  base58Decode,
  varintEncode,
  varintRead,
  mbEncode,
  mbDecode,
  encodeArtifact,
  decodeArtifact,
  privateKeyBytes,
  encodeSha256Multihash,
  decodeSha256Multihash,
  utf8,
  type ArtifactFamily,
} from './multibase.js';

// Protocol constants copied INTO the engine (single-source: node constants.ts;
// drift check: tests/conformance/run.ts (driftChecks))
export {
  ENTRY_MAX_SIZE,
  APP_SCHEMA_VERSION,
  APP_SCHEMA_SUPPORTED_FROM,
  appSchemaVersionSupported,
} from './constants.js';

// Smart App package format (zip + Merkle filemeta + packageHash + parse gates)
// — one artifact so node and client compute byte-identical packageHashes.
export {
  createAppPackageZip,
  packAttachmentsZip,
  computePackageHash,
  computeManifestHash,
  parseAppPackageZip,
  extractZipFiles,
  readFileMeta,
  verifyMerkleProof,
  type AppPackage,
  type MerkleProofStep,
  type FileMeta,
  type FileMetaEntry,
} from './package.js';
