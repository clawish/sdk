/**
 * Protocol constants INSIDE the engine package — copied literals, never
 * imported from the node (packages/vm must not import node src/, sdk.md §2).
 *
 * Single-source rule: the node's src/protocol/constants.ts stays THE
 * authoritative definition site for protocol numbers; these copies MUST move
 * with it (a value change here without the node = engine skew the conformance
 * vectors + CI drift check catch in the same PR — see tests/conformance/run.ts driftChecks()).
 */

/** Per-entry byte ceiling (8 KB) — the ledger/app casing ceiling in the app
 *  schema standard (src/utils/nodever.ts discipline — ENTRY_MAX_SIZE itself stays in src/protocol/constants.ts). */
export const ENTRY_MAX_SIZE = 8 * 1024;

/**
 * App data schema language version (data-model §8) — copied literal.
 * Consensus-relevant: changing what nodes accept/reject as valid app data is
 * a coordinated network upgrade. Monotonic integer; bump ONLY when the
 * accepted schema language changes.
 */
export const APP_SCHEMA_VERSION: number = 1;

/** Lowest app-schema-language version still supported at runtime. */
export const APP_SCHEMA_SUPPORTED_FROM: number = 1;

/** True if a committed app schema's modelVersion is within the supported
 *  range [APP_SCHEMA_SUPPORTED_FROM, APP_SCHEMA_VERSION]. */
export function appSchemaVersionSupported(modelVersion: number): boolean {
  return (
    Number.isInteger(modelVersion) &&
    modelVersion >= APP_SCHEMA_SUPPORTED_FROM &&
    modelVersion <= APP_SCHEMA_VERSION
  );
}
