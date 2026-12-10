/**
 * Output/input/set hashing — the canonical hashing conventions shared by the
 * caller plane (admission), the task plane (receipts, records), and the
 * dispute plane (divergence evidence). One convention across planes.
 *
 * Home note (wave B — DelegationRequest retirement): these lived in
 * vm/delegate.ts, whose transport surface is retired; the hashes are
 * plane-neutral facts and move here. Import sites re-pointed, shapes
 * unchanged (byte-identical hashes — no evidence breaks).
 */
import { sha256 } from './hash.js';
import type { RunOutput } from './types.js';

/** Canonical output hash — output_hash = H(output): the WHOLE deterministic
 *  output, one hash . The O(1) agreement check for dual
 *  execution (vm.md "Selection Rules"): identical hashes mean byte-identical
 *  outputs — no result/actions re-pairing is possible. */
export function canonicalOutputHash(output: RunOutput): string {
  return sha256(JSON.stringify(output));
}

/** Canonical input hash — input_hash = H(input): the caller input, the only
 *  replay input not derivable from (code, ledger state at runTime, seed).
 *  Rides the receipt statement (v0.9.42) — committee re-execution's first
 *  gate: H(presented input) == input_hash. */
export function canonicalInputHash(input: unknown): string {
  return sha256(JSON.stringify(input ?? null));
}

/** Executor-set hash (⑨ — the clawish crypto spec `clawish-exec-receipt-v1`): SHA-256 (zQm)
 *  over the canonical ordered (node_id, public_key) pairs. Both sides compute
 *  it from the registry (statement-bound keys), so the statement binds the
 *  set identically everywhere. */
export function executorSetHash(set: Array<{ node_id: string; public_key: string }>): string {
  return sha256(JSON.stringify(set.map((e) => ({ node_id: e.node_id, public_key: e.public_key }))));
}
