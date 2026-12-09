/**
 * Outbound-request commitments (vm.md "Run records" — `outbound_requests`).
 *
 * An out-run `request` action's authority to dispatch is made ledger-verifiable
 * by committing {request_id, body_hash} to the run record in the SAME write set
 * (validator-witnessed). This module owns the canonical derivation:
 *
 *   - request_id: minted in-run by the sandbox = (runId, actionSeq) —
 *     deterministic, replay-stable.
 *   - body_hash: SHA-256 over the canonical AUTHORED request line
 *     `method:host:path:body` (spec wording) — computed from the authored
 *     action, PRE secret-resolution ({{secrets.*}} are plain literals at this
 *     stage; the node resolves them only at dispatch, and then ALSO sends
 *     X-Clawish-Authored-Body-Hash so the receiver can still match this hash).
 *
 * The line is receiver-recomputable: method, host, path, and body are all
 * present on the delivered HTTP request. Bodies are serialized with a
 * key-order-independent canonical JSON (recursively sorted object keys), so a
 * receiver that re-serializes a parsed body derives the identical hash.
 */

import { sha256 } from './hash.js';
import type { VmAction } from './types.js';

/** One run-record commitment for an outbound recorded request. */
export interface OutboundRequestCommitment {
  request_id: string;
  body_hash: string;
}

/** Canonical JSON: key-order-independent (sorted object keys), array-order-preserving. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'number' || typeof value === 'boolean') {
    return JSON.stringify(value) ?? 'null';
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(v => canonicalJson(v)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    const parts = keys.map(k => `${JSON.stringify(k)}:${canonicalJson((value as Record<string, unknown>)[k])}`);
    return `{${parts.join(',')}}`;
  }
  // undefined / functions / symbols cannot cross JSON anyway — normalize to null.
  return 'null';
}

/**
 * The canonical AUTHORED request line: `method:host:path:body` (spec wording).
 * - method: uppercased (sandbox already uppercases before recording)
 * - host+path: from the authored URL (port included when non-default)
 * - body: canonicalJson of the authored body; absent body → empty string
 * Headers are deliberately NOT hashed: the receiver-side check (node.md §F20
 * step 5) verifies content via the body; header coverage rides the dispatch
 * signature's provenance line instead.
 */
export function authoredRequestLine(action: VmAction): string {
  const d = (action.data ?? {}) as { url?: string; method?: string; body?: unknown };
  let host = '';
  let path = '';
  try {
    const u = new URL(String(d.url ?? ''));
    host = u.host.toLowerCase();
    path = u.pathname === '' ? '/' : u.pathname;
  } catch {
    // The sandbox already validated the URL before recording; an unparseable
    // line here means the action never passed the gate — hash the raw url.
    host = String(d.url ?? '');
  }
  const method = String(d.method ?? 'POST').toUpperCase();
  const bodyJson = d.body === undefined ? '' : canonicalJson(d.body);
  return `${method}:${host}${path}:${bodyJson}`;
}

/** body_hash over the canonical authored request line. */
export function authoredRequestHash(action: VmAction): string {
  return sha256(authoredRequestLine(action));
}

/**
 * Derive the run record's `outbound_requests` commitments from the resolved
 * run's action list (the winning output on AGREE or adjudicated runs; failed
 * runs never dispatch, so callers omit them there). Only `request` actions
 * produce commitments.
 */
export function outboundRequestsOf(actions: VmAction[] | undefined | null): OutboundRequestCommitment[] {
  const out: OutboundRequestCommitment[] = [];
  for (const a of actions ?? []) {
    if (a.kind !== 'request') continue;
    out.push({ request_id: a.requestId ?? '', body_hash: authoredRequestHash(a) });
  }
  return out;
}
