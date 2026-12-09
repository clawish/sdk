/**
 * @clawish/client — app key management (sdk.md 0.1.1 §5.1).
 *
 * Thin library wrappers over apphub's key.js VM script (action:
 * add | revoke | recover) plus the read path (ledger.query on the keys
 * table). Byte-compatible with clawnode's `app key` commands — same input
 * block, same existingQuery templating. OTP 2FA is NODE infra enforced at
 * the vm.execute gate (key.js header: "verifies OTP 2FA before invoking —
 * auth is node infra") — callers that hit an OTP-gated node add the OTP
 * params per that node's policy; the library passes through any extra
 * fields via opts.extra (prompt handling stays a CLI concern).
 */
import { rpcCall } from './rpc.js';
import type { RpcFn } from './publish.js';

export interface AppKeyRow {
  key_id?: string;
  keyId?: string;
  public_key?: string;
  publicKey?: string;
  status: string;
}

/** Resolve an app by name or ULID (read-only ledger query). */
export async function resolveAppById(
  nodeUrl: string,
  app: string,
  rpc?: RpcFn,
): Promise<{ appId: string; appName: string; row: Record<string, any> } | null> {
  const call: RpcFn = rpc ?? ((m, p) => rpcCall(nodeUrl, m, p as Record<string, unknown>));
  const result = await call('ledger.query', { table: 'info', filters: { app_name: app }, limit: 1 });
  if (result?.error) throw new Error(result.error.message ?? 'ledger.query failed');
  const rows = result?.entries || [];
  if (rows.length === 0) return null;
  const row = rows[0];
  return { appId: row.app_id || row.appId, appName: row.app_name || row.appName, row };
}

/** List the key rows for an app (by name or ULID). */
export async function appKeyList(
  nodeUrl: string,
  app: string,
  opts: { rpc?: RpcFn } = {},
): Promise<AppKeyRow[]> {
  const call: RpcFn = opts.rpc ?? ((m, p) => rpcCall(nodeUrl, m, p as Record<string, unknown>));
  const resolved = await resolveAppById(nodeUrl, app, opts.rpc);
  if (!resolved) throw new Error(`App not found: ${app}`);
  const result = await call('ledger.query', { table: 'keys', filters: { app_id: resolved.appId } });
  if (result?.error) throw new Error(result.error.message ?? 'ledger.query failed');
  return (result?.entries || []) as AppKeyRow[];
}

/** The apphub key.js wire input (one script routes add|revoke|recover). */
export interface AppKeyExecuteOptions {
  extra?: Record<string, unknown>;
  rpc?: RpcFn;
  timeoutMs?: number;
}

/** Shared vm.execute(apphub, key) submission with the standard existingQuery block. */
async function keyExecute(
  nodeUrl: string,
  input: Record<string, unknown>,
  rpc?: RpcFn,
  timeoutMs?: number,
): Promise<Record<string, any>> {
  const call: RpcFn = rpc ?? ((m, p) => rpcCall(nodeUrl, m, p as Record<string, unknown>, timeoutMs ?? 15000));
  const result = await call('vm.execute', {
    app: 'apphub',
    script: 'key',
    input: {
      ...input,
      existingQuery: {
        app: { table: 'info', filters: { app_id: input.app_id } },
        keys: { table: 'keys', filters: { app_id: input.app_id } },
      },
    },
  } as unknown as Record<string, unknown>);
  if (result?.error) throw new Error(result.error.message ?? 'vm.execute failed');
  // Wire shape (v1.2.15): the script decision sits at result.result.
  const decision = result?.result;
  if (decision?.valid === false) throw new Error(decision.error ?? 'apphub rejected the key operation');
  return decision ?? {};
}

/** Add a key to an app (public key = z-form falcon-pub). */
export async function appKeyAdd(
  nodeUrl: string,
  app: string,
  publicKey: string,
  opts: AppKeyExecuteOptions = {},
): Promise<{ keyId?: string; raw: Record<string, any> }> {
  const resolved = await resolveAppById(nodeUrl, app, opts.rpc);
  if (!resolved) throw new Error(`App not found: ${app}`);
  const decision = await keyExecute(
    nodeUrl,
    { action: 'add', app_id: resolved.appId, public_key: publicKey, timestamp: Date.now(), ...(opts.extra || {}) },
    opts.rpc,
    opts.timeoutMs,
  );
  return { keyId: decision?.key_id, raw: decision };
}

/** Revoke a key from an app by key_id. */
export async function appKeyRevoke(
  nodeUrl: string,
  app: string,
  keyId: string,
  opts: AppKeyExecuteOptions = {},
): Promise<{ keyId?: string; raw: Record<string, any> }> {
  const resolved = await resolveAppById(nodeUrl, app, opts.rpc);
  if (!resolved) throw new Error(`App not found: ${app}`);
  const decision = await keyExecute(
    nodeUrl,
    { action: 'revoke', app_id: resolved.appId, key_id: keyId, timestamp: Date.now(), ...(opts.extra || {}) },
    opts.rpc,
    opts.timeoutMs,
  );
  return { keyId: decision?.key_id || keyId, raw: decision };
}

/** Recover app access with a new public key (email OTP flow — node infra). */
export async function appKeyRecover(
  nodeUrl: string,
  app: string,
  newPublicKey: string,
  opts: AppKeyExecuteOptions = {},
): Promise<{ keyId?: string; raw: Record<string, any> }> {
  const resolved = await resolveAppById(nodeUrl, app, opts.rpc);
  if (!resolved) throw new Error(`App not found: ${app}`);
  const decision = await keyExecute(
    nodeUrl,
    { action: 'recover', app_id: resolved.appId, public_key: newPublicKey, timestamp: Date.now(), ...(opts.extra || {}) },
    opts.rpc,
    opts.timeoutMs,
  );
  return { keyId: decision?.key_id, raw: decision };
}
