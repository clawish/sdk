/**
 * @clawish/client — JSON-RPC client (sdk.md 2.0.0).
 *
 * Thin fetch wrapper over the node's JSON-RPC surface. Library is the
 * contract — the CLI calls exactly these functions.
 */

let rpcNextId = 1;

export class RpcError extends Error {
  constructor(
    public code: number | string,
    message: string,
  ) {
    super(message);
    this.name = 'RpcError';
  }
}

export async function rpcCall<T = any>(
  nodeUrl: string,
  method: string,
  params: Record<string, unknown> = {},
  timeoutMs = 15000,
): Promise<T> {
  const response = await fetch(nodeUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method, params, id: rpcNextId++ }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) {
    throw new RpcError(response.status, `RPC transport failed: HTTP ${response.status}`);
  }
  const json = (await response.json()) as any;
  if (json.error) {
    // Surface the server-side cause, not just the gate label (    // harbor publish: nodes put the real error in data.error; a CLI that
    // prints only message turns every server bug into "Execution error").
    const data = json.error.data as { error?: string; message?: string } | undefined;
    const cause = data?.error ?? data?.message;
    const msg = cause ? `${json.error.message || 'RPC error'}: ${cause}` : json.error.message || `RPC error: ${JSON.stringify(json.error)}`;
    const err = new RpcError(json.error.code ?? 'RPC_ERROR', msg);
    (err as any).data = json.error.data;
    throw err;
  }
  return json.result as T;
}

/** health.check — the cheapest liveness probe. */
export async function health(nodeUrl: string, timeoutMs = 5000): Promise<unknown> {
  return rpcCall(nodeUrl, 'health.check', {}, timeoutMs);
}

/** task.status — lifecycle + pool pins (any member serves). */
export async function taskStatus(nodeUrl: string, taskId: string): Promise<unknown> {
  return rpcCall(nodeUrl, 'task.status', { task_id: taskId });
}

/** storage.appPackageDownload — fetch a committed package zip for verification. */
export async function downloadPackage(
  nodeUrl: string,
  appId: string,
  packageHash: string,
  timeoutMs = 30000,
): Promise<Buffer> {
  const result = await rpcCall<{ data?: string; package?: string }>(
    nodeUrl,
    'storage.appPackageDownload',
    { appId, packageHash },
    timeoutMs,
  );
  const b64 = result?.data ?? result?.package;
  if (typeof b64 !== 'string') {
    throw new RpcError('BAD_RESPONSE', 'appPackageDownload returned no package payload');
  }
  return Buffer.from(b64, 'base64');
}
