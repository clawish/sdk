/**
 * @clawish/client — the public API (sdk.md).
 *
 * The library defines behavior; the `clawish` CLI (@clawish/cli) is a convenience wrapper over
 * exactly these functions. Every wire format mirrors the node (keys.ts
 * byte-compat rule). Publish + app-key flows are library functions too (§5.1)
 * — CI/publish bots import them directly, no CLI required.
 */
import { rpcCall, health, taskStatus, RpcError } from './rpc.js';
import {
  generateKeyPair as genKeypair,
  publicKeyFromPrivate,
  privateKeyBytes,
  sign,
  signBytes,
  verify,
  signRunRequest,
  runRequestStatementBytes,
  canonicalRunInputHash,
  RUN_REQUEST_TAG,
  type KeyPairZ,
  type RunRequestCallerWire,
} from './keys.js';
import { verifyPackage, dryRun, type PackageVerification, type DryRunOptions } from './verify.js';
import {
  publishPackage,
  contactStage,
  buildAppPackage,
  resolveApp,
  lintManifest,
  lintScriptCode,
  PublishError,
  type PublishOptions,
  type PublishResult,
  type PublishManifest,
  type BuiltPackage,
  type RpcFn,
} from './publish.js';
import {
  appKeyList,
  appKeyAdd,
  appKeyRevoke,
  appKeyRecover,
  resolveAppById,
  type AppKeyRow,
} from './app-keys.js';

export { rpcCall, health, taskStatus, RpcError };
export {
  genKeypair as generateKeyPair,
  publicKeyFromPrivate,
  privateKeyBytes,
  sign,
  signBytes,
  verify,
  signRunRequest,
  runRequestStatementBytes,
  canonicalRunInputHash,
  RUN_REQUEST_TAG,
};
export type { KeyPairZ, RunRequestCallerWire };
export { verifyPackage, dryRun };
export type { PackageVerification, DryRunOptions };
export {
  publishPackage,
  contactStage,
  buildAppPackage,
  resolveApp,
  lintManifest,
  lintScriptCode,
  PublishError,
  appKeyList,
  appKeyAdd,
  appKeyRevoke,
  appKeyRecover,
  resolveAppById,
};
export type {
  PublishOptions,
  PublishResult,
  PublishManifest,
  BuiltPackage,
  RpcFn,
  AppKeyRow,
};

export interface ClientOptions {
  /** Node endpoint (e.g. http://node1.clawnode.com:9000). */
  nodeUrl: string;
  /** Optional default caller identity (namespace:id) for run requests. */
  caller?: { namespace: string; id: string };
  /** Optional default private key — z(0x1300 falcon-priv ‖ 1,281 B) (the clawish crypto spec v2.2) — for signing. */
  privateKey?: string;
  timeoutMs?: number;
}

export class Client {
  constructor(public readonly opts: ClientOptions) {}

  private requireKey(): string {
    if (!this.opts.privateKey) {
      throw new Error('Client: privateKey required for signed operations (set opts.privateKey)');
    }
    return this.opts.privateKey;
  }

  // ── reads ──

  health() {
    return health(this.opts.nodeUrl, this.opts.timeoutMs ?? 5000);
  }

  taskStatus(taskId: string) {
    return taskStatus(this.opts.nodeUrl, taskId);
  }

  /** Generic JSON-RPC escape hatch (the surface evolves; this never blocks). */
  call<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return rpcCall<T>(this.opts.nodeUrl, method, params, this.opts.timeoutMs ?? 15000);
  }

  // ── verification (sdk.md §5 ladder) ──

  /** Tier-2: fetch + recompute + compare the committed package. */
  verifyPackage(appId: string, expectedHash: string) {
    return verifyPackage(this.opts.nodeUrl, appId, expectedHash);
  }

  // ── publish flow (sdk.md §5.1) ──

  /** Full publish: lint → package → sign → vm.execute(apphub, publish). */
  publish(packageDir: string, opts: Omit<PublishOptions, never>) {
    return publishPackage(this.opts.nodeUrl, packageDir, { timeoutMs: this.opts.timeoutMs, ...opts });
  }

  /** Read-only: resolve an app row by name (null if unregistered). */
  resolveApp(app: string) {
    return resolveApp(this.opts.nodeUrl, app);
  }

  /** App key management (apphub key.js — OTP stays a caller/CLI concern). */
  appKeyList(app: string) {
    return appKeyList(this.opts.nodeUrl, app);
  }
  appKeyAdd(app: string, publicKey: string, extra?: Record<string, unknown>) {
    return appKeyAdd(this.opts.nodeUrl, app, publicKey, { extra, timeoutMs: this.opts.timeoutMs });
  }
  appKeyRevoke(app: string, keyId: string, extra?: Record<string, unknown>) {
    return appKeyRevoke(this.opts.nodeUrl, app, keyId, { extra, timeoutMs: this.opts.timeoutMs });
  }
  appKeyRecover(app: string, newPublicKey: string, extra?: Record<string, unknown>) {
    return appKeyRecover(this.opts.nodeUrl, app, newPublicKey, { extra, timeoutMs: this.opts.timeoutMs });
  }

  // ── runs ──

  /**
   * Submit a signed run request (the caller plane — services/admission.ts
   * byte-compat). `mode` defaults to the node's default placement.
   */
  async run(params: {
    app: string;
    script: string;
    input: unknown;
    mode?: 'solo' | 'delegated';
    timestamp?: number;
  }): Promise<any> {
    const key = this.requireKey();
    const namespace = this.opts.caller?.namespace ?? 'id';
    const id = this.opts.caller?.id;
    if (!id) throw new Error('Client: caller.id required for run (set opts.caller.id)');
    const { caller, timestamp } = await signRunRequest(key, {
      app: params.app,
      script: params.script,
      input: params.input,
      namespace,
      id,
      timestamp: params.timestamp,
    });
    return rpcCall(
      this.opts.nodeUrl,
      'vm.execute',
      {
        app: params.app,
        script: params.script,
        input: params.input,
        mode: params.mode,
        caller_namespace: caller.namespace,
        caller_id: caller.id,
        caller_key: caller.key,
        caller_signature: caller.signature,
        timestamp,
      },
      this.opts.timeoutMs ?? 15000,
    );
  }
}
export default Client;
