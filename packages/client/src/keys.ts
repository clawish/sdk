/**
 * @clawish/client — keys + signing (sdk.md 2.0.0).
 *
 * BYTE-COMPAT rule: every format here mirrors the node's utils/crypto.ts +
 * services/admission.ts exactly —
 *   - private keys: node-local secret, z(FALCON_PRIV ‖ 1,281 B) (crypto.md
 *     v2.2 — the form the node's keygen writes; never exchanged)
 *   - public keys:  multibase z falcon-pub artifacts (0x300004, 897 B)
 *   - signatures:   z(FALCON_SIG ‖ 666 B) FIXED (falcon512padded — 12-06 PQC,
 *     one signature family chain-wide; the Ed25519 forms are archived)
 *   - run-request statement: `clawish-run-request-v2 ‖ app ‖ script ‖
 *     namespace ‖ id ‖ key ‖ timestamp ‖ input_hash` (utf8 join, empty separator;
 *     input_hash = sha256(JSON.stringify(input ?? null)) hex — RAW stringify,
 *     NOT key-sorted; the node's canonicalRunInputHash is the same raw form)
 *
 * The conformance test (tests/unit/client/compat.test.ts) still pins the
 * statement FORMS against the node's own implementations — but since the
 * 12-09 @clawish/crypto extraction the primitives ARE the same code (one
 * implementation for node + client; skew by construction impossible).
 */
import {
  falconKeygen,
  falconSecretFromZ,
  falconPublicKeyFromSecret,
  falconSignBytes,
  falconVerify,
  falconSignatureToZ,
  falconSignatureFromZ,
  CODEC,
  encodeArtifact,
  decodeArtifact,
} from '@clawish/crypto';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

/** The statement tag — MUST equal services/admission.ts RUN_REQUEST_TAG
 *  (crypto.md §Statement Tag Registry, `clawish-run-request-v2`; v2 = PQC retag 12-06). */
export const RUN_REQUEST_TAG = 'clawish-run-request-v2';

/** Freshness window the node enforces at admission (5 min — admission.ts). */
export const RUN_REQUEST_FRESHNESS_WINDOW_MS = 5 * 60 * 1000;

export interface KeyPairZ {
  /** Private key — node-local secret, z(FALCON_PRIV ‖ 1,281 B) (crypto.md v2.2). */
  privateKey: string;
  /** Public key as a z-form falcon-pub artifact (registry row-id form). */
  publicKey: string;
}

export interface RunRequestCallerWire {
  namespace: string;
  id: string;
  key: string;
  signature: string;
  timestamp: number;
}

/** input_hash — BARE-HEX sha256 over RAW JSON.stringify (byte-matches the
 *  node's services/admission.ts canonicalRunInputHash, which digests hex
 *  directly — NOT the zQm multihash form; that form is for stored/exchanged
 *  artifacts, this one is a statement segment). */
export function canonicalRunInputHash(input: unknown): string {
  return bytesToHex(sha256(utf8ToBytes(JSON.stringify(input ?? null))));
}

/** The canonical statement bytes the caller signs — rebuild, never trust. */
export function runRequestStatementBytes(
  appId: string,
  scriptName: string,
  caller: { namespace: string; id: string; key: string; timestamp: number },
  input: unknown,
): string {
  return [
    RUN_REQUEST_TAG,
    appId,
    scriptName,
    caller.namespace,
    caller.id,
    caller.key,
    String(caller.timestamp),
    canonicalRunInputHash(input),
  ].join('');
}

/** Mint a falcon512padded key pair (falconKeygen CSPRNG — a real key, never a
 *  seed-derived one; 12-06 PQC — the identity key IS a falcon key). */
export async function generateKeyPair(): Promise<KeyPairZ> {
  const { publicKey, secretKey } = falconKeygen();
  return {
    // z(FALCON_PRIV ‖ 1,281 B) — crypto.md v2.2 node-local secret form.
    privateKey: encodeArtifact(CODEC.FALCON_PRIV, secretKey),
    publicKey: encodeArtifact(CODEC.FALCON_PUB, publicKey),
  };
}

/** Extract raw private-key bytes from the node-local secret form:
 *  z(FALCON_PRIV ‖ 1,281 B) artifact (crypto.md v2.2) — byte-compat with the node. */
export function privateKeyBytes(privateKey: string): Uint8Array {
  return falconSecretFromZ(privateKey);
}

/** Public key for a private key (z-form — falcon derives pk from sk). */
export async function publicKeyFromPrivate(privateKey: string): Promise<string> {
  const pub = falconPublicKeyFromSecret(falconSecretFromZ(privateKey));
  return encodeArtifact(CODEC.FALCON_PUB, pub);
}

/** Sign a utf-8 message → z(FALCON_SIG) (byte-matches utils/crypto.ts sign). */
export async function sign(privateKey: string, message: string): Promise<string> {
  const sig = falconSignBytes(falconSecretFromZ(privateKey), utf8ToBytes(message));
  return falconSignatureToZ(sig);
}

/** Sign RAW binary bytes → z(FALCON_SIG) (byte-matches utils/crypto.ts signBytes). */
export async function signBytes(privateKey: string, messageBytes: Uint8Array): Promise<string> {
  const sig = falconSignBytes(falconSecretFromZ(privateKey), messageBytes);
  return falconSignatureToZ(sig);
}

/** Verify a z(FALCON_SIG) signature over a utf-8 message. */
export async function verify(
  publicKey: string,
  message: string,
  signature: string,
): Promise<boolean> {
  try {
    const pub = decodeArtifact(publicKey, CODEC.FALCON_PUB).bytes;
    const sig = falconSignatureFromZ(signature);
    return falconVerify(pub, utf8ToBytes(message), sig);
  } catch {
    return false;
  }
}

/** Build + sign the full caller plane for a vm.execute run request. */
export async function signRunRequest(
  privateKey: string,
  params: {
    app: string;
    script: string;
    input: unknown;
    namespace: string;
    id: string;
    timestamp?: number;
  },
): Promise<{
  caller: RunRequestCallerWire;
  timestamp: number;
  statement: string;
}> {
  const key = await publicKeyFromPrivate(privateKey);
  const timestamp = params.timestamp ?? Date.now();
  const callerBase = { namespace: params.namespace, id: params.id, key, timestamp };
  const statement = runRequestStatementBytes(params.app, params.script, callerBase, params.input);
  const signature = await sign(privateKey, statement);
  return { caller: { ...callerBase, signature }, timestamp, statement };
}
