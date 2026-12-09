/**
 * Smart App package format — VM-OWNED (moved from src/vm/storage.ts, sdk.md 2.0.0).
 *
 * The zip writer/reader, Merkle filemeta, package hash, and manifest/schema
 * parse gates live HERE so node and client compute BYTE-IDENTICAL artifacts:
 * packageHash is the determinism anchor for publish + verify, and any client
 * (verify tier) must be able to reproduce it from the same bytes. Node
 * consumers re-import through src/vm/storage.ts (unchanged import paths).
 *
 * Storage backends (S3), caches, and download queues stay node-side — this
 * file is the pure format layer. Zero network, zero storage.
 */
import * as zlib from 'node:zlib';
import { sha256 } from './hash.js';
import { validateAppSchema, validateAppManifest, type Capability, type AppSchema } from './definition.js';
import type { ScriptInfo } from './types.js';
import { DEFAULT_CONFIG } from './types.js';


/**
 * App package contents (unzipped)
 */
export interface AppPackage {
  /** Parsed manifest.json */
  appDef?: {
    name: string;
    version: string;
    description?: string;
    scripts: Array<{
      name: string;
      file: string;
      hash: string;
      capabilities?: string[];
      deterministic?: boolean;
      uniqueness?: boolean;
      /** Mode-gate consent (vm.md §Placement) — present in the manifest JSON as
       *  `solo: true`; parsed into ScriptInfo for the placement gate. */
      solo?: boolean;
      /** Outbound-request allowlist (Smart App Spec §2.5) — required with the
       *  `request` capability; threaded into ScriptInfo for the sandbox gate
       *  and the F20 relay re-check. */
      allowedUrls?: string[];
      description?: string;
    }>;
    capabilities?: Capability[];
    metadata?: Record<string, unknown>;
  };
  /** Parsed standalone schema.json (the app's data contract) — Schema Standard. */
  schema?: AppSchema;
  /** Script code mapped by script name */
  scripts: Map<string, { code: string; hash: string }>;
}

// =============================================================================
// Package creation (zipping)
// =============================================================================

/**
 * Create a zip buffer from app files
 * Simple zip implementation using Node.js zlib (no external deps)
 * 
 * Zip format: [local file headers]...[central directory]...[end of central directory]
 */
/**
 * Low-level zip writer: packs a file set into a deflate zip.
 * No Merkle filemeta is generated here — callers decide whether to add it.
 */
function writePlainZip(allFiles: Map<string, Buffer>): Buffer {
  const localHeaders: Buffer[] = [];
  const centralHeaders: Buffer[] = [];
  let offset = 0;

  const now = new Date();
  const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
  const dosDate = (((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;

  for (const [filename, content] of allFiles) {
    // Local file header
    const filenameBytes = Buffer.from(filename, 'utf-8');
    const crc32 = computeCrc32(content);
    
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);   // Local file header signature
    localHeader.writeUInt16LE(20, 4);            // Version needed
    localHeader.writeUInt16LE(0, 6);             // General purpose bit flag
    localHeader.writeUInt16LE(8, 8);             // Compression method (deflate)
    localHeader.writeUInt16LE(dosTime, 10);      // Last mod time
    localHeader.writeUInt16LE(dosDate, 12);      // Last mod date
    localHeader.writeUInt32LE(crc32, 14);        // CRC-32
    localHeader.writeUInt32LE(content.length, 18); // Compressed size (placeholder)
    localHeader.writeUInt32LE(content.length, 22); // Uncompressed size
    localHeader.writeUInt16LE(filenameBytes.length, 26); // Filename length
    localHeader.writeUInt16LE(0, 28);            // Extra field length

    // Compress the content
    const compressed = zlib.deflateRawSync(content);

    // Update compressed size in data descriptor
    const dataDescriptor = Buffer.alloc(16);
    dataDescriptor.writeUInt32LE(0x08074b50, 0); // Data descriptor signature
    dataDescriptor.writeUInt32LE(crc32, 4);
    dataDescriptor.writeUInt32LE(compressed.length, 8);
    dataDescriptor.writeUInt32LE(content.length, 12);

    // Update local header compressed size
    localHeader.writeUInt32LE(compressed.length, 18);

    const localEntry = Buffer.concat([localHeader, filenameBytes, compressed, dataDescriptor]);
    localHeaders.push(localEntry);

    // Central directory header
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);  // Central directory signature
    centralHeader.writeUInt16LE(20, 4);           // Version made by
    centralHeader.writeUInt16LE(20, 6);           // Version needed
    centralHeader.writeUInt16LE(0, 8);            // General purpose bit flag
    centralHeader.writeUInt16LE(8, 10);           // Compression method
    centralHeader.writeUInt16LE(dosTime, 12);     // Last mod time
    centralHeader.writeUInt16LE(dosDate, 14);     // Last mod date
    centralHeader.writeUInt32LE(crc32, 16);       // CRC-32
    centralHeader.writeUInt32LE(compressed.length, 20); // Compressed size
    centralHeader.writeUInt32LE(content.length, 24);    // Uncompressed size
    centralHeader.writeUInt16LE(filenameBytes.length, 28); // Filename length
    centralHeader.writeUInt16LE(0, 30);           // Extra field length
    centralHeader.writeUInt16LE(0, 32);           // File comment length
    centralHeader.writeUInt16LE(0, 34);           // Disk number start
    centralHeader.writeUInt16LE(0, 36);           // Internal file attributes
    centralHeader.writeUInt32LE(0, 38);           // External file attributes
    centralHeader.writeUInt32LE(offset, 42);      // Relative offset of local header

    centralHeaders.push(Buffer.concat([centralHeader, filenameBytes]));
    offset += localEntry.length;
  }

  // End of central directory
  const centralDirOffset = offset;
  const centralDirSize = centralHeaders.reduce((sum, h) => sum + h.length, 0);
  
  const endRecord = Buffer.alloc(22);
  endRecord.writeUInt32LE(0x06054b50, 0);        // End of central directory signature
  endRecord.writeUInt16LE(0, 4);                  // Disk number
  endRecord.writeUInt16LE(0, 6);                  // Disk with central directory
  endRecord.writeUInt16LE(allFiles.size, 8);         // Number of entries on this disk
  endRecord.writeUInt16LE(allFiles.size, 10);        // Total entries
  endRecord.writeUInt32LE(centralDirSize, 12);    // Size of central directory
  endRecord.writeUInt32LE(centralDirOffset, 16);  // Offset of central directory
  endRecord.writeUInt16LE(0, 20);                 // Comment length

  return Buffer.concat([...localHeaders, ...centralHeaders, endRecord]);
}

/**
 * Pack a raw file set into a zip (no Merkle filemeta).
 * Used for generic attachment staging — the app decides what the files mean.
 */
export function packAttachmentsZip(files: Map<string, Buffer>): Buffer {
  return writePlainZip(files);
}

/**
 * Create a Smart App package zip (app package attached to apphub publish).
 * Builds a Merkle tree over content files; the root becomes packageHash and
 * is stored in filemeta.json so any single file can be verified against the
 * on-chain root. filemeta.json is auto-generated and system-reserved.
 */
export function createAppPackageZip(files: Map<string, Buffer>): Buffer {
  // filemeta.json is system-reserved and auto-generated — developers must not ship it.
  if (files.has('filemeta.json')) {
    throw new Error('filemeta.json is reserved for system use (auto-generated Merkle proofs) and cannot be included in the package');
  }

  // Build a Merkle tree over the content files. The root becomes packageHash,
  // so the package hash IS the top of the Merkle tree (content-addressed, no
  // separate on-chain filemeta hash needed). filemeta.json stores each file's
  // leaf hash + proof path, allowing any single extracted file to be verified
  // against the on-chain root without re-downloading the zip.
  const entries: Array<{ name: string; hash: string }> = [];
  for (const [name, content] of files) {
    if (name.includes('__MACOSX')) continue;
    entries.push({ name, hash: sha256(content) });
  }
  const { root, proofs } = buildMerkleTree(entries);
  const fileMeta: FileMeta = { root, files: {} };
  for (const e of entries) {
    fileMeta.files[e.name] = { hash: e.hash, proof: proofs[e.name] };
  }
  const fileMetaBuf = Buffer.from(JSON.stringify(fileMeta, null, 2), 'utf-8');
  const allFiles = new Map(files);
  allFiles.set('filemeta.json', fileMetaBuf);

  return writePlainZip(allFiles);
}

/**
 * One sibling step in a Merkle proof path.
 * `left` = true means the sibling is the LEFT child (current node is right).
 */
export interface MerkleProofStep {
  sibling: string; // sha256 hash of the sibling node
  left: boolean;
}

/**
 * Per-file entry in filemeta.json: the file's leaf hash + its Merkle proof
 * (sibling hashes to walk from leaf up to the root).
 */
export interface FileMetaEntry {
  hash: string;
  proof: MerkleProofStep[];
}

/**
 * filemeta.json content: root = packageHash (Merkle root), files = each
 * file's leaf hash + proof path. Auto-generated at publish, system-reserved.
 */
export interface FileMeta {
  root: string;
  files: Record<string, FileMetaEntry>;
}

/**
 * Build a deterministic binary Merkle tree over sorted leaves.
 * Leaves = sha256(file content); internal = sha256(left || right); root = top.
 * Returns the root and a proof path for every leaf (sibling hashes + side).
 */
function buildMerkleTree(entries: Array<{ name: string; hash: string }>): { root: string; proofs: Record<string, MerkleProofStep[]> } {
  if (entries.length === 0) {
    throw new Error('Cannot build Merkle tree from empty file set');
  }
  // Sort by name for determinism
  const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));
  const n = sorted.length;
  // Pad leaves to a power of two (duplicate last leaf) for a full binary tree
  let size = 1;
  while (size < n) size <<= 1;
  const leaves: string[] = [];
  const indexOf = new Map<string, number>();
  for (let i = 0; i < size; i++) {
    const src = i < n ? i : n - 1;
    leaves.push(sorted[src].hash);
    if (i < n) indexOf.set(sorted[i].name, i);
  }

  // Build levels bottom-up
  let level = leaves;
  const levels: string[][] = [level];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(sha256(level[i], level[i + 1]));
    }
    levels.push(next);
    level = next;
  }
  const root = levels[levels.length - 1][0];

  // Compute proof for each leaf
  const proofs: Record<string, MerkleProofStep[]> = {};
  for (const e of sorted) {
    let idx = indexOf.get(e.name)!;
    const proof: MerkleProofStep[] = [];
    for (const lvl of levels) {
      if (lvl.length === 1) break;
      const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
      proof.push({ sibling: lvl[siblingIdx], left: idx % 2 === 1 });
      idx = Math.floor(idx / 2);
    }
    proofs[e.name] = proof;
  }
  return { root, proofs };
}

/**
 * Verify a leaf against the Merkle root using its proof path.
 */
export function verifyMerkleProof(leafHash: string, proof: MerkleProofStep[], root: string): boolean {
  let cur = leafHash;
  for (const step of proof) {
    cur = step.left ? sha256(step.sibling, cur) : sha256(cur, step.sibling);
  }
  return cur === root;
}

/**
 * Parse filemeta.json from a zip (auto-generated Merkle proofs).
 * Returns null if absent or malformed.
 */
export function readFileMeta(zipBuffer: Buffer): FileMeta | null {
  const files = extractZipFiles(zipBuffer);
  for (const [filename, content] of files) {
    if (filename === 'filemeta.json') {
      try {
        return JSON.parse(content.toString('utf-8')) as FileMeta;
      } catch { /* malformed filemeta.json — treat as absent */ }
    }
  }
  return null;
}

/**
 * Simple CRC-32 implementation
 */
function computeCrc32(buf: Buffer): number {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xEDB88320 : 0);
    }
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

/**
 * Compute package hash from zip buffer.
 * Returns the Merkle root of the content files (EXCLUDING the derived
 * filemeta.json), in hex:sha256 format. This is content-addressed — the
 * package hash IS the top of the Merkle tree, so no separate on-chain
 * per-file hash is needed; any single file can be verified against this root.
 */
export function computePackageHash(zipBuffer: Buffer): string {
  const files = extractZipFiles(zipBuffer);
  const entries: Array<{ name: string; hash: string }> = [];
  for (const [name, content] of files) {
    if (name === 'filemeta.json') continue; // derived artifact, not content
    if (name.includes('__MACOSX')) continue;
    entries.push({ name, hash: sha256(content) });
  }
  const { root } = buildMerkleTree(entries);
  return root;
}

/**
 * Compute app hash from app JSON string
 * Returns hex:sha256 format
 */
export function computeManifestHash(manifestJsonStr: string): string {
  return sha256(manifestJsonStr);
}

// =============================================================================
// Zip parsing
// =============================================================================

/**
 * Parse a zip buffer into AppPackage
 * Extracts manifest.json and all .js files
 */
export function parseAppPackageZip(zipBuffer: Buffer): AppPackage {
  const files = extractZipFiles(zipBuffer);
  
  // Find manifest.json
  let manifestJsonStr: string | null = null;
  for (const [filename, content] of files) {
    if (filename === 'manifest.json' || filename.endsWith('/manifest.json')) {
      manifestJsonStr = content.toString('utf-8');
      break;
    }
  }
  
  if (!manifestJsonStr) {
    throw new Error('manifest.json not found in app package');
  }
  
  const appDef = JSON.parse(manifestJsonStr);

  // Find the standalone schema.json (the app's data contract). Its root IS the
  // schema object — there is no `schema` wrapper key (Schema Standard v0.1.23).
  let schema: AppSchema | undefined;
  for (const [filename, content] of files) {
    if (filename === 'schema.json' || filename.endsWith('/schema.json')) {
      schema = JSON.parse(content.toString('utf-8'));
      break;
    }
  }

  // Validate the app's declared data schema at ingest —
  // this is the AppHub publish gate (authoritative). CLI local validation uses
  // the SAME validator; an invalid schema is rejected here before a bundle can
  // reach the ledger.
  validateAppSchema(schema);

  // Manifest gate (v2.7.1 — external profile + encrypt_grants): same publish
  // gate, validated against the package's own schema.
  validateAppManifest(appDef, schema);
  
  // Extract scripts
  const scripts = new Map<string, { code: string; hash: string }>();
  for (const [filename, content] of files) {
    if (filename.endsWith('.js') && !filename.includes('__MACOSX')) {
      // Get script name from filename (e.g., "scripts/register.js" → "register")
      const basename = filename.replace(/^.*\//, '').replace(/\.js$/, '');
      scripts.set(basename, {
        code: content.toString('utf-8'),
        // hash the raw bytes (sha256(content)), NOT the hex string — this must
        // equal the Merkle leaf hash used by computePackageHash/filemeta.json,
        // so script.hash can be cross-checked against the on-chain root.
        hash: sha256(content),
      });
    }
  }
  
  return { appDef, schema, scripts };
}

/**
 * Extract files from a zip buffer, enforcing anti-zip-bomb caps.
 *
 * Caps (defaults from DEFAULT_CONFIG):
 *   - maxExtractedSize: abort if total extracted bytes exceed this (per zip)
 *   - maxFileSize:      abort if a single file exceeds this
 *   - maxExtractedFileCount: abort if file count exceeds this
 *
 * The total-size cap is checked incrementally *during* extraction (including
 * the declared uncompressed size, before inflating) so a zip bomb is aborted
 * before it can consume memory/disk.
 * Returns Map of filename → Buffer.
 */
export function extractZipFiles(
  zipBuffer: Buffer,
  caps: {
    maxExtractedSize: number;
    maxFileSize: number;
    maxExtractedFileCount: number;
  } = DEFAULT_CONFIG,
): Map<string, Buffer> {
  const files = new Map<string, Buffer>();
  let offset = 0;
  let totalExtracted = 0;

  while (offset < zipBuffer.length - 4) {
    const signature = zipBuffer.readUInt32LE(offset);

    if (signature === 0x04034b50) {
      // Local file header
      const compressionMethod = zipBuffer.readUInt16LE(offset + 8);
      const compressedSize = zipBuffer.readUInt32LE(offset + 18);
      const uncompressedSize = zipBuffer.readUInt32LE(offset + 22);
      const filenameLength = zipBuffer.readUInt16LE(offset + 26);
      const extraLength = zipBuffer.readUInt16LE(offset + 28);

      const filename = zipBuffer.toString('utf-8', offset + 30, offset + 30 + filenameLength);
      const dataOffset = offset + 30 + filenameLength + extraLength;

      // Skip directories (they carry no content)
      const isDir = filename.endsWith('/');

      // Anti-zip-bomb: check the declared uncompressed size BEFORE inflating.
      // A stored/deflated entry whose declared size alone would blow the caps
      // is rejected without allocating the buffer.
      if (!isDir && uncompressedSize > caps.maxFileSize) {
        throw new Error(`File ${filename} exceeds maxFileSize (${caps.maxFileSize} bytes)`);
      }
      if (!isDir && totalExtracted + uncompressedSize > caps.maxExtractedSize) {
        throw new Error(`Package exceeds maxExtractedSize (${caps.maxExtractedSize} bytes)`);
      }
      if (!isDir && uncompressedSize > caps.maxExtractedSize) {
        throw new Error(`File ${filename} alone exceeds maxExtractedSize (${caps.maxExtractedSize} bytes)`);
      }

      let content: Buffer;
      if (compressionMethod === 0) {
        // Stored (no compression)
        content = zipBuffer.subarray(dataOffset, dataOffset + uncompressedSize);
      } else if (compressionMethod === 8) {
        // Deflate
        const compressed = zipBuffer.subarray(dataOffset, dataOffset + compressedSize);
        content = zlib.inflateRawSync(compressed);
        // Defense-in-depth: the actual inflated size must not exceed the caps
        // even if the header was lying.
        if (content.length > caps.maxFileSize) {
          throw new Error(`File ${filename} exceeds maxFileSize after inflation (${content.length} bytes)`);
        }
      } else {
        throw new Error(`Unsupported compression method: ${compressionMethod}`);
      }

      // Track total extracted bytes (file count cap too)
      if (!isDir) {
        if (files.size >= caps.maxExtractedFileCount) {
          throw new Error(`Package exceeds maxExtractedFileCount (${caps.maxExtractedFileCount} files)`);
        }
        totalExtracted += content.length;
        files.set(filename, Buffer.from(content));
      }

      // Move to next entry (data descriptor may follow)
      // Check for data descriptor signature
      const afterDataOffset = dataOffset + compressedSize;
      if (afterDataOffset + 4 <= zipBuffer.length &&
          zipBuffer.readUInt32LE(afterDataOffset) === 0x08074b50) {
        offset = afterDataOffset + 16; // Skip data descriptor (sig + crc32 + compressed + uncompressed)
      } else {
        offset = afterDataOffset;
      }
    } else if (signature === 0x02014b50 || signature === 0x06054b50) {
      // Central directory or end — we're done with local headers
      break;
    } else {
      offset++;
    }
  }

  return files;
}

// =============================================================================
// Individual script access
// =============================================================================
