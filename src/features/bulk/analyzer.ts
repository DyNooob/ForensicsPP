/**
 * Forensics++ (ForensicsPP.com)
 * Local-first browser forensics workbench
 *
 * Copyright (c) 2026 DyNooob. All rights reserved.
 * Author: DyNooob
 * Website: https://www.forensicspp.com
 * Platform: DigiForensics.cn
 * Project: https://github.com/DyNooob/ForensicsPP
 *
 * Forensics++ is an open-source, browser-side toolkit for CTF/MISC,
 * lightweight forensic triage, encoding/decoding, metadata inspection,
 * hashes, archive parsing, and local analysis.
 *
 * Do not use this project for unauthorized access, intrusion,
 * privacy infringement, or unlawful activity.
 *
 * Released under the MIT License.
 * Full source code: https://github.com/DyNooob/ForensicsPP
 */

import { bulkPatterns, MAX_MATCH_CHARACTERS } from "./patterns";

export type BulkEncoding = "ASCII" | "Windows-1252" | "UTF-16LE" | "UTF-16BE";
export type BulkLocation = { offset: number; endOffset: number; encoding: BulkEncoding };
export type BulkArtifact = BulkLocation & {
  type: string;
  value: string;
  context: string;
  alternateLocation?: BulkLocation;
};
export type BulkScanResult = {
  name: string;
  size: number;
  /** Prefix of match-start positions whose results are fully retained. */
  scannedBytes: number;
  items: BulkArtifact[];
  counts: Record<string, number>;
  truncated: boolean;
  itemLimit: number;
};
export const MAX_BULK_FILES = 25;
export type BulkBatchEntry =
  | { path: string; size: number; result: BulkScanResult }
  | { path: string; size: number; error: string };

export function countBulkTypes(items: Iterable<BulkArtifact>): BulkScanResult["counts"] {
  const counts: BulkScanResult["counts"] = {};
  for (const item of items) counts[item.type] = (counts[item.type] ?? 0) + 1;
  return counts;
}
export type BulkScanOptions = {
  signal?: AbortSignal;
  chunkSize?: number;
  maxItems?: number;
  onProgress?: (loaded: number, total: number) => void;
};

const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
const MIN_CHUNK_SIZE = 256 * 1024;
const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
const CONTEXT_CHARACTERS = 48;
const CONTEXT_BYTES = (CONTEXT_CHARACTERS + 2) * 2;
const OVERLAP_BYTES = (MAX_MATCH_CHARACTERS + CONTEXT_CHARACTERS + 2) * 2;
const singleByteDecoder = new TextDecoder("windows-1252", { ignoreBOM: true });
const utf16Views = [
  { encoding: "UTF-16LE", decoder: new TextDecoder("utf-16le", { ignoreBOM: true }) },
  { encoding: "UTF-16BE", decoder: new TextDecoder("utf-16be", { ignoreBOM: true }) },
] as const;

type BulkCandidate = { item: BulkArtifact; precededByBom: boolean };

type DecodedRange = { text: string; byteOffset: number; scale: 1 | 2; encoding: BulkEncoding };

function decodeWindow(bytes: Uint8Array): DecodedRange[] {
  const decoded: DecodedRange[] = [{ text: singleByteDecoder.decode(bytes), byteOffset: 0, scale: 1, encoding: "ASCII" }];
  // Each supported pattern starts with ASCII. A UTF-16 candidate therefore needs a zero byte.
  if (!bytes.includes(0)) return decoded;
  for (const { encoding, decoder } of utf16Views) {
    for (const byteOffset of [0, 1]) {
      const end = bytes.length - ((bytes.length - byteOffset) & 1);
      if (end - byteOffset >= 4) {
        decoded.push({ text: decoder.decode(bytes.subarray(byteOffset, end)), byteOffset, scale: 2, encoding });
      }
    }
  }
  return decoded;
}

function trimZeroPadding(bytes: Uint8Array) {
  const words = new Uint32Array(bytes.buffer, bytes.byteOffset, Math.floor(bytes.length / 4));
  let first = 0;
  while (first < words.length && words[first] === 0) first++;
  // Preserve enough trailing and leading zeros to keep the text boundary and context unchanged.
  const trailingBytes = bytes.subarray(words.byteLength);
  const tailHasData = trailingBytes.some((byte) => byte !== 0);
  if (first === words.length && !tailHasData) return undefined;
  let last = words.length;
  if (!tailHasData) while (last > first && words[last - 1] === 0) last--;
  const start = Math.max(0, first * 4 - CONTEXT_BYTES);
  const end = tailHasData ? bytes.length : Math.min(bytes.length, last * 4 + CONTEXT_BYTES);
  return { start, end };
}

function* scanPattern(
  bytes: Uint8Array,
  windowStart: number,
  range: DecodedRange,
  pattern: (typeof bulkPatterns)[number],
  coreStart: number,
  coreEnd: number,
): Generator<BulkCandidate> {
  for (const match of range.text.matchAll(pattern.regex)) {
    const localStart = range.byteOffset + match.index * range.scale;
    const offset = windowStart + localStart;
    if (offset >= coreEnd) return;
    // The padding supplies context. Each core range owns only matches that start in it.
    if (offset < coreStart) continue;
    const value = match[0].trimEnd();
    if (!value || (pattern.validate && !pattern.validate(value))) continue;
    const encoding = range.scale === 1 && /[^\x00-\x7f]/.test(value) ? "Windows-1252" : range.encoding;
    const firstBomByte = encoding === "UTF-16LE" ? 0xff : 0xfe;
    const precededByBom = range.scale === 2 && localStart >= 2 &&
      bytes[localStart - 2] === firstBomByte && bytes[localStart - 1] === (firstBomByte ^ 1);
    const end = match.index + value.length;
    const context = range.text.slice(Math.max(0, match.index - CONTEXT_CHARACTERS), end + CONTEXT_CHARACTERS)
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ".")
      .slice(0, 300);
    yield { precededByBom, item: { type: pattern.type, value, offset, endOffset: offset + value.length * range.scale, encoding, context } };
  }
}

function compareHits(a: BulkArtifact, b: BulkArtifact) {
  return a.offset - b.offset || a.type.localeCompare(b.type) || a.endOffset - b.endOffset || a.encoding.localeCompare(b.encoding);
}

function* scanWindow(bytes: Uint8Array, windowStart: number, coreStart: number, coreEnd: number) {
  const streams = decodeWindow(bytes).flatMap((range) => bulkPatterns.map((pattern) => {
    const iterator = scanPattern(bytes, windowStart, range, pattern, coreStart, coreEnd);
    return { iterator, next: iterator.next() };
  }));
  // Merge by file offset so a dense type or an encoding cannot take the entire result budget first.
  while (true) {
    let earliest: (typeof streams)[number] | undefined;
    for (const stream of streams) {
      if (!stream.next.done && (!earliest || compareHits(stream.next.value.item, earliest.next.value.item) < 0)) earliest = stream;
    }
    if (!earliest || earliest.next.done) return;
    yield earliest.next.value;
    earliest.next = earliest.iterator.next();
  }
}

function takeHit(pending: BulkCandidate[]) {
  const first = pending.shift()!;
  if (!first.item.encoding.startsWith("UTF-16")) return first.item;
  const index = pending.findIndex(({ item, precededByBom }) => item.offset === first.item.offset + 1 &&
    item.encoding.startsWith("UTF-16") && item.encoding !== first.item.encoding &&
    item.type === first.item.type && (item.value === first.item.value || precededByBom || first.precededByBom));
  if (index === -1) return first.item;

  // A BOM fixes the byte order. Without one, both interpretations describe the same neighboring bytes.
  if (pending[index].precededByBom && !first.precededByBom) return undefined;
  const [second] = pending.splice(index, 1);
  if (first.precededByBom && !second.precededByBom) return first.item;
  return {
    ...first.item,
    alternateLocation: { offset: second.item.offset, endOffset: second.item.endOffset, encoding: second.item.encoding },
  };
}

export async function scanBulkArtifacts(file: Blob, name: string, options: BulkScanOptions = {}): Promise<BulkScanResult> {
  const { signal, onProgress } = options;
  const requestedChunk = Number.isFinite(options.chunkSize) ? Math.floor(options.chunkSize!) : DEFAULT_CHUNK_SIZE;
  const chunkSize = Math.min(MAX_CHUNK_SIZE, Math.max(MIN_CHUNK_SIZE, requestedChunk));
  const itemLimit = Number.isFinite(options.maxItems) ? Math.max(1, Math.floor(options.maxItems!)) : 10_000;
  const items: BulkArtifact[] = [];
  const pending: BulkCandidate[] = [];
  let firstOmitted: number | undefined;
  let reported = 0;
  signal?.throwIfAborted();
  onProgress?.(0, file.size);

  const report = (processed: number) => {
    if (processed <= reported) return;
    reported = processed;
    onProgress?.(processed, file.size);
  };
  const flushBefore = (boundary: number) => {
    while (pending.length && pending[0].item.offset + 1 < boundary) {
      const item = takeHit(pending);
      if (!item) continue;
      if (items.length === itemLimit) {
        firstOmitted = item.offset;
        return false;
      }
      items.push(item);
    }
    return true;
  };

  scan: for (let coreStart = 0; coreStart < file.size; coreStart += chunkSize) {
    signal?.throwIfAborted();
    const coreEnd = Math.min(coreStart + chunkSize, file.size);
    const windowStart = Math.max(0, coreStart - OVERLAP_BYTES);
    const windowEnd = Math.min(file.size, coreEnd + OVERLAP_BYTES);
    const bytes = new Uint8Array(await file.slice(windowStart, windowEnd).arrayBuffer());
    signal?.throwIfAborted();
    const content = trimZeroPadding(bytes);
    if (content) {
      for (const candidate of scanWindow(bytes.subarray(content.start, content.end), windowStart + content.start, coreStart, coreEnd)) {
        if (!flushBefore(candidate.item.offset)) break scan;
        pending.push(candidate);
      }
    }
    if (!flushBefore(coreEnd)) break;
    report(pending[0]?.item.offset ?? coreEnd);
  }

  if (firstOmitted === undefined) flushBefore(Infinity);
  const scannedBytes = firstOmitted ?? file.size;
  report(scannedBytes);
  signal?.throwIfAborted();
  items.sort(compareHits);
  return { name, size: file.size, scannedBytes, items, counts: countBulkTypes(items), truncated: firstOmitted !== undefined, itemLimit };
}
