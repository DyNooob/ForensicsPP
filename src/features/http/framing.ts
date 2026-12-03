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

const MAX_HEADER_BYTES = 64 * 1024;
export const MAX_START_LINE_BYTES = 8192;
const latin = new TextDecoder("latin1");

export function findLine(bytes: Uint8Array, start: number, maxEnd = bytes.length) {
  for (let index = start; index < maxEnd; index += 1) {
    if (bytes[index] === 0x0a) return { end: index > start && bytes[index - 1] === 0x0d ? index - 1 : index, next: index + 1 };
  }
  return null;
}

export function findHeaderEnd(bytes: Uint8Array, start: number) {
  const limit = Math.min(bytes.length, start + MAX_HEADER_BYTES);
  let cursor = start;
  while (cursor < limit) {
    const line = findLine(bytes, cursor, limit);
    if (!line) break;
    if (line.end === cursor) return line.next;
    cursor = line.next;
  }
  return null;
}

function scanTrailers(bytes: Uint8Array, start: number, size: number) {
  const limit = Math.min(bytes.length, start + MAX_HEADER_BYTES);
  let cursor = start;
  while (cursor < limit) {
    const line = findLine(bytes, cursor, limit);
    if (!line) break;
    if (line.end === cursor) return { size, end: line.next, trailerStart: start, state: "complete" as const };
    const field = latin.decode(bytes.subarray(cursor, line.end));
    if (!/^[!#$%&'*+.^_`|~a-z\d-]+:[^\r\n]*$/i.test(field)) {
      return { size, end: bytes.length, state: "unverified" as const };
    }
    cursor = line.next;
  }
  return { size, end: bytes.length, state: "partial" as const };
}

function scanChunks(bytes: Uint8Array, start: number, visit?: (start: number, count: number, written: number) => void) {
  let cursor = start;
  let size = 0;
  while (cursor < bytes.length) {
    const end = Math.min(bytes.length, cursor + MAX_START_LINE_BYTES);
    const line = findLine(bytes, cursor, end);
    if (!line) break;
    const token = latin.decode(bytes.subarray(cursor, line.end)).split(";", 1)[0].trim();
    const count = /^[0-9a-f]+$/i.test(token) ? Number.parseInt(token, 16) : NaN;
    if (!Number.isSafeInteger(count)) return { size, end: bytes.length, state: "unverified" as const };
    cursor = line.next;
    if (!count) return scanTrailers(bytes, cursor, size);
    const captured = Math.min(count, bytes.length - cursor);
    visit?.(cursor, captured, size);
    size += captured;
    cursor += captured;
    if (captured < count || cursor === bytes.length || (cursor + 1 === bytes.length && bytes[cursor] === 0x0d)) break;
    if (bytes[cursor] === 0x0d && bytes[cursor + 1] === 0x0a) cursor += 2;
    else if (bytes[cursor] === 0x0a) cursor += 1;
    else return { size, end: bytes.length, state: "unverified" as const };
  }
  return { size, end: bytes.length, state: "partial" as const };
}

/** Read HTTP/1.1 chunks by byte offset and retain only the requested preview for incomplete captures. */
export function readChunkedBody(source: Uint8Array, start: number, incompletePreviewBytes = 0) {
  const result = scanChunks(source, start);
  const bytes = new Uint8Array(result.state === "complete" ? result.size : Math.min(result.size, incompletePreviewBytes));
  if (bytes.length) {
    scanChunks(source, start, (offset, count, written) => {
      if (written < bytes.length) bytes.set(source.subarray(offset, offset + Math.min(count, bytes.length - written)), written);
    });
  }
  return { ...result, bytes };
}
