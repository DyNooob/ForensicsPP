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

import type { EvidenceReader } from "../../core/evidence/reader";
import { findByteSequence } from "../../utils/binary";

export const HEX_SEARCH_BLOCK_BYTES = 2 * 1024 * 1024;
export type HexMatch = { offset: number; wrapped: boolean };
export type HexSearchDirection = "next" | "previous";

function searchRanges(size: number, patternLength: number, start: number, backwards: boolean) {
  const end = Math.max(0, size - patternLength + 1);
  const cursor = Math.min(Math.max(0, backwards ? start + 1 : start), end);
  if (backwards) return [
    { start: 0, end: cursor, wrapped: false },
    { start: cursor, end, wrapped: true }
  ];
  return [
    { start: cursor, end, wrapped: false },
    { start: 0, end: cursor, wrapped: true }
  ];
}

export function findHexMatchInBytes(bytes: Uint8Array, pattern: Uint8Array, start: number, direction: HexSearchDirection = "next"): HexMatch | null {
  if (!pattern.length || !Number.isSafeInteger(start)) return null;
  const backwards = direction === "previous";
  for (const range of searchRanges(bytes.length, pattern.length, start, backwards)) {
    const offset = findByteSequence(bytes, pattern, range.start, range.end, backwards);
    if (offset >= 0) return { offset, wrapped: range.wrapped };
  }
  return null;
}

export async function findHexMatchInEvidence(reader: Pick<EvidenceReader, "size" | "read">, pattern: Uint8Array, start: number,
  direction: HexSearchDirection = "next"): Promise<HexMatch | null> {
  if (!pattern.length || !Number.isSafeInteger(start)) return null;
  const backwards = direction === "previous";
  for (const range of searchRanges(reader.size, pattern.length, start, backwards)) {
    let cursor = backwards ? range.end : range.start;
    while (backwards ? cursor > range.start : cursor < range.end) {
      const first = backwards ? Math.max(range.start, cursor - HEX_SEARCH_BLOCK_BYTES) : cursor;
      const end = backwards ? cursor : Math.min(range.end, cursor + HEX_SEARCH_BLOCK_BYTES);
      const candidates = end - first;
      const length = candidates + pattern.length - 1;
      const bytes = await reader.read(first, length);
      if (bytes.length !== length) throw new Error("Hex search did not receive the requested source bytes.");
      const relativeOffset = findByteSequence(bytes, pattern, 0, candidates, backwards);
      if (relativeOffset >= 0) return { offset: first + relativeOffset, wrapped: range.wrapped };
      cursor = backwards ? first : end;
    }
  }
  return null;
}
