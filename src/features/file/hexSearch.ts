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

function searchRanges(size: number, patternLength: number, start: number) {
  const end = Math.max(0, size - patternLength + 1);
  const cursor = Math.min(Math.max(0, start), end);
  return [
    { start: cursor, end, wrapped: false },
    { start: 0, end: cursor, wrapped: true }
  ];
}

export function findHexMatchInBytes(bytes: Uint8Array, pattern: Uint8Array, start: number): HexMatch | null {
  if (!pattern.length) return null;
  for (const range of searchRanges(bytes.length, pattern.length, start)) {
    const offset = findByteSequence(bytes, pattern, range.start, range.end);
    if (offset >= 0) return { offset, wrapped: range.wrapped };
  }
  return null;
}

export async function findHexMatchInEvidence(reader: Pick<EvidenceReader, "size" | "read">, pattern: Uint8Array, start: number): Promise<HexMatch | null> {
  if (!pattern.length || !Number.isSafeInteger(start)) return null;
  for (const range of searchRanges(reader.size, pattern.length, start)) {
    for (let position = range.start; position < range.end; position += HEX_SEARCH_BLOCK_BYTES) {
      const candidates = Math.min(HEX_SEARCH_BLOCK_BYTES, range.end - position);
      const length = candidates + pattern.length - 1;
      const bytes = await reader.read(position, length);
      if (bytes.length !== length) throw new Error("Hex search did not receive the requested source bytes.");
      const relativeOffset = findByteSequence(bytes, pattern, 0, candidates);
      if (relativeOffset >= 0) return { offset: position + relativeOffset, wrapped: range.wrapped };
    }
  }
  return null;
}
