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

import { describe, expect, it, vi } from "vitest";
import { BlobEvidenceReader, MemoryEvidenceReader } from "../src/core/evidence/reader";
import { parseByteOffset } from "../src/features/file/analyzer";
import { HEX_SEARCH_BLOCK_BYTES, findHexMatchInBytes, findHexMatchInEvidence } from "../src/features/file/hexSearch";
import { findByteSequence } from "../src/utils/binary";

describe("Hex viewer addresses", () => {
  it("accepts only complete in-range decimal or hexadecimal addresses", () => {
    expect(parseByteOffset("0016", 512)).toBe(16);
    expect(parseByteOffset(" 0X200 ", 512)).toBe(512);
    expect(parseByteOffset("０ｘ２００", 512)).toBe(512);
    for (const value of ["", "0x", "-2", "12oops", "1e2", "15.5", "0x201", "99999999999999999999"]) {
      expect(parseByteOffset(value, 512)).toBeNull();
    }
    expect(parseByteOffset("0", -1)).toBeNull();
  });
});

describe("bounded Hex search", () => {
  it("allows a complete match that starts just inside the range and excludes starts at its end", () => {
    const bytes = Uint8Array.of(9, 1, 2, 1, 2, 1);
    const pattern = Uint8Array.of(1, 2, 1);
    expect(findByteSequence(bytes, pattern, 0, 2)).toBe(1);
    expect(findByteSequence(bytes, pattern, 2, 3)).toBe(-1);
    expect(findByteSequence(bytes, pattern, 3, 4)).toBe(3);
    expect(findByteSequence(bytes, Uint8Array.of(2), 2, 2)).toBe(-1);
  });

  it("agrees with direct matching across seeded byte ranges, including sliced buffers", () => {
    let seed = 9981;
    const next = (bound: number) => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return (seed >>> 8) % bound;
    };
    for (let attempt = 0; attempt < 500; attempt += 1) {
      const alphabet = 2 + next(255);
      const bytes = Uint8Array.from({ length: 5 + next(1500) }, () => next(alphabet)).subarray(4);
      const length = 1 + next(64);
      const start = next(bytes.length);
      const end = start + next(bytes.length - start + 1);
      const patternStart = next(bytes.length);
      const pattern = next(2) ? bytes.subarray(patternStart, patternStart + length)
        : Uint8Array.from({ length }, () => next(alphabet));
      let first = -1;
      let last = -1;
      for (let offset = start; offset < end && offset + pattern.length <= bytes.length; offset += 1) {
        if (pattern.every((byte, index) => byte === bytes[offset + index])) {
          if (first < 0) first = offset;
          last = offset;
        }
      }
      expect(findByteSequence(bytes, pattern, start, end)).toBe(first);
      expect(findByteSequence(bytes, pattern, start, end, true)).toBe(last);
    }
  });

  it("keeps exact ordering when a dense prefix triggers the linear fallback", () => {
    const bytes = new Uint8Array(8192);
    bytes.fill(1, 0, 3800);
    const pattern = new Uint8Array(64);
    pattern.fill(1, 0, 63);
    expect(findByteSequence(bytes, pattern, 0)).toBe(3800 - 63);
    expect(findByteSequence(bytes, pattern, 0, 3800 - 63)).toBe(-1);
    const reversedBytes = bytes.slice().reverse();
    const reversedPattern = pattern.slice().reverse();
    const reverseOffset = reversedBytes.length - pattern.length - (3800 - 63);
    expect(findByteSequence(reversedBytes, reversedPattern, 0, reversedBytes.length, true)).toBe(reverseOffset);
    expect(findByteSequence(reversedBytes, reversedPattern, reverseOffset + 1, reversedBytes.length, true)).toBe(-1);
  });

  it("wraps to the first earlier start while allowing the match to cross the cursor", async () => {
    const bytes = Uint8Array.of(9, 1, 2, 3, 8);
    const pattern = Uint8Array.of(1, 2, 3);
    const expected = { offset: 1, wrapped: true };
    expect(findHexMatchInBytes(bytes, pattern, 2)).toEqual(expected);
    expect(await findHexMatchInEvidence(new MemoryEvidenceReader(bytes), pattern, 2)).toEqual(expected);
    expect(findHexMatchInBytes(bytes, pattern, 1)).toEqual({ offset: 1, wrapped: false });
    expect(findHexMatchInBytes(bytes, Uint8Array.of(8), bytes.length)).toEqual({ offset: 4, wrapped: true });
  });

  it("finds a full 64-byte match spanning the boundary of a Blob read", async () => {
    const bytes = new Uint8Array(HEX_SEARCH_BLOCK_BYTES * 2);
    const pattern = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
    const offset = HEX_SEARCH_BLOCK_BYTES - 5;
    bytes.set(pattern, offset);
    expect(await findHexMatchInEvidence(new BlobEvidenceReader(new Blob([bytes])), pattern, 0))
      .toEqual({ offset, wrapped: false });
  });

  it("finds overlapping preceding matches and wraps from the beginning to the last start", async () => {
    const bytes = Uint8Array.of(9, 1, 2, 1, 2, 1, 8);
    const pattern = Uint8Array.of(1, 2, 1);
    const reader = new MemoryEvidenceReader(bytes);
    for (const { start, offset, wrapped } of [
      { start: 3, offset: 3, wrapped: false },
      { start: 2, offset: 1, wrapped: false },
      { start: 0, offset: 3, wrapped: true },
      { start: -1, offset: 3, wrapped: true },
    ]) {
      expect(findHexMatchInBytes(bytes, pattern, start, "previous")).toEqual({ offset, wrapped });
      expect(await findHexMatchInEvidence(reader, pattern, start, "previous")).toEqual({ offset, wrapped });
    }
    expect(findHexMatchInBytes(bytes, Uint8Array.of(8), 6, "previous")).toEqual({ offset: 6, wrapped: false });
  });

  it("reads backward in bounded blocks and finds a match crossing a block end", async () => {
    const bytes = new Uint8Array(HEX_SEARCH_BLOCK_BYTES * 2);
    const pattern = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
    const start = HEX_SEARCH_BLOCK_BYTES + 18;
    bytes.set(pattern, 16);
    const reader = new BlobEvidenceReader(new Blob([bytes]));
    const read = vi.spyOn(reader, "read");
    expect(await findHexMatchInEvidence(reader, pattern, start, "previous")).toEqual({ offset: 16, wrapped: false });
    expect(read.mock.calls.map(([offset, length]) => [offset, length])).toEqual([
      [19, HEX_SEARCH_BLOCK_BYTES + 63], [0, 19 + 63],
    ]);
  });

  it("reads each candidate once on a miss, except the overlap needed for multi-byte matches", async () => {
    const size = HEX_SEARCH_BLOCK_BYTES * 3;
    const cursor = HEX_SEARCH_BLOCK_BYTES + 17;
    const bytes = new Uint8Array(size).fill(0xaa);
    const reader = new MemoryEvidenceReader(bytes);
    const read = vi.spyOn(reader, "read");
    expect(await findHexMatchInEvidence(reader, Uint8Array.of(0xbb, 0xaa, 0xaa), cursor)).toBeNull();
    const ranges = read.mock.calls.map(([offset, length]) => [offset, length]);
    expect(ranges).toEqual([
      [cursor, HEX_SEARCH_BLOCK_BYTES + 2],
      [cursor + HEX_SEARCH_BLOCK_BYTES, HEX_SEARCH_BLOCK_BYTES - 17],
      [0, HEX_SEARCH_BLOCK_BYTES + 2],
      [HEX_SEARCH_BLOCK_BYTES, 19]
    ]);
    expect(await findHexMatchInEvidence(reader, new Uint8Array(), cursor)).toBeNull();
    expect(read).toHaveBeenCalledTimes(4);
  });

  it("rejects partial byte reads rather than reporting an unverified miss", async () => {
    const reader = new MemoryEvidenceReader(Uint8Array.of(1, 2, 3));
    vi.spyOn(reader, "read").mockResolvedValueOnce(Uint8Array.of(1));
    await expect(findHexMatchInEvidence(reader, Uint8Array.of(2), 0)).rejects.toThrow("requested source bytes");
  });
});
