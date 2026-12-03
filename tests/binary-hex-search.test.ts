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
import { HEX_SEARCH_BLOCK_BYTES, findHexMatchInBytes, findHexMatchInEvidence } from "../src/features/file/hexSearch";
import { findByteSequence } from "../src/utils/binary";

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
      let expected = -1;
      for (let offset = start; offset < end && offset + pattern.length <= bytes.length; offset += 1) {
        if (pattern.every((byte, index) => byte === bytes[offset + index])) {
          expected = offset;
          break;
        }
      }
      expect(findByteSequence(bytes, pattern, start, end)).toBe(expected);
    }
  });

  it("keeps exact ordering when a dense prefix triggers the linear fallback", () => {
    const bytes = new Uint8Array(8192);
    bytes.fill(1, 0, 3800);
    const pattern = new Uint8Array(64);
    pattern.fill(1, 0, 63);
    expect(findByteSequence(bytes, pattern, 0)).toBe(3800 - 63);
    expect(findByteSequence(bytes, pattern, 0, 3800 - 63)).toBe(-1);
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
