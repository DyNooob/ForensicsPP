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

import { describe, expect, it } from "vitest";
import { analyzeEntropy, entropyBlocksToCsv, entropyDistributionToCsv, entropyRangesToCsv } from "../src/features/entropy/analyzer";
import { shannonEntropy } from "../src/utils/binary";

describe("entropy analysis", () => {
  it("reports exact shared entropy for empty, repeated, uniform, and sliced inputs", () => {
    expect(shannonEntropy(new Uint8Array())).toBe(0);
    expect(shannonEntropy(new Uint8Array(500).fill(0xfe))).toBe(0);
    expect(shannonEntropy(Uint8Array.from({ length: 256 }, (_, byte) => byte))).toBe(8);
    expect(shannonEntropy(Uint8Array.of(9, 6, 2, 6, 2, 9).subarray(1, 5))).toBe(1);
  });

  it("uses the same counts for block metrics, top bytes, and contiguous ranges", () => {
    const bytes = new Uint8Array(770);
    for (let index = 256; index < 768; index += 1) bytes[index] = index % 256;
    bytes.set([65, 66], 768);
    const result = analyzeEntropy(bytes, 256);
    expect(result.blocks.map(({ offset, size, entropy, asciiRatio, zeroRatio, dominantByte, classification }) =>
      [offset, size, entropy, asciiRatio, zeroRatio, dominantByte, classification])).toEqual([
      [0, 256, 0, 0, 1, 0, "padding / sparse"],
      [256, 256, 8, 98 / 256, 1 / 256, 0, "very-high entropy"],
      [512, 256, 8, 98 / 256, 1 / 256, 0, "very-high entropy"],
      [768, 2, 1, 1, 0, 65, "small-tail"]
    ]);
    expect(result.ranges.map(range => [range.start, range.end, range.blockCount, range.avgEntropy])).toEqual([
      [0, 256, 1, 0], [256, 768, 2, 8], [768, 770, 1, 1]
    ]);
    expect(result.distribution.slice(0, 4)).toEqual([
      { byte: 0, count: 258, ratio: 258 / 770 },
      { byte: 65, count: 3, ratio: 3 / 770 },
      { byte: 66, count: 3, ratio: 3 / 770 },
      { byte: 1, count: 2, ratio: 2 / 770 }
    ]);
    expect(result.distribution).toHaveLength(32);
    expect(new Map(result.rows).get("Entropy")).toBe(`${shannonEntropy(bytes).toFixed(4)} / 8`);
  });

  it("preserves integer offsets, supports a valid small block, and caps total block rows", () => {
    const bytes = new Uint8Array(8193);
    for (const invalid of [NaN, Infinity, 0, -1, 64.5]) {
      expect(analyzeEntropy(bytes, invalid).blocks[0]?.size).toBe(1024);
    }
    const result = analyzeEntropy(bytes, 1);
    expect(result.blocks).toHaveLength(4097);
    expect(result.blocks.at(-1)).toMatchObject({ offset: 8192, endOffset: 8193, size: 1 });
    const empty = analyzeEntropy(new Uint8Array());
    expect(empty.blocks).toEqual([]);
    expect(empty.ranges).toEqual([]);
    expect(empty.distribution).toEqual([]);
  });

  it("exports exact bounds, CSV-escaped notes, and full precision distribution ratios", () => {
    const result = analyzeEntropy(Uint8Array.of(0, 0, 7), 3);
    const note = 'Review "payload", then inspect';
    expect(entropyBlocksToCsv([{ ...result.blocks[0], note }]).split("\n")[1])
      .toMatch(/^0,0x0,3,0x3,3,.*"Review ""payload"", then inspect"$/);
    expect(entropyRangesToCsv(result.ranges).split("\n")[1]).toMatch(/^0,0x0,3,0x3,3,1,/);
    expect(entropyDistributionToCsv(result.distribution)).toBe(
      `byte_hex,count,ratio
0x00,2,${2 / 3}
0x07,1,${1 / 3}`
    );
  });
});
