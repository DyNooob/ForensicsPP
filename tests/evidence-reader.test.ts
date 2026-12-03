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
import { evidenceReaderFromBlob, MemoryEvidenceReader } from "../src/core/evidence/reader";

describe("EvidenceReader", () => {
  it("reads random ranges from Blob without changing the source", async () => {
    const reader = evidenceReaderFromBlob(new Blob([new Uint8Array([1, 2, 3, 4, 5, 6])]));
    expect(reader.size).toBe(6);
    expect(Array.from(await reader.read(2, 3))).toEqual([3, 4, 5]);
    expect(Array.from(await reader.slice(1, 3).read(0, 3))).toEqual([2, 3, 4]);
  });

  it("rejects invalid ranges", async () => {
    const reader = new MemoryEvidenceReader(new Uint8Array([1, 2, 3]));
    await expect(reader.read(4, 1)).rejects.toThrow(RangeError);
    await expect(reader.read(0, Infinity)).rejects.toThrow(RangeError);
    expect(() => reader.slice(0, 3.5)).toThrow(RangeError);
    expect(() => reader.stream(0, Number.MAX_SAFE_INTEGER + 1)).toThrow(RangeError);
    await expect(reader.read(2, 5)).resolves.toEqual(new Uint8Array([3]));
  });

  it("returns independent bytes when the source is a Node Buffer", async () => {
    const source = Buffer.from([1, 2, 3, 4]);
    const reader = new MemoryEvidenceReader(source);
    const bytes = await reader.read(1, 2);
    bytes[0] = 99;
    expect(Array.from(source)).toEqual([1, 2, 3, 4]);
    const nested = await reader.slice(1, 2).read(0, 2);
    nested[0] = 88;
    expect(Array.from(source)).toEqual([1, 2, 3, 4]);
  });

  it("streams copies in bounded chunks and closes empty ranges without a chunk", async () => {
    const source = Buffer.alloc(192 * 1024, 7);
    const reader = new MemoryEvidenceReader(source);
    const stream = reader.stream(1, source.length - 2).getReader();
    let bytes = 0;
    let chunks = 0;
    for (;;) {
      const entry = await stream.read();
      if (entry.done) break;
      bytes += entry.value.length;
      chunks++;
      expect(entry.value[0]).toBe(7);
      entry.value[0] = 99;
    }
    expect(bytes).toBe(source.length - 2);
    expect(chunks).toBeGreaterThan(1);
    expect(source.includes(99)).toBe(false);
    await expect(reader.stream(source.length).getReader().read()).resolves.toEqual({ done: true, value: undefined });
  });
});
