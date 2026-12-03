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

import { strToU8, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { scanCarvableObjects } from "../src/features/file/carver";

function setUint32Be(bytes: Uint8Array, offset: number, value: number) {
  new DataView(bytes.buffer).setUint32(offset, value, false);
}

describe("firmware/file carver", () => {
  it("keeps multiple objects of the same format", () => {
    const bytes = new Uint8Array(256);
    bytes.set([0x1f, 0x8b, 0x08], 32);
    bytes.set([0x1f, 0x8b, 0x08], 96);
    const hits = scanCarvableObjects(bytes, { maxHits: 16 });
    expect(hits.filter((hit) => hit.label === "Gzip").map((hit) => hit.offset)).toEqual([32, 96]);
  });

  it("resolves distinct ZIP ranges in a sliced buffer and ignores member headers", () => {
    const zip = zipSync({ "readme.txt": strToU8("notes"), "sample.txt": strToU8("sample") }, { level: 0 });
    const secondOffset = zip.length + 34;
    const bytes = new Uint8Array(13 + secondOffset + zip.length + 20).subarray(13);
    bytes.set(zip, 10);
    bytes.set(zip, secondOffset);
    expect(scanCarvableObjects(bytes).filter(hit => hit.label === "ZIP").map(hit => [hit.offset, hit.size, hit.extent]))
      .toEqual([[10, zip.length, "exact"], [secondOffset, zip.length, "exact"]]);
    expect(scanCarvableObjects(bytes, { startOffset: secondOffset }).filter(hit => hit.label === "ZIP").map(hit => hit.offset))
      .toEqual([secondOffset]);
  });

  it("uses TIFF-relative IFD and strip offsets inside a larger source", () => {
    const tiff = new Uint8Array(122);
    tiff.set([0x49, 0x49, 0x2a, 0]);
    const view = new DataView(tiff.buffer);
    view.setUint32(4, 8, true);
    view.setUint16(8, 2, true);
    for (const [index, tag, value] of [[0, 273, 110], [1, 279, 12]]) {
      const entry = 10 + index * 12;
      view.setUint16(entry, tag, true);
      view.setUint16(entry + 2, 4, true);
      view.setUint32(entry + 4, 1, true);
      view.setUint32(entry + 8, value, true);
    }
    const source = new Uint8Array(32 + tiff.length + 80);
    source.set(tiff, 32);
    const hit = scanCarvableObjects(source).find(row => row.label === "TIFF");
    expect(hit).toMatchObject({ offset: 32, size: tiff.length, extent: "structural" });
  });

  it("includes each complete Ogg page exactly through the end-of-stream page", () => {
    const page = (flags: number, sequence: number) => {
      const bytes = new Uint8Array(31);
      bytes.set(strToU8("OggS"));
      bytes[5] = flags;
      const view = new DataView(bytes.buffer);
      view.setUint32(14, 73, true);
      view.setUint32(18, sequence, true);
      bytes[26] = 1;
      bytes[27] = 3;
      bytes.set(strToU8("abc"), 28);
      return bytes;
    };
    const source = new Uint8Array(16 + 62 + 17);
    source.set(page(2, 0), 16);
    source.set(page(4, 1), 47);
    expect(scanCarvableObjects(source).filter(row => row.label === "Ogg")).toEqual([
      expect.objectContaining({ offset: 16, size: 62, extent: "structural" })
    ]);
  });

  it("keeps a truncated 64-bit ELF as an unresolved signature", () => {
    const bytes = new Uint8Array(60);
    bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
    expect(scanCarvableObjects(bytes)).toEqual([
      expect.objectContaining({ label: "ELF", offset: 0, extent: "unknown", confidence: "low" })
    ]);
  });

  it("uses structural parent bounds for unresolved child formats", () => {
    const bytes = new Uint8Array(256);
    bytes.set([0x27, 0x05, 0x19, 0x56], 0);
    setUint32Be(bytes, 12, 128);
    bytes.set([0x1f, 0x8b, 0x08], 64);
    bytes.set([0x1f, 0x8b, 0x08], 100);
    const hits = scanCarvableObjects(bytes, { maxHits: 16 });
    const children = hits.filter((hit) => hit.label === "Gzip");
    expect(children).toHaveLength(2);
    expect(children.every((hit) => hit.parentOffset === 0 && hit.depth === 1)).toBe(true);
    expect(children[1].size).toBe(92);
  });

  it("resolves PNG IEND as an exact boundary", () => {
    const bytes = new Uint8Array(64);
    bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    bytes.set([0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0, 0, 0, 0], 8);
    const hit = scanCarvableObjects(bytes)[0];
    expect(hit.label).toBe("PNG");
    expect(hit.size).toBe(20);
    expect(hit.extent).toBe("exact");
    expect(hit.confidence).toBe("high");
  });

  it("resolves FAT32 and EXT filesystem extents from their volume metadata", () => {
    const fat = new Uint8Array(4096);
    const fatView = new DataView(fat.buffer);
    fatView.setUint16(11, 512, true);
    fatView.setUint32(32, 8, true);
    fat.set(new TextEncoder().encode("FAT32"), 82);
    const fatHit = scanCarvableObjects(fat).find((hit) => hit.label === "FAT32 volume");
    expect(fatHit).toMatchObject({ offset: 0, size: 4096, extent: "structural", confidence: "high" });

    const ext = new Uint8Array(4096);
    const extView = new DataView(ext.buffer);
    extView.setUint32(1024 + 4, 2, true);
    extView.setUint32(1024 + 24, 0, true);
    extView.setUint16(1024 + 56, 0xef53, true);
    const extHit = scanCarvableObjects(ext).find((hit) => hit.label === "EXT filesystem");
    expect(extHit).toMatchObject({ offset: 0, size: 2048, extent: "structural", confidence: "high" });
  });

});
