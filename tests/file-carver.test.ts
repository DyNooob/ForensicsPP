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
import { analyzeFileBytes } from "../src/features/file/analyzer";
import { analyzeUndecodedImageBytes } from "../src/features/image/analyzer";
import { inspectIsoMedia } from "../src/features/isobmff/media";
import { inspectOgg } from "../src/features/ogg/framing";
import { inspectFlac } from "../src/features/flac/framing";
import { findEmbeddedFileSignatures } from "../src/utils/binary";

function setUint32Be(bytes: Uint8Array, offset: number, value: number) {
  new DataView(bytes.buffer).setUint32(offset, value, false);
}

function isoBox(type: string, data: Uint8Array = new Uint8Array()) {
  const box = Buffer.alloc(8 + data.length);
  box.writeUInt32BE(box.length);
  box.write(type, 4);
  box.set(data, 8);
  return box;
}

function mp4Fixture() {
  const ftyp = isoBox("ftyp", Buffer.from("isom\0\0\0\0mp42"));
  const offsets = Buffer.alloc(12);
  offsets.writeUInt32BE(1, 4);
  const stco = isoBox("stco", offsets);
  const movie = isoBox("moov", isoBox("trak", isoBox("mdia", isoBox("minf", isoBox("stbl", stco)))));
  const result = Buffer.concat([ftyp, movie, isoBox("mdat", Buffer.from([0x1f, 0x8b, 0x08, 1, 2, 3, 4, 5]))]);
  result.writeUInt32BE(ftyp.length + movie.length + 8, ftyp.length + movie.length - 4);
  return result;
}

function oggPage(flags: number, sequence: number, serial = 73, laces = [3]) {
  const bytes = Buffer.alloc(27 + laces.length + laces.reduce((sum, size) => sum + size, 0), 0);
  bytes.write("OggS");
  bytes[5] = flags;
  bytes.writeUInt32LE(serial, 14);
  bytes.writeUInt32LE(sequence, 18);
  bytes[26] = laces.length;
  bytes.set(laces, 27);
  bytes.fill(0x61, 27 + laces.length);
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 24;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc << 1) ^ ((crc >>> 31) ? 0x04c11db7 : 0);
  }
  bytes.writeUInt32LE(crc >>> 0, 22);
  return bytes;
}

function flacCrc(bytes: Uint8Array, width: 8 | 16, polynomial: number) {
  let value = 0;
  const mask = (1 << width) - 1;
  const highBit = 1 << (width - 1);
  for (const byte of bytes) {
    value ^= byte << (width - 8);
    for (let bit = 0; bit < 8; bit += 1) value = ((value << 1) ^ ((value & highBit) ? polynomial : 0)) & mask;
  }
  return value;
}

function testFlac(subframes: Buffer[], totalSamples = subframes.length * 16) {
  const info = Buffer.alloc(42);
  info.write("fLaC");
  info[7] = 34;
  info.writeUInt16BE(16, 8);
  info.writeUInt16BE(16, 10);
  info.writeUInt32BE((44100 << 12) | (15 << 4), 18);
  info.writeUInt32BE(totalSamples, 22);
  const comment = Buffer.from([0x84, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
  return Buffer.concat([info, comment, ...subframes.map((subframe, number) => {
    const header = Buffer.from([0xff, 0xf8, 0x69, 8, number, 15]);
    const data = Buffer.concat([header, Buffer.of(flacCrc(header, 8, 7)), subframe]);
    const footer = Buffer.alloc(2);
    footer.writeUInt16BE(flacCrc(data, 16, 0x8005));
    return Buffer.concat([data, footer]);
  })]);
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

  it("retains a TIFF's external field data and nested directory and falls back if either is outside the source", () => {
    const tiff = Buffer.alloc(153);
    tiff.set([0x4d, 0x4d, 0, 42]);
    tiff.writeUInt32BE(8, 4);
    tiff.writeUInt16BE(2, 8);
    const writeEntry = (offset: number, tag: number, type: number, count: number, value: number) => {
      tiff.writeUInt16BE(tag, offset);
      tiff.writeUInt16BE(type, offset + 2);
      tiff.writeUInt32BE(count, offset + 4);
      tiff.writeUInt32BE(value, offset + 8);
    };
    writeEntry(10, 270, 2, 13, 140); // Last referenced range lies after the nested directory and strip.
    writeEntry(22, 330, 13, 1, 50);
    tiff.writeUInt16BE(2, 50);
    writeEntry(52, 273, 4, 1, 120);
    writeEntry(64, 279, 4, 1, 15);
    const wrap = () => Buffer.concat([Buffer.alloc(27), tiff, Buffer.alloc(19)]);
    const inspect = () => scanCarvableObjects(wrap()).find(({ label }) => label === "TIFF");
    expect(inspect()).toMatchObject({ offset: 27, size: 153, extent: "structural" });
    tiff.writeUInt32BE(1000, 18);
    expect(inspect()?.extent).not.toBe("structural");
    tiff.writeUInt32BE(140, 18);
    tiff.writeUInt32BE(8, 30);
    expect(inspect()?.extent).not.toBe("structural");
  });

  it("keeps the available bytes of a truncated MP4 and does not assign an enclosing range", () => {
    const complete = mp4Fixture();
    const prefix = Buffer.alloc(19);
    const partial = complete.subarray(0, complete.length - 1);
    const wrapped = Buffer.concat([prefix, partial]);
    const hits = scanCarvableObjects(wrapped);
    expect(hits.find(({ label }) => label === "MP4 / ISO BMFF")).toMatchObject({
      offset: 19, size: partial.length, extent: "unknown", confidence: "low", detail: expect.stringContaining("box mdat")
    });
    expect(hits.find(({ label }) => label === "Gzip")?.parentOffset).toBeUndefined();
    const analysis = analyzeFileBytes(partial, "capture.mp4", partial.length);
    expect(analysis.trailerBytes).toHaveLength(0);
    expect(analysis.trailerRows).toContainEqual(["Trailing bytes", "--"]);
    expect(analysis.findings).toContainEqual(expect.objectContaining({ title: "ISO BMFF boundary unresolved" }));
  });

  it("separates adjacent movies and preserves a complete MP4 appended to an image", () => {
    const video = mp4Fixture();
    const prefix = Buffer.alloc(19);
    const suffix = Buffer.from("appended bytes");
    const wrapped = Buffer.concat([prefix, video, video, suffix]);
    expect(scanCarvableObjects(wrapped).filter((hit) => hit.label === "MP4 / ISO BMFF").map((hit) => [hit.offset, hit.size, hit.extent]))
      .toEqual([[prefix.length, video.length, "structural"], [prefix.length + video.length, video.length, "structural"]]);
    expect(findEmbeddedFileSignatures(wrapped, 0).find(({ label }) => label === "ISO BMFF / MP4")?.offset).toBe(prefix.length);
    const bmp = Buffer.from("424d32000000000000001a0000000c0000000200030001001800" + "00".repeat(24), "hex");
    const raw = Buffer.concat([prefix, video, suffix]);
    const analysis = analyzeUndecodedImageBytes(Buffer.concat([bmp, raw]), "image/bmp", 0, []);
    expect(analysis.trailerBytes).toEqual(raw);
    expect(analysis.hiddenPayloads).toMatchObject([
      { label: "Trailer Binary", size: raw.length, offset: bmp.length },
      { label: "ISO BMFF / MP4", size: video.length, offset: bmp.length + prefix.length, bytes: video }
    ]);
  });

  it("checks chunk offsets and distinguishes unbounded media boxes and initialization segments", () => {
    const video = mp4Fixture();
    const mdat = video.indexOf("mdat") - 4;
    video.writeUInt32BE(0, mdat);
    expect(inspectIsoMedia(video)).toMatchObject({ size: video.length, extent: "heuristic" });
    video.writeUInt32BE(video.length - mdat, mdat);
    video.writeUInt32BE(video.length + 40, mdat - 4);
    expect(inspectIsoMedia(video)).toMatchObject({ extent: "unknown", detail: expect.stringContaining("chunk offset") });

    const ftyp = video.subarray(0, video.readUInt32BE(0));
    const init = Buffer.concat([ftyp, isoBox("moov", Buffer.concat([isoBox("trak"), isoBox("mvex")]))]);
    expect(inspectIsoMedia(init)).toMatchObject({ size: init.length, extent: "structural", detail: expect.stringContaining("initialization") });
    const fragment = isoBox("moof", isoBox("traf"));
    const complete = Buffer.concat([init, fragment, isoBox("mdat", Buffer.of(1, 2, 3)), fragment, isoBox("mdat", Buffer.of(4, 5, 6))]);
    expect(inspectIsoMedia(complete)).toMatchObject({ size: complete.length, extent: "structural" });
    expect(inspectIsoMedia(Buffer.concat([complete, fragment]))).toMatchObject({ extent: "unknown", detail: expect.stringContaining("fragment") });
  });

  it("includes each complete Ogg page exactly through the end-of-stream page", () => {
    const source = new Uint8Array(16 + 62 + 17);
    source.set(oggPage(2, 0), 16);
    source.set(oggPage(4, 1), 47);
    expect(scanCarvableObjects(source).filter(row => row.label === "Ogg")).toEqual([
      expect.objectContaining({ offset: 16, size: 62, extent: "structural" })
    ]);
  });

  it("retains a truncated Ogg page, reports missing EOS, and distinguishes CRC errors", () => {
    const start = oggPage(2, 0);
    const end = oggPage(4, 1);
    for (const [size, detail] of [[9, "header"], [27, "segment table"], [30, "body"]] as const) {
      const partial = Buffer.concat([start, end.subarray(0, size)]);
      const embedded = Buffer.concat([Buffer.alloc(21), partial]);
      expect(scanCarvableObjects(embedded).find(({ label }) => label === "Ogg")).toMatchObject({
        offset: 21, size: partial.length, confidence: "low", extent: "unknown", detail: expect.stringContaining(detail)
      });
      const report = analyzeFileBytes(partial, "capture.ogg", partial.length);
      expect(report.trailerBytes).toHaveLength(0);
      expect(report.trailerRows).toContainEqual(["Trailing bytes", "--"]);
      expect(report.findings).toContainEqual(expect.objectContaining({ title: "Ogg boundary unresolved" }));
    }
    expect(inspectOgg(start)).toMatchObject({ extent: "unknown", detail: expect.stringContaining("end-of-stream") });
    end[end.length - 1] ^= 1;
    const damaged = Buffer.concat([start, end]);
    expect(inspectOgg(damaged)).toMatchObject({
      size: damaged.length, extent: "unknown", badChecksums: 1, detail: expect.stringContaining("checksum")
    });
  });

  it("tracks multiplexed sequence numbers, continued packets, and separately chained Ogg links", () => {
    const multiplexed = Buffer.concat([
      oggPage(2, 0, 1), oggPage(2, 0, 2), oggPage(0, 1, 1, [255]),
      oggPage(4, 1, 2), oggPage(5, 2, 1, [0])
    ]);
    const chain = Buffer.concat([oggPage(2, 0, 1), oggPage(4, 1, 1)]);
    const suffix = Buffer.from("appendix");
    const source = Buffer.concat([multiplexed, chain, suffix]);
    expect(inspectOgg(source)).toMatchObject({ extent: "structural", size: multiplexed.length, pages: 5, streams: 2 });
    expect(inspectOgg(source, 0, true)).toMatchObject({
      extent: "structural", size: multiplexed.length + chain.length, pages: 7, streams: 3, links: 2
    });
    expect(analyzeFileBytes(source, "chain.ogg", source.length).trailerBytes).toEqual(suffix);
    expect(scanCarvableObjects(source).filter(({ label }) => label === "Ogg").map(({ offset, size }) => [offset, size]))
      .toEqual([[0, multiplexed.length], [multiplexed.length, chain.length]]);
    const broken = Buffer.concat([multiplexed.subarray(0, -28), oggPage(4, 3, 1, [0])]);
    expect(inspectOgg(broken)).toMatchObject({ extent: "unknown", streamErrors: 1, badChecksums: 0 });
  });

  it("keeps a verified Ogg start separate after an unfinished logical stream", () => {
    const open = Buffer.concat([oggPage(2, 0, 10), oggPage(0, 1, 10)]);
    const next = Buffer.concat([oggPage(2, 0, 20), oggPage(4, 1, 20)]);
    const source = Buffer.concat([open, next]);
    const candidates = scanCarvableObjects(source).filter(({ label }) => label === "Ogg");
    expect(candidates).toMatchObject([
      { offset: 0, size: open.length, extent: "unknown" },
      { offset: open.length, size: next.length, extent: "structural" }
    ]);
    expect(inspectOgg(source, 0, true)?.extent).toBe("unknown");
  });

  it("checks FLAC frame extents through constant, verbatim, Rice residual and wasted-bit subframes", () => {
    const rice = Buffer.from([0x10, 0, 0x3f, 0xff, 0xc0]); // Fixed predictor 0, Rice parameter 0, sixteen zero residuals.
    const flac = testFlac([Buffer.alloc(3), Buffer.concat([Buffer.of(2), Buffer.alloc(32)]), rice, Buffer.of(1, 0x80, 0)]);
    const partial = flac.subarray(0, flac.length - 1);
    expect(inspectFlac(flac)).toMatchObject({ size: flac.length, extent: "structural", metadataBlocks: 2, frames: 4, samples: 64 });
    expect(inspectFlac(partial)).toMatchObject({ size: partial.length, extent: "unknown", detail: "A FLAC frame is truncated." });
    const corrupt = Buffer.from(flac);
    corrupt[corrupt.length - 1] ^= 1;
    expect(inspectFlac(corrupt)).toMatchObject({ frames: 3, extent: "unknown", detail: expect.stringContaining("footer checksum") });
    const invalidCount = Buffer.from(flac);
    invalidCount.writeUInt32BE(48, 22);
    expect(inspectFlac(invalidCount)).toMatchObject({ frames: 3, extent: "unknown", detail: expect.stringContaining("exceed") });
  });

  it("preserves adjacent independent FLAC objects and exports the real suffix", () => {
    const first = testFlac([Buffer.alloc(3)]);
    const second = testFlac([Buffer.alloc(3), Buffer.alloc(3)]);
    const suffix = Buffer.from("additional bytes");
    const source = Buffer.concat([Buffer.alloc(31), first, second, suffix]);
    const hits = scanCarvableObjects(source).filter(({ label }) => label === "FLAC");
    expect(hits.map(({ offset, size, extent, parentOffset }) => [offset, size, extent, parentOffset])).toEqual([
      [31, first.length, "structural", undefined], [31 + first.length, second.length, "structural", undefined]
    ]);
    const direct = Buffer.concat([first, suffix]);
    expect(analyzeFileBytes(direct, "capture.flac", direct.length).trailerBytes).toEqual(suffix);
    const unknown = testFlac([Buffer.alloc(3)], 0);
    expect(inspectFlac(unknown)).toMatchObject({ extent: "unknown", size: unknown.length, samples: 16 });
    expect(inspectFlac(Buffer.concat([unknown, second]))).toMatchObject({ extent: "heuristic", size: unknown.length });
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
