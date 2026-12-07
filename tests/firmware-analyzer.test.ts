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

import { strFromU8, strToU8, zipSync } from "fflate";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MemoryEvidenceReader, type EvidenceReadOptions, type EvidenceReader } from "../src/core/evidence/reader";
import { analyzeFirmware, buildFirmwareManifest, firmwarePreviewRange, materializeFirmwareObject, previewFirmwareObject } from "../src/features/firmware/analyzer";
import { zipWithRepeatedNames } from "./fixtures/repeatedZipEntries";


class CountingReader implements EvidenceReader {
  readonly size: number;
  readBytes = 0;
  readCalls = 0;
  private readonly source: MemoryEvidenceReader;

  constructor(bytes: Uint8Array) {
    this.source = new MemoryEvidenceReader(bytes);
    this.size = bytes.length;
  }

  async read(offset: number, length: number, options?: EvidenceReadOptions) {
    this.readCalls += 1;
    const bytes = await this.source.read(offset, length, options);
    this.readBytes += bytes.length;
    return bytes;
  }

  slice(offset: number, length?: number) { return this.source.slice(offset, length); }
  stream(offset?: number, length?: number) { return this.source.stream(offset, length); }
}

function setU32Be(bytes: Uint8Array, offset: number, value: number) {
  new DataView(bytes.buffer).setUint32(offset, value, false);
}

function largeZip() {
  return zipSync({ "padding.bin": new Uint8Array(420 * 1024), "report.txt": strToU8("directory at the end") }, { level: 0 });
}

describe("firmware analyzer", () => {
  it("resolves a ZIP larger than the header probe and expands it once", async () => {
    const zip = largeZip();
    const reader = new CountingReader(zip);
    const session = await analyzeFirmware(reader, "whole.zip", { chunkSize: 256 * 1024, maxHashedObjects: 0 });
    const archives = session.analysis.objects.filter(row => row.label === "ZIP" && row.origin === "signature");
    expect(archives).toHaveLength(1);
    expect(archives[0]).toMatchObject({ offset: 0, size: zip.length, endOffset: zip.length, extent: "exact" });
    const report = session.analysis.objects.find(row => row.virtualPath.endsWith("!/report.txt"));
    expect(report?.parentId).toBe(archives[0].id);
    expect(strFromU8((await materializeFirmwareObject(reader, session, report!))!)).toBe("directory at the end");
    expect(reader.readBytes).toBeLessThan(zip.length * 2 + 1024);
  });

  it("recovers separate embedded ZIPs and an end record split across chunks", async () => {
    const first = largeZip();
    const second = zipSync({ "later.txt": strToU8("later archive") });
    const chunk = 256 * 1024;
    const firstOffset = chunk * 2 - (first.length - 22) - 7;
    const secondOffset = firstOffset + first.length + 49;
    const source = new Uint8Array(secondOffset + second.length + 120);
    source.set(first, firstOffset);
    source.set(second, secondOffset);
    const reader = new MemoryEvidenceReader(source);
    const session = await analyzeFirmware(reader, "embedded.bin", { chunkSize: chunk });
    const archives = session.analysis.objects.filter(row => row.label === "ZIP" && row.origin === "signature");
    expect(archives.map(row => [row.offset, row.size, row.endOffset, row.extent])).toEqual([
      [firstOffset, first.length, firstOffset + first.length, "exact"],
      [secondOffset, second.length, secondOffset + second.length, "exact"]
    ]);
    expect(session.analysis.objects.filter(row => row.origin === "archive-entry").map(row => row.parentId))
      .toEqual([archives[0].id, archives[0].id, archives[1].id]);
  });

  it("keeps a local header lead for a truncated ZIP without treating member headers as archives", async () => {
    const zip = largeZip();
    const session = await analyzeFirmware(new MemoryEvidenceReader(zip.subarray(0, zip.length - 22)), "truncated.zip");
    const zipObjects = session.analysis.objects.filter(row => row.label.startsWith("ZIP"));
    expect(zipObjects).toHaveLength(1);
    expect(zipObjects[0]).toMatchObject({ label: "ZIP header", offset: 0, extent: "unknown", analyzer: "binary" });
    expect(session.analysis.objects.some(row => row.origin === "archive-entry")).toBe(false);
  });

  it("does not exhaust the object limit with ZIP member headers", async () => {
    const zip = zipSync(Object.fromEntries(Array.from({ length: 32 }, (_, index) => [`file-${index}.txt`, strToU8(String(index))])));
    const session = await analyzeFirmware(new MemoryEvidenceReader(zip), "many-entries.zip", { maxObjects: 4 });
    const archives = session.analysis.objects.filter(row => row.label === "ZIP" && row.origin === "signature");
    expect(archives).toHaveLength(1);
    expect(session.analysis.objects.filter(row => row.origin === "archive-entry")).toHaveLength(3);
    expect(session.analysis.truncated).toBe(true);
  });

  it("retains a standalone empty ZIP without treating its signature inside comments as another archive", async () => {
    const emptyZip = zipSync({});
    const zip = zipSync({ "readme.txt": strToU8("notes") });
    const withComment = new Uint8Array(zip.length + emptyZip.length);
    withComment.set(zip);
    withComment.set(emptyZip, zip.length);
    new DataView(withComment.buffer).setUint16(zip.length - 2, emptyZip.length, true);
    const { analysis } = await analyzeFirmware(new MemoryEvidenceReader(withComment), "comments.zip");
    expect(analysis.objects.filter(row => row.label === "ZIP" && row.origin === "signature")).toEqual([
      expect.objectContaining({ size: withComment.length, offset: 0, extent: "exact" })
    ]);
    const empty = await analyzeFirmware(new MemoryEvidenceReader(emptyZip), "empty.zip");
    expect(empty.analysis.objects).toEqual([expect.objectContaining({ label: "ZIP", size: emptyZip.length, extent: "exact" })]);
  });

  it("identifies a renamed ZIP-based document from its distant directory", async () => {
    const zip = zipSync({
      "media.bin": new Uint8Array(420 * 1024),
      "[Content_Types].xml": strToU8("types"),
      "word/document.xml": strToU8("document"),
    }, { level: 0 });
    const { analysis } = await analyzeFirmware(new MemoryEvidenceReader(zip), "report.apk");
    expect(analysis.objects[0]).toMatchObject({ analyzer: "documentforensics", label: "ZIP", extent: "exact" });
    expect(analysis.objects[0].sha256).toBe(analysis.sha256);
  });

  it("streams signatures across chunk boundaries and resolves structural extents", async () => {
    const bytes = new Uint8Array(800 * 1024);
    const ubootOffset = 32 * 1024;
    bytes.set([0x27, 0x05, 0x19, 0x56], ubootOffset);
    setU32Be(bytes, ubootOffset + 12, 4096);
    bytes[ubootOffset + 29] = 2;
    bytes[ubootOffset + 31] = 1;
    bytes.set(new TextEncoder().encode("test-image\0"), ubootOffset + 32);

    const pngOffset = 256 * 1024 - 4;
    bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], pngOffset);
    bytes.set([0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0, 0, 0, 0], pngOffset + 8);

    const { analysis } = await analyzeFirmware(new MemoryEvidenceReader(bytes), "firmware.bin", { chunkSize: 256 * 1024, maxRecursiveBytes: 64 * 1024 });
    const uboot = analysis.objects.find((item) => item.label === "U-Boot uImage");
    const png = analysis.objects.find((item) => item.label === "PNG");
    expect(uboot).toMatchObject({ offset: ubootOffset, size: 4160, extent: "structural", architecture: "ARM" });
    expect(uboot?.metadata?.Compression).toBe("gzip");
    expect(png?.offset).toBe(pngOffset);
    expect(analysis.entropy.length).toBeGreaterThan(0);
    expect(analysis.sha256).toBe(createHash("sha256").update(bytes).digest("hex"));
    expect(buildFirmwareManifest(analysis).schema).toBe("forensicspp.firmware-manifest/v1");
    expect(analysis.timings.totalMs).toBeGreaterThanOrEqual(0);
  });

  it("does not re-read multi-megabyte probes for every signature candidate", async () => {
    const bytes = new Uint8Array(16 * 1024 * 1024);
    for (let index = 0; index < 12; index += 1) {
      const offset = 128 * 1024 + index * 1024 * 1024;
      bytes.set([0x27, 0x05, 0x19, 0x56], offset);
      setU32Be(bytes, offset + 12, 4096);
    }
    const reader = new CountingReader(bytes);
    const { analysis } = await analyzeFirmware(reader, "many-signatures.bin", {
      chunkSize: 2 * 1024 * 1024,
      maxHashedObjects: 0,
      maxRecursiveBytes: 1024 * 1024
    });
    expect(analysis.objects.filter((item) => item.label === "U-Boot uImage")).toHaveLength(12);
    expect(reader.readBytes).toBeLessThan(bytes.length * 1.5);
  });

  it("retains repeated ZIP records as separate materializable firmware objects", async () => {
    const reader = new MemoryEvidenceReader(zipWithRepeatedNames());
    const session = await analyzeFirmware(reader, "duplicate.zip");
    const entries = session.analysis.objects.filter(item => item.origin === "archive-entry");
    expect(entries).toHaveLength(2);
    expect(new Set(entries.map(entry => entry.sha256)).size).toBe(2);
    expect(new Set(entries.map(entry => entry.virtualPath)).size).toBe(2);
    const contents = await Promise.all(entries.map(entry => materializeFirmwareObject(reader, session, entry)));
    expect(contents.map(content => new TextDecoder().decode(content!))).toEqual(["entry one", "entry two"]);
    const manifestEntries = buildFirmwareManifest(session.analysis).objects.filter(entry => entry.origin === "archive-entry");
    expect(manifestEntries.map(entry => entry.entryNumber)).toEqual([1, 2]);
    expect(manifestEntries.every(entry => !("offset" in entry) && "containerOffset" in entry)).toBe(true);
  });

  it("previews the selected occurrence and never substitutes source bytes for an unretained entry", async () => {
    const reader = new CountingReader(zipWithRepeatedNames());
    const session = await analyzeFirmware(reader, "sample.zip");
    const [first, second] = session.analysis.objects.filter(item => item.origin === "archive-entry");
    expect(new TextDecoder().decode((await previewFirmwareObject(reader, session, first, 20))!)).toBe("entry one");
    expect(new TextDecoder().decode((await previewFirmwareObject(reader, session, second, 20))!)).toBe("entry two");
    expect(new TextDecoder().decode((await previewFirmwareObject(reader, session, second, 20, undefined, 6))!)).toBe("two");
    expect(await previewFirmwareObject(reader, session, second, 20, undefined, 9)).toBeNull();
    session.retained.delete(first.id);
    const reads = reader.readCalls;
    expect(await previewFirmwareObject(reader, session, first, 20)).toBeNull();
    expect(reader.readCalls).toBe(reads);
  });

  it("reads only the requested page of a source signature and clips it at the available end", async () => {
    const bytes = new Uint8Array(512);
    const offset = 256;
    bytes.set([0x27, 0x05, 0x19, 0x56], offset);
    setU32Be(bytes, offset + 12, 128);
    bytes.set([1, 2, 3, 4], offset + 188);
    const reader = new CountingReader(bytes);
    const session = await analyzeFirmware(reader, "bounded.bin");
    const object = session.analysis.objects.find(item => item.label === "U-Boot uImage")!;
    expect(firmwarePreviewRange(reader, session, object)).toEqual({ base: offset, length: 192 });
    const readBytes = reader.readBytes;
    expect(await previewFirmwareObject(reader, session, object, 256, undefined, 188)).toEqual(Uint8Array.of(1, 2, 3, 4));
    expect(await previewFirmwareObject(reader, session, object, 256, undefined, 192)).toBeNull();
    expect(await previewFirmwareObject(reader, session, object, 256, undefined, -1)).toBeNull();
    expect(reader.readBytes).toBe(readBytes + 4);
    expect(firmwarePreviewRange(new MemoryEvidenceReader(bytes.subarray(0, offset + 190)), session, object))
      .toEqual({ base: offset, length: 190 });
  });
});
