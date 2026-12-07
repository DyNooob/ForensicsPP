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
import { strToU8, zipSync } from "fflate";
import { inflateZipEntry } from "../src/features/archive/zipEntry";
import { MAX_CLASSIC_ZIP_ENTRIES, parseZipCentralDirectory, readZipDirectory, readZipEntryPayload, validateZipExpansion } from "../src/features/archive/zipDirectory";

function centralDirectoryFixture(compressed: number, uncompressed: number) {
  const name = new TextEncoder().encode("payload.bin");
  const centralSize = 46 + name.length;
  const bytes = new Uint8Array(centralSize + 22);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, 0x02014b50, true);
  view.setUint16(8, 0x0800, true);
  view.setUint16(10, 8, true);
  view.setUint32(20, compressed, true);
  view.setUint32(24, uncompressed, true);
  view.setUint16(28, name.length, true);
  bytes.set(name, 46);
  const eocd = centralSize;
  view.setUint32(eocd, 0x06054b50, true);
  view.setUint16(eocd + 8, 1, true);
  view.setUint16(eocd + 10, 1, true);
  view.setUint32(eocd + 12, centralSize, true);
  view.setUint32(eocd + 16, 0, true);
  return bytes;
}

describe("ZIP central-directory preflight", () => {
  it("reads entry sizes without inflating file data", () => {
    const directory = parseZipCentralDirectory(centralDirectoryFixture(100, 1000));
    expect(directory?.entries[0]).toMatchObject({ name: "payload.bin", compressed: 100, uncompressed: 1000 });
    expect(directory?.totalUncompressed).toBe(1000);
  });

  it("rejects a high-ratio entry before decompression", () => {
    const bytes = centralDirectoryFixture(1024, 64 * 1024 * 1024);
    expect(() => validateZipExpansion(bytes, {
      maxEntries: 10,
      maxEntryUncompressed: 128 * 1024 * 1024,
      maxTotalUncompressed: 256 * 1024 * 1024,
      maxCompressionRatio: 500,
      ratioGuardMinimum: 16 * 1024 * 1024
    })).toThrow(/compression ratio/i);
  });

  it("reads a large ZIP and extracts only the selected range", async () => {
    const payload = "This is the selected file.".repeat(10);
    const zip = zipSync({ "large.bin": [new Uint8Array(8 * 1024 * 1024), { level: 0 }], "selected.txt": strToU8(payload) });
    const file = new File([zip], "large.zip");
    const slice = vi.spyOn(file, "slice");
    const fullRead = vi.spyOn(file, "arrayBuffer");
    const directory = await readZipDirectory(file);
    const entry = directory!.entries[1];
    const bytes = await readZipEntryPayload(file, entry);
    const compressed = new Uint8Array(bytes);
    expect(new TextDecoder().decode(inflateZipEntry(compressed, entry.method, entry.uncompressed, entry.zip!.crc32))).toBe(payload);
    expect(fullRead).not.toHaveBeenCalled();
    expect(slice.mock.calls.reduce((sum, [start, end]) => sum + ((end ?? file.size) - (start ?? 0)), 0)).toBeLessThan(70_000);
    expect(() => inflateZipEntry(compressed, entry.method, entry.uncompressed, 0)).toThrow(/CRC-32/);
  });

  it("keeps the true directory when a comment contains the end signature", () => {
    const zip = zipSync({ "found.txt": strToU8("found") });
    const originalEnd = zip.length - 22;
    const extended = new Uint8Array(zip.length + 22);
    extended.set(zip);
    extended.set([0x50, 0x4b, 0x05, 0x06], zip.length);
    new DataView(extended.buffer).setUint16(originalEnd + 20, 22, true);
    expect(parseZipCentralDirectory(extended)).toMatchObject({ entries: [{ name: "found.txt" }], eocdOffset: originalEnd });
  });

  it("distinguishes an entry limit from an unreadable directory record", () => {
    const zip = zipSync({ "one": strToU8("first"), "two": strToU8("second") });
    const first = parseZipCentralDirectory(zip)!.entries[0];
    expect(parseZipCentralDirectory(zip, 1)).toMatchObject({ skipped: 1, issue: "entry-limit" });
    zip[first.zip!.directoryOffset + 46 + first.name.length] = 0;
    expect(parseZipCentralDirectory(zip)).toMatchObject({ skipped: 1, issue: "malformed" });
  });

  it("lists all classic entry numbers while honoring the directory byte budget", async () => {
    const entryWidth = 46 + 5;
    const centralSize = MAX_CLASSIC_ZIP_ENTRIES * entryWidth;
    const bytes = new Uint8Array(centralSize + 22);
    const view = new DataView(bytes.buffer);
    for (let index = 0; index < MAX_CLASSIC_ZIP_ENTRIES; index++) {
      const cursor = index * entryWidth;
      view.setUint32(cursor, 0x02014b50, true);
      view.setUint16(cursor + 28, 5, true);
      const name = String(index + 1).padStart(5, "0");
      for (let digit = 0; digit < name.length; digit++) bytes[cursor + 46 + digit] = name.charCodeAt(digit);
    }
    view.setUint32(centralSize, 0x06054b50, true);
    view.setUint16(centralSize + 8, MAX_CLASSIC_ZIP_ENTRIES, true);
    view.setUint16(centralSize + 10, MAX_CLASSIC_ZIP_ENTRIES, true);
    view.setUint32(centralSize + 12, centralSize, true);
    const file = new Blob([bytes]);
    const fullRead = vi.spyOn(file, "arrayBuffer");
    const listing = await readZipDirectory(file, { maxEntries: MAX_CLASSIC_ZIP_ENTRIES });
    expect(listing).toMatchObject({ skipped: 0, declaredEntries: 65_534 });
    expect(listing?.issue).toBeUndefined();
    expect(listing?.entries).toHaveLength(65_534);
    expect(listing?.entries[2000].name).toBe("02001");
    expect(listing?.entries.at(-1)?.name).toBe("65534");
    const partial = await readZipDirectory(file, { maxEntries: MAX_CLASSIC_ZIP_ENTRIES, maxDirectoryBytes: entryWidth * 2 + 30 });
    expect(partial).toMatchObject({ skipped: 65_532, issue: "directory-limit" });
    expect(partial?.entries).toHaveLength(2);
    expect(fullRead).not.toHaveBeenCalled();
  });
});
