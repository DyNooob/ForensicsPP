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

import { gzipSync, strFromU8, strToU8, zlibSync, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { containerKind, expandContainer } from "../src/features/file/containerExtractors";
import { scanRecursiveCarvableObjects } from "../src/features/file/recursiveCarver";
import { zipWithRepeatedNames } from "./fixtures/repeatedZipEntries";
import { parseZipCentralDirectory } from "../src/features/archive/zipDirectory";

const limits = { maxEntries: 64, maxEntryBytes: 1024 * 1024, maxTotalBytes: 4 * 1024 * 1024 };

function tarWithFile(name: string, data: Uint8Array) {
  const header = new Uint8Array(512);
  header.set(strToU8(name).subarray(0, 100), 0);
  header.set(strToU8(data.length.toString(8).padStart(11, "0") + "\0"), 124);
  header[156] = 0x30;
  header.set(strToU8("ustar\0"), 257);
  header.fill(0x20, 148, 156);
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  header.set(strToU8(checksum.toString(8).padStart(6, "0") + "\0 "), 148);
  const output = new Uint8Array(512 + Math.ceil(data.length / 512) * 512 + 1024);
  output.set(header, 0);
  output.set(data, 512);
  return output;
}

function odcWithFiles(entries: [string, string][]) {
  const oct = (value: number, length: number) => value.toString(8).padStart(length, "0");
  return strToU8([...entries, ["TRAILER!!!", ""]].map(([name, payload], index) =>
    "070707" + oct(0, 6) + oct(index + 1, 6) + oct(0o100644, 6) + oct(0, 6) + oct(0, 6) +
    oct(1, 6) + oct(0, 6) + oct(0, 11) + oct(name.length + 1, 6) + oct(payload.length, 11) +
    name + "\0" + payload
  ).join(""));
}

describe("container extractor registry", () => {
  it("expands ZIP, zlib, and TAR through the same interface", () => {
    const zip = zipSync({ "config.json": strToU8('{"ok":true}') });
    expect(containerKind(zip)).toBe("zip");
    expect(expandContainer(zip, limits)[0].name).toBe("config.json");

    const zlib = zlibSync(strToU8("SQLite format 3\0payload"));
    expect(containerKind(zlib)).toBe("zlib");
    expect(new TextDecoder().decode(expandContainer(zlib, limits)[0].bytes)).toContain("SQLite format 3");

    const tar = tarWithFile("etc/config.json", strToU8("hello"));
    expect(containerKind(tar)).toBe("tar");
    expect(expandContainer(tar, limits)[0].name).toBe("etc/config.json");
  });

  it("lets recursive carving descend into TAR entries", () => {
    const sqlite = new Uint8Array(512);
    sqlite.set(strToU8("SQLite format 3\0"));
    const tar = tarWithFile("data/app.db", sqlite);
    const rows = scanRecursiveCarvableObjects(tar, { maxDepth: 3, maxObjects: 64 });
    expect(rows.some((row) => row.virtualPath.includes("data/app.db") && row.label === "SQLite")).toBe(true);
  });

  it("expands the same odd-length ODC records in recursive analysis", () => {
    const input = odcWithFiles([["alpha", "odd"], ["xy", "second payload"]]);
    expect(containerKind(input)).toBe("cpio");
    expect(expandContainer(input, limits).map(entry => [entry.name, strFromU8(entry.bytes)]))
      .toEqual([["alpha", "odd"], ["xy", "second payload"]]);
  });

  it("expands each ZIP record independently when names and sizes agree", () => {
    const entries = expandContainer(zipWithRepeatedNames(), limits);
    expect(entries.map(entry => [entry.name, strFromU8(entry.bytes)])).toEqual([
      ["notes-a.txt", "entry one"],
      ["notes-a.txt", "entry two"]
    ]);
  });

  it("keeps the second ZIP record if the first payload fails its CRC", () => {
    const zip = zipWithRepeatedNames();
    const first = parseZipCentralDirectory(zip)!.entries[0];
    zip[first.zip!.headerOffset + 30 + first.name.length] ^= 1;
    const remaining = expandContainer(zip, limits);
    expect(remaining.map(entry => [entry.entryNumber, strFromU8(entry.bytes)])).toEqual([[2, "entry two"]]);
  });

  it("keeps distinct recursive CPIO results for matching paths, sizes, and types", () => {
    const source = odcWithFiles([["same.txt", "entry one"], ["same.txt", "entry two"]]);
    const entries = scanRecursiveCarvableObjects(source).filter(row => row.origin === "archive-entry");
    expect(entries.map(entry => strFromU8(entry.bytes))).toEqual(["entry one", "entry two"]);
    expect(new Set(entries.map(entry => entry.virtualPath)).size).toBe(2);
  });

  it.each([gzipSync, zlibSync])("preserves ordinary wrapper payloads and applies the caller's output budget", compress => {
    const payload = strToU8("record\n".repeat(6_000));
    const packed = compress(payload, { level: 0 });
    expect(expandContainer(packed, limits)[0].bytes).toEqual(payload);
    expect(expandContainer(packed, { ...limits, maxEntryBytes: 64 })).toEqual([]);
  });
});
