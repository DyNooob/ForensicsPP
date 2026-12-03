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
import { extractPrintableStrings, scanBinaryStringRows, stringsToCsv } from "../src/features/strings/analyzer";
import { analyzeBinaryStrings } from "../src/features/strings/binaryStrings";

const encode = (value: string) => new TextEncoder().encode(value);

describe("binary string analysis", () => {
  it("scans beyond 64 MiB and recognizes UTF-16LE on odd positions", () => {
    const boundary = 64 * 1024 * 1024;
    const bytes = new Uint8Array(boundary + 256);
    bytes.set(encode("a plain marker"), 16);
    const utf16 = "odd aligned";
    for (let index = 0; index < utf16.length; index += 1) bytes[boundary + 21 + index * 2] = utf16.charCodeAt(index);
    bytes.set(encode("at-the-end"), bytes.length - 10);
    const result = analyzeBinaryStrings(bytes, 5, "fixture.bin");
    expect(result.coverage.bytesScanned).toBe(bytes.length);
    expect(result.items).toEqual(expect.arrayContaining([
      expect.objectContaining({ offset: boundary + 21, value: utf16, encoding: "UTF-16LE" }),
      expect.objectContaining({ offset: bytes.length - 10, value: "at-the-end", encoding: "ASCII" })
    ]));
  });

  it("maps all IOC source strings and a timestamp token to original byte offsets", () => {
    const bytes = new Uint8Array(512);
    const url = "https://Example.invalid/MixedCase";
    bytes.set(encode("open " + url), 10);
    bytes.set(encode("again " + url), 60);
    const date = "2026-12-03T02:00:00Z";
    const utf16 = "time=" + date;
    for (let index = 0; index < utf16.length; index += 1) bytes[151 + index * 2] = utf16.charCodeAt(index);
    const result = analyzeBinaryStrings(bytes, 5, "fixture.bin");
    expect(result.iocs.find(item => item.type === "URL")).toMatchObject({
      normalized: "https://example.invalid/MixedCase", count: 2,
      sourceStrings: [{ offset: 10, encoding: "ASCII" }, { offset: 60, encoding: "ASCII" }]
    });
    expect(result.timeline.find(item => item.raw === date)).toMatchObject({
      iso: "2026-12-03T02:00:00.000Z", byteOffset: 161, sourceString: { offset: 151, encoding: "UTF-16LE" }
    });
  });

  it("counts results beyond the row budget and retains earliest offsets across encodings", () => {
    const bytes = new Uint8Array(5300 * 8 + 32);
    const utf16 = "FIRST";
    for (let index = 0; index < utf16.length; index += 1) bytes[3 + index * 2] = utf16.charCodeAt(index);
    for (let index = 0; index < 5300; index += 1) bytes.set(encode("hello"), 32 + index * 8);
    const result = scanBinaryStringRows(bytes, 5, 1_000_000);
    expect(result.stringsFound).toBe(5301);
    expect(result.items).toHaveLength(5000);
    expect(result.items[0]).toMatchObject({ offset: 3, value: "FIRST", encoding: "UTF-16LE" });
    expect(result.items.at(-1)?.offset).toBe(32 + 4998 * 8);
  });

  it("reports the independent text budget for extracting indicators", () => {
    const bytes = new Uint8Array(262144 + 80);
    bytes.fill(65, 0, 262144);
    bytes.set(encode("https://example.invalid/late"), 262150);
    const result = analyzeBinaryStrings(bytes, 5, "fixture.bin");
    expect(result.coverage).toMatchObject({
      bytesScanned: bytes.length,
      stringsFound: 17,
      stringsRetained: 17,
      evidenceStringsInspected: 16,
      evidenceCharactersInspected: 262144
    });
    expect(result.iocs).toEqual([]);
    expect(result.items.at(-1)?.value).toBe("https://example.invalid/late");
  });

  it("preserves compatibility for side-evidence readers and splits long runs at exact offsets", () => {
    const bytes = new Uint8Array(16 * 1024 + 15).fill(65);
    const result = extractPrintableStrings(bytes, 5);
    expect(result.items.map(({ offset, length }) => [offset, length])).toEqual([[0, 16384], [16384, 15]]);
    expect(result.asciiText).toContain("0x4000\t" + "A".repeat(15));
    expect(result.iocs).toEqual([]);
    expect(result.timeline).toEqual([]);
  });

  it("keeps extracted values exact while writing potential spreadsheet formulas as CSV text", () => {
    const bytes = encode(' =2+3\0regular text, with "quotes"');
    const result = analyzeBinaryStrings(bytes, 5, "fixture.bin");
    expect(result.items[0].value).toBe(" =2+3");
    expect(stringsToCsv(result.items).split("\n").slice(1)).toEqual([
      "0,0x0,ASCII,5,Text,' =2+3",
      '6,0x6,ASCII,27,Text,"regular text, with ""quotes"""'
    ]);
  });
});
