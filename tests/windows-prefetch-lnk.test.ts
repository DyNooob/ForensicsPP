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
import { analyzeWindowsArtifact } from "../src/features/windows/analyzer";
import { expandXpressHuffman } from "../src/features/windows/xpressHuffman";
import { crc32 } from "../src/utils/binary";

const TIME = "2024-01-02T03:04:05.000Z";
const STALE_TIME = "2020-06-01T00:00:00.000Z";
const TIME_TICKS = (value: string) => (BigInt(Date.parse(value)) + 11_644_473_600_000n) * 10_000n;
const CLSID = Buffer.from("0114020000000000c000000000000046", "hex");

function makePrefetch(version: number, metricOffset: number, timeOffset: number, countOffset: number) {
  const path = "\\VOLUME{test}\\证据\\hello.exe";
  const name = Buffer.from(path, "utf16le");
  const namesOffset = metricOffset + (version === 17 ? 20 : 32);
  const file = Buffer.alloc(namesOffset + name.length + 2);
  file.writeUInt32LE(version, 0);
  file.write("SCCA", 4);
  file.writeUInt32LE(file.length, 12);
  file.write("HELLO.EXE", 16, "utf16le");
  file.writeUInt32LE(metricOffset, 84);
  file.writeUInt32LE(1, 88);
  file.writeUInt32LE(namesOffset, 100);
  file.writeUInt32LE(name.length + 2, 104);
  file.writeBigUInt64LE(TIME_TICKS(TIME), timeOffset);
  file.writeBigUInt64LE(TIME_TICKS(STALE_TIME), timeOffset + 8);
  file.writeUInt32LE(14, countOffset);
  file.writeUInt32LE(path.length, metricOffset + (version === 17 ? 12 : 16));
  name.copy(file, namesOffset);
  return { file, path, namesOffset };
}

function literalChunk(bytes: Uint8Array) {
  const pairs = Math.ceil(bytes.length / 2) * 2;
  const fixture = Buffer.alloc(256 + pairs + 2);
  fixture.fill(0x88, 0, 128); // All 256 literal symbols have canonical eight-bit codes.
  for (let index = 0; index < bytes.length; index++) fixture[256 + (index ^ 1)] = bytes[index];
  return fixture;
}

function compressFixture(bytes: Uint8Array, checksum: boolean) {
  const header = Buffer.alloc(checksum ? 12 : 8);
  header.write("MAM");
  header[3] = checksum ? 0x84 : 0x04;
  header.writeUInt32LE(bytes.length, 4);
  const chunks = [header];
  for (let offset = 0; offset < bytes.length; offset += 65536) chunks.push(literalChunk(bytes.subarray(offset, offset + 65536)));
  const fixture = Buffer.concat(chunks);
  if (checksum) fixture.writeUInt32LE(crc32(fixture), 8);
  return fixture;
}

function makeLink(info: Buffer, flags = 0x86) {
  const header = Buffer.alloc(76);
  header.writeUInt32LE(76, 0);
  CLSID.copy(header, 4);
  header.writeUInt32LE(flags, 20);
  const description = Buffer.from("中文快捷方式说明", "utf16le");
  const length = Buffer.alloc(2);
  length.writeUInt16LE(description.length / 2);
  return Buffer.concat([header, info, length, description, Buffer.alloc(4)]);
}

describe("Windows Prefetch", () => {
  it.each([
    [17, 152, 120, 144, 1], [23, 240, 128, 152, 1], [26, 304, 128, 208, 2],
    [30, 304, 128, 208, 2], [30, 296, 128, 200, 2], [31, 296, 128, 200, 2],
  ])("reads v%d at its documented offsets (metrics %d)", (version, metrics, time, count, entries) => {
    const { file, path, namesOffset } = makePrefetch(version, metrics, time, count);
    const result = analyzeWindowsArtifact(file, "HELLO.pf");
    expect(result.rows).toContainEqual(["Run count", "14"]);
    expect(result.timeline).toHaveLength(entries);
    expect(result.timeline[0]).toMatchObject({ iso: TIME, epochMs: Date.parse(TIME) });
    expect(result.records?.[0]).toMatchObject({ fields: { Name: path, Offset: "0x" + namesOffset.toString(16).toUpperCase() },
      sourceRange: { offset: namesOffset, length: path.length * 2 } });
    expect(result.coverage?.status).toBe("structural");
  });

  it("expands a multi-block, checksum-protected MAM file and preserves expanded offsets", () => {
    const first = makePrefetch(31, 296, 128, 200);
    const expanded = Buffer.alloc(65536 + 18);
    first.file.copy(expanded);
    expanded.writeUInt32LE(expanded.length, 12);
    expanded.fill(0x4b, 65536);
    const fixture = compressFixture(expanded, true);
    expect(expandXpressHuffman(fixture.subarray(12), expanded.length)).toEqual(Uint8Array.from(expanded));
    const result = analyzeWindowsArtifact(fixture, "HELLO.pf");
    expect(result.timeline.map(({ iso }) => iso)).toEqual([TIME, STALE_TIME]);
    expect(result.records?.[0].fields["Expanded offset"]).toBe("0x" + first.namesOffset.toString(16).toUpperCase());
    expect(result.records?.[0].sourceRange).toBeUndefined();
    expect(result.records?.[0].fields.Offset).toBeUndefined();
    fixture[fixture.length - 1] ^= 1;
    const corrupted = analyzeWindowsArtifact(fixture, "HELLO.pf");
    expect(corrupted.coverage?.status).toBe("partial");
    expect(corrupted.timeline).toEqual([]);
    expect(corrupted.findings?.[0].detail).toMatch(/CRC-32/);
  });

  it("rejects missing compressed input and unknown Prefetch layouts without inventing timestamps", () => {
    const compressed = Buffer.from("4d414d0440010000", "hex");
    expect(analyzeWindowsArtifact(compressed, "cut.pf").findings?.[0].title).toBe("Prefetch decompression failed");
    const { file } = makePrefetch(99, 304, 128, 208);
    const unsupported = analyzeWindowsArtifact(file, "unknown.pf");
    expect(unsupported.coverage?.status).toBe("partial");
    expect(unsupported.timeline).toEqual([]);
    expect(unsupported.findings?.[0].title).toBe("Unsupported Prefetch layout");
  });

  it("checks XPRESS match boundaries and copies overlapping repeats", () => {
    const fixture = Buffer.alloc(260);
    fixture[65 >>> 1] = 0x10; // 'A' uses the one-bit code zero.
    fixture[129] = 0x22; // Symbols 258 and 259 use the two-bit codes 10 and 11.
    fixture.writeUInt16LE(0x4000, 256); // Literal 'A', then distance one and length five.
    expect(Buffer.from(expandXpressHuffman(fixture, 6)).toString()).toBe("AAAAAA");
    expect(() => expandXpressHuffman(fixture, 4)).toThrow(/output bounds/);
  });
});

describe("Windows shortcuts and text artifacts", () => {
  it("does not borrow the next StringData field as a terminator for a damaged Unicode path", () => {
    const path = Buffer.from("C:\\证据\\路径.txt", "utf16le");
    const info = Buffer.alloc(36 + path.length);
    info.writeUInt32LE(info.length, 0);
    info.writeUInt32LE(36, 4);
    info.writeUInt32LE(1, 8);
    info.writeUInt32LE(36, 28);
    path.copy(info, 36);
    const result = analyzeWindowsArtifact(makeLink(info), "partial.lnk");
    expect(result.rows).toContainEqual(["Link description", "中文快捷方式说明"]);
    expect(result.rows.some(([label]) => label === "Local base path Unicode")).toBe(false);
    expect(result.strings).toEqual([]);
    expect(result.coverage?.status).toBe("partial");
    expect(result.findings?.[0].title).toBe("Invalid LNK path boundaries");
  });

  it("reads the network structure's independent Unicode strings from a 28-byte LinkInfo header", () => {
    const path = "\\\\SERVER\\共享";
    const ansi = Buffer.from("\\\\SERVER\\Share\u0000");
    const unicode = Buffer.from(path + "\u0000", "utf16le");
    const network = Buffer.alloc(28 + ansi.length + unicode.length);
    network.writeUInt32LE(network.length, 0);
    network.writeUInt32LE(28, 8);
    network.writeUInt32LE(28 + ansi.length, 20);
    ansi.copy(network, 28);
    unicode.copy(network, 28 + ansi.length);
    const info = Buffer.alloc(28 + network.length);
    info.writeUInt32LE(info.length, 0);
    info.writeUInt32LE(28, 4);
    info.writeUInt32LE(2, 8);
    info.writeUInt32LE(28, 20);
    network.copy(info, 28);
    const result = analyzeWindowsArtifact(makeLink(info), "network.lnk");
    expect(result.rows).toContainEqual(["Network share Unicode", path]);
    expect(result.strings).toContainEqual(expect.objectContaining({ value: path, encoding: "UTF-16LE", offset: 132 + ansi.length }));
    expect(result.coverage?.status).toBe("structural");
  });

  it("reads UTF-16 registry text and distinguishes Run from a longer key name", () => {
    const text = "\uFEFFWindows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Runtime]\r\n@=\"中文\"\r\n";
    const result = analyzeWindowsArtifact(Buffer.from(text, "utf16le"), "registry.reg");
    expect(result.artifactType).toBe("Registry Export (.reg)");
    expect(result.rows).toContainEqual(["Registry values", "1"]);
    expect(result.rows).toContainEqual(["Persistence-like keys", "0"]);
    expect(result.textPreview).toContain("中文");
  });
});
