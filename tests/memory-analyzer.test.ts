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
import { MemoryEvidenceReader, type EvidenceReadOptions } from "../src/core/evidence/reader";
import { analyzeMemoryTriage, memoryWarningLevel } from "../src/features/memory/analyzer";
import { locateMemoryAddress, parseMemoryAddress } from "../src/features/memory/minidump";

function minidump(directoryRva: number, moduleRva: number, nameRva: number) {
  const bytes = new Uint8Array(nameRva + 128);
  const view = new DataView(bytes.buffer);
  bytes.set([0x4d, 0x44, 0x4d, 0x50]);
  view.setUint32(4, 0xa793, true);
  view.setUint32(8, 1, true);
  view.setUint32(12, directoryRva, true);
  view.setUint32(directoryRva, 4, true);
  view.setUint32(directoryRva + 4, 112, true);
  view.setUint32(directoryRva + 8, moduleRva, true);
  view.setUint32(moduleRva, 1, true);
  view.setBigUint64(moduleRva + 4, 0x140000000n, true);
  view.setUint32(moduleRva + 12, 8192, true);
  view.setUint32(moduleRva + 24, nameRva, true);
  const name = "C:\\Evidence\\分析模块.dll";
  view.setUint32(nameRva, name.length * 2, true);
  for (let index = 0; index < name.length; index++) view.setUint16(nameRva + 4 + index * 2, name.charCodeAt(index), true);
  return { bytes, view, name };
}

class CountingReader extends MemoryEvidenceReader {
  readonly reads: Array<{ offset: number; length: number }> = [];

  override async read(offset: number, length: number, options?: EvidenceReadOptions) {
    this.reads.push({ offset, length });
    return super.read(offset, length, options);
  }
}

describe("memory triage", () => {
  it("maps 64-bit addresses through overlapping MemoryList and sequential Memory64 ranges without inventing backing bytes", async () => {
    const bytes = new Uint8Array(700);
    const view = new DataView(bytes.buffer);
    bytes.set(new TextEncoder().encode("MDMP"));
    view.setUint32(8, 2, true);
    view.setUint32(12, 32, true);
    [5, 36, 80, 9, 64, 128].forEach((value, index) => view.setUint32(32 + index * 4, value, true));
    const address = 0x20000000000001n;
    view.setUint32(80, 2, true);
    for (const [index, [start, length, rva]] of [[address, 16, 256], [address + 8n, 8, 300]].entries()) {
      const offset = 84 + index * 16;
      view.setBigUint64(offset, BigInt(start), true);
      view.setUint32(offset + 8, Number(length), true);
      view.setUint32(offset + 12, Number(rva), true);
    }
    view.setBigUint64(128, 3n, true);
    view.setBigUint64(136, 688n, true);
    for (const [index, [start, size]] of [[0xffff_ffff_ffff_fffen, 4n], [address + 100n, 16n], [address + 512n, 1n << 56n]].entries()) {
      const offset = 144 + index * 16;
      view.setBigUint64(offset, start, true);
      view.setBigUint64(offset + 8, size, true);
    }
    const analysis = await analyzeMemoryTriage(new MemoryEvidenceReader(bytes), "ranges.dmp");
    expect(analysis.ranges).toMatchObject([
      { stream: "MemoryList", startAddress: "0x20000000000001", fileOffset: 256, availableBytes: 16 },
      { stream: "MemoryList", fileOffset: 300, availableBytes: 8 },
      { stream: "Memory64List", descriptorOffset: 160, fileOffset: 692, availableBytes: 8, byteLength: "16" },
      { stream: "Memory64List", fileOffset: null, availableBytes: 0, byteLength: "72057594037927936" },
    ]);
    expect(analysis.ranges.map(range => locateMemoryAddress(range, address + 10n))).toEqual([{ fileOffset: 266 }, { fileOffset: 302 }, null, null]);
    expect(locateMemoryAddress(analysis.ranges[2], address + 107n)).toEqual({ fileOffset: 699 });
    expect(locateMemoryAddress(analysis.ranges[2], address + 108n)).toEqual({ fileOffset: null });
    expect(analysis.warnings).toContain("Minidump memory range directory contains 1 invalid virtual span(s).");
    expect(analysis.warnings).toContain("Minidump backing data is missing or incomplete for 2 memory range(s).");
    expect(parseMemoryAddress("9007199254740993")).toBe(address);
    expect(parseMemoryAddress("FFFF8000`00000134")).toBe(0xffff800000000134n);
    expect(parseMemoryAddress("FFFF800000000134")).toBe(0xffff800000000134n);
    expect(parseMemoryAddress("0x10000000000000000")).toBeNull();
    expect(parseMemoryAddress("123junk")).toBeNull();
  });
  it("reports an incomplete Minidump header without discarding the format and size", async () => {
    const bytes = new TextEncoder().encode("MDMP");
    const result = await analyzeMemoryTriage(new MemoryEvidenceReader(bytes), "short.dmp");
    expect(result).toMatchObject({ format: "Windows Minidump", size: 4, modules: [], peHits: [] });
    expect(result.warnings).toContain("Minidump header is incomplete. Expected at least 32 bytes.");
  });

  it("finds a bounded PE header in a raw memory image", async () => {
    const bytes = new Uint8Array(4096);
    const offset = 100;
    bytes.set([0x4d, 0x5a], offset);
    new DataView(bytes.buffer).setUint32(offset + 0x3c, 0x80, true);
    bytes.set([0x50, 0x45, 0x00, 0x00], offset + 0x80);
    const view = new DataView(bytes.buffer);
    view.setUint16(offset + 0x84, 0x8664, true);
    view.setUint16(offset + 0x86, 3, true);
    const result = await analyzeMemoryTriage(new MemoryEvidenceReader(bytes), "memory.raw");
    expect(result.format).toContain("Raw memory");
    expect(result.peHits).toContainEqual(expect.objectContaining({ offset, machine: "x64", sections: 3 }));
  });

  it("reads the stream directory, module list and its UTF-16 name beyond the first scan window", async () => {
    const directoryRva = 10 * 1024 * 1024;
    const moduleRva = directoryRva + 4096;
    const nameRva = 11 * 1024 * 1024;
    const dump = minidump(directoryRva, moduleRva, nameRva);
    const reader = new CountingReader(dump.bytes);
    const result = await analyzeMemoryTriage(reader, "remote-module.dmp");
    expect(result.modules).toEqual([{ base: "0x140000000", size: 8192, timestamp: "--", name: dump.name }]);
    expect(result.rows).toContainEqual(["Streams read", "1"]);
    expect(result.rows).toContainEqual(["Declared modules", "1"]);
    expect(result.warnings.filter((warning) => memoryWarningLevel(warning) === "warn")).toEqual([]);
    expect(reader.reads).toEqual(expect.arrayContaining([
      { offset: 0, length: 32 },
      { offset: directoryRva, length: 12 },
      { offset: moduleRva + 4, length: 108 },
      { offset: nameRva + 4, length: dump.name.length * 2 },
    ]));
  });

  it("preserves complete modules and reports an overdeclared module count without reading past its stream", async () => {
    const dump = minidump(32, 128, 512);
    dump.view.setUint32(128, 2, true);
    const reader = new CountingReader(dump.bytes);
    const result = await analyzeMemoryTriage(reader, "truncated-modules.dmp");
    expect(result.modules.map((module) => module.name)).toEqual([dump.name]);
    expect(result.rows).toContainEqual(["Declared modules", "2"]);
    expect(result.warnings).toContain("The Minidump module list is truncated within its declared range.");
    expect(reader.reads.filter(({ offset }) => offset > 128 && offset < 512)).toEqual([{ offset: 132, length: 108 }]);
  });

  it("warns on an unreadable directory instead of treating header bytes as stream entries", async () => {
    const dump = minidump(32, 128, 512);
    dump.view.setUint32(12, 4, true);
    const result = await analyzeMemoryTriage(new MemoryEvidenceReader(dump.bytes), "invalid-directory.dmp");
    expect(result.rows).toContainEqual(["Streams read", "0"]);
    expect(result.modules).toEqual([]);
    expect(result.warnings).toContain("The Minidump stream directory is truncated or outside the file.");
  });

  it("reports a malformed UTF-16 length while keeping independent module fields", async () => {
    const dump = minidump(32, 128, 512);
    dump.view.setUint32(512, 7, true);
    const result = await analyzeMemoryTriage(new MemoryEvidenceReader(dump.bytes), "invalid-name.dmp");
    expect(result.modules[0]).toMatchObject({ name: "--", base: "0x140000000", size: 8192 });
    expect(result.warnings).toContain("Minidump module names unavailable for 1 record within the file or preview limits.");
  });
});
