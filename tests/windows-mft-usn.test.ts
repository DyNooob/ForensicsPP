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

const sampleTime = "2026-01-01T00:00:00.000Z";
const sampleFiletime = (11644473600000n + BigInt(Date.parse(sampleTime))) * 10000n;

function setU64(view: DataView, offset: number, value: bigint) { view.setBigUint64(offset, value, true); }

function syntheticMftRecord(size = 1024) {
  const bytes = new Uint8Array(size); const view = new DataView(bytes.buffer);
  const sectorCount = size / 512;
  const attr = (0x30 + (sectorCount + 1) * 2 + 7) & ~7;
  bytes.set(new TextEncoder().encode("FILE"), 0);
  view.setUint16(4, 0x30, true); view.setUint16(6, sectorCount + 1, true);
  view.setUint16(0x10, 2, true); view.setUint16(0x14, attr, true); view.setUint16(0x16, 1, true); view.setUint32(0x2c, 42, true);
  view.setUint32(0x18, attr + 116, true); view.setUint32(0x1c, size, true);
  view.setUint16(0x30, 0xaaaa, true); view.setUint16(0x32, 0, true); view.setUint16(0x34, 0, true);
  for (let sector = 1; sector <= sectorCount; sector++) view.setUint16(sector * 512 - 2, 0xaaaa, true);
  const value = attr + 24, name = "test.txt", nameBytes = new TextEncoder().encode(name.split("").join("\u0000") + "\u0000");
  const valueLength = 66 + name.length * 2, attrLength = 112;
  view.setUint32(attr, 0x30, true); view.setUint32(attr + 4, attrLength, true); bytes[attr + 8] = 0; view.setUint32(attr + 16, valueLength, true); view.setUint16(attr + 20, 24, true);
  setU64(view, value, 5n); setU64(view, value + 8, sampleFiletime);
  bytes[value + 64] = name.length; bytes[value + 65] = 1; bytes.set(nameBytes.subarray(0, name.length * 2), value + 66);
  view.setUint32(attr + attrLength, 0xffffffff, true);
  return bytes;
}

function syntheticUsn() {
  const name = "alpha.txt"; const nameBytes = new TextEncoder().encode(name.split("").join("\u0000") + "\u0000");
  const length = 60 + name.length * 2; const bytes = new Uint8Array(length); const view = new DataView(bytes.buffer);
  view.setUint32(0, length, true); view.setUint16(4, 2, true); setU64(view, 8, 42n); setU64(view, 16, 5n); setU64(view, 24, 99n);
  setU64(view, 32, sampleFiletime);
  view.setUint32(40, 0x100 | 0x80000000, true); view.setUint32(52, 0x20, true); view.setUint16(56, name.length * 2, true); view.setUint16(58, 60, true); bytes.set(nameBytes.subarray(0, name.length * 2), 60);
  return bytes;
}

describe("NTFS Windows artifacts", () => {
  it("parses MFT FILE records after update-sequence fixup", () => {
    const result = analyzeWindowsArtifact(syntheticMftRecord(), "$MFT");
    expect(result.artifactType).toBe("NTFS $MFT");
    expect(result.records?.[0]).toMatchObject({ kind: "MFT", fields: { Record: "42", Filename: "test.txt", "Parent record": "5" },
      sourceRange: { offset: 0, length: 1024 } });
    expect(result.timeline[0]).toMatchObject({ iso: sampleTime, recordId: result.records?.[0].id });
  });

  it("parses USN v2 records and reason flags", () => {
    const bytes = syntheticUsn();
    const result = analyzeWindowsArtifact(bytes, "$UsnJrnl:$J");
    expect(result.artifactType).toBe("NTFS $UsnJrnl:$J");
    expect(result.records?.[0]).toMatchObject({ kind: "USN v2", fields: { Name: "alpha.txt", "File reference": "42", USN: "99" },
      sourceRange: { offset: 0, length: bytes.length } });
    expect(result.records?.[0].fields.Reason).toContain("FILE_CREATE");
    expect(result.timeline[0]).toMatchObject({ iso: sampleTime, recordId: result.records?.[0].id });
  });

  it("recognizes a single 4 KiB MFT slot and never updates source bytes during fixup", () => {
    const bytes = Buffer.from(syntheticMftRecord(4096));
    const original = Buffer.from(bytes);
    const result = analyzeWindowsArtifact(bytes, "evidence.mft");
    expect(result.rows).toContainEqual(["MFT record size", "4096 B"]);
    expect(result.coverage).toEqual({ status: "structural", bytesProcessed: 4096 });
    expect(result.records?.[0]).toMatchObject({ fields: { Offset: "0x0", Record: "42", Filename: "test.txt" } });
    expect(bytes).toEqual(original);
  });

  it("keeps good MFT records and explains unreadable fixups and the truncated tail", () => {
    const first = Buffer.from(syntheticMftRecord());
    const broken = Buffer.from(first);
    broken[1022] = 0;
    const input = Buffer.concat([first, broken, first.subarray(0, 83)]);
    const result = analyzeWindowsArtifact(input, "$MFT");
    expect(result.records).toHaveLength(1);
    expect(result.coverage).toEqual({ status: "partial", bytesProcessed: 2048 });
    expect(result.findings?.map(({ title }) => title)).toEqual(["Unreadable MFT slots", "Truncated MFT record"]);
  });

  it("rejects a filename length extending beyond its MFT attribute", () => {
    const bytes = new Uint8Array(syntheticMftRecord());
    const view = new DataView(bytes.buffer);
    bytes[view.getUint16(0x14, true) + 24 + 64] = 255;
    const result = analyzeWindowsArtifact(bytes, "$MFT");
    expect(result.records?.[0]).toMatchObject({ fields: { Filename: "--" } });
    expect(result.findings?.[0].title).toBe("Partial MFT attributes");
  });

  it("retains every byte of USN v3 file IDs and never reads a short record's fields from its neighbor", () => {
    const name = "中文证据.txt";
    const nameBytes = Buffer.from(name, "utf16le");
    const valid = Buffer.alloc(96);
    const fileId = "0100000000002000FFEEDDCCBBAA9988";
    const parentId = "0807060504030201ABCDEF1234567890";
    valid.writeUInt32LE(valid.length, 0);
    valid.writeUInt16LE(3, 4);
    Buffer.from(fileId, "hex").copy(valid, 8);
    Buffer.from(parentId, "hex").copy(valid, 24);
    valid.writeBigInt64LE(123987456789n, 40);
    valid.writeUInt32LE(0x210800, 56);
    valid.writeUInt16LE(nameBytes.length, 72);
    valid.writeUInt16LE(76, 74);
    nameBytes.copy(valid, 76);
    const short = Buffer.alloc(72);
    short.writeUInt32LE(72, 0);
    short.writeUInt16LE(3, 4);
    const source = Buffer.concat([short, Buffer.alloc(64), valid, valid.subarray(0, 31)]);
    const result = analyzeWindowsArtifact(source, "evidence.j");
    expect(result.records).toHaveLength(1);
    expect(result.records?.[0]).toMatchObject({
      fields: { Offset: "0x88", Name: name, "File reference": "0x" + fileId, "Parent reference": "0x" + parentId, USN: "123987456789" },
    });
    expect(result.records?.[0].fields.Reason).toContain("SECURITY_CHANGE");
    expect(result.records?.[0].fields.Reason).toContain("STREAM_CHANGE");
    expect(result.coverage?.status).toBe("partial");
    expect(result.findings?.[0].title).toBe("Invalid USN data");
  });

  it("skips sparse zero regions and identifies unsupported USN v4 records", () => {
    const v4 = Buffer.alloc(64);
    v4.writeUInt32LE(v4.length, 0);
    v4.writeUInt16LE(4, 4);
    const source = Buffer.concat([Buffer.alloc(4096), v4, syntheticUsn()]);
    const result = analyzeWindowsArtifact(source, "$UsnJrnl:$J");
    expect(result.records?.[0]).toMatchObject({ fields: { Offset: "0x1040", Name: "alpha.txt" } });
    expect(result.findings?.map(({ title }) => title)).toEqual(["Unsupported USN records"]);
  });
});
