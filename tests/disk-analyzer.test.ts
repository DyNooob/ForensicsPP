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
import { localizeAnalysisText } from "../src/core/analysisPresentation";
import { analyzeDiskImage } from "../src/features/disk/analyzer";
import { crc32 } from "../src/utils/binary";

class CountingReader extends MemoryEvidenceReader {
  readonly reads: Array<{offset:number;bytes:number}> = [];

  override async read(offset:number,length:number,options:EvidenceReadOptions={}) {
    const bytes=await super.read(offset,length,options);
    this.reads.push({offset,bytes:bytes.length});
    return bytes;
  }
}

function syntheticMbrFat16() {
  const sectors = 64;
  const image = new Uint8Array(sectors * 512);
  const view = new DataView(image.buffer);
  image[510] = 0x55; image[511] = 0xaa;
  const entry = 446;
  image[entry + 4] = 0x06;
  view.setUint32(entry + 8, 1, true);
  view.setUint32(entry + 12, sectors - 1, true);

  const boot = 512;
  image.set(new TextEncoder().encode("MSDOS5.0"), boot + 3);
  view.setUint16(boot + 11, 512, true);
  image[boot + 13] = 1;
  view.setUint16(boot + 14, 1, true);
  image[boot + 16] = 1;
  view.setUint16(boot + 17, 16, true);
  view.setUint16(boot + 19, sectors - 1, true);
  image[boot + 21] = 0xf8;
  view.setUint16(boot + 22, 1, true);
  image.set(new TextEncoder().encode("FORENSIC   "), boot + 43);
  image.set(new TextEncoder().encode("FAT16   "), boot + 54);

  const root = boot + (1 + 1) * 512;
  image.set(new TextEncoder().encode("HELLO   TXT"), root);
  image[root + 11] = 0x20;
  view.setUint16(root + 26, 2, true);
  view.setUint32(root + 28, 5, true);
  return image;
}

function syntheticFat32(fatCopies = 1) {
  const sectorSize = 512;
  const totalSectors = 70_000;
  const reserved = 32;
  const fatSectors = 550;
  const firstData = reserved + fatCopies * fatSectors;
  const image = new Uint8Array(totalSectors * sectorSize);
  const view = new DataView(image.buffer);
  const writeText = (offset: number, text: string) => image.set(new TextEncoder().encode(text), offset);
  const clusterOffset = (cluster: number) => (firstData + cluster - 2) * sectorSize;
  const writeLink = (cluster: number, next: number, copy = 0) =>
    view.setUint32((reserved + copy * fatSectors) * sectorSize + cluster * 4, next, true);
  const writeEntry = (cluster: number, slot: number, alias: string) => {
    const offset = clusterOffset(cluster) + slot * 32;
    writeText(offset, alias);
    image[offset + 11] = 0x20;
    view.setUint16(offset + 26, 21, true);
  };
  const fillCluster = (cluster: number) => {
    for (let slot = 0; slot < 16; slot++) {
      writeEntry(cluster, slot, `ENTRY${String(slot).padStart(3, "0")}TXT`);
    }
  };
  const writeLongSlot = (cluster: number, slot: number, ordinal: number, alias: string, name: string) => {
    const offset = clusterOffset(cluster) + slot * 32;
    image.fill(0, offset, offset + 32);
    const checksum = [...alias].reduce((sum, ch) => (((sum >>> 1) | ((sum & 1) << 7)) + ch.charCodeAt(0)) & 0xff, 0);
    image[offset] = ordinal;
    image[offset + 11] = 0x0f;
    image[offset + 13] = checksum;
    [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].forEach((position, index) =>
      view.setUint16(offset + position, index === name.length ? 0 : index > name.length ? 0xffff : name.charCodeAt(index), true));
  };

  image.set([0xeb, 0x58, 0x90]);
  writeText(3, "MSWIN4.1");
  view.setUint16(11, sectorSize, true);
  image[13] = 1;
  view.setUint16(14, reserved, true);
  image[16] = fatCopies;
  view.setUint32(32, totalSectors, true);
  view.setUint32(36, fatSectors, true);
  view.setUint32(44, 2, true);
  writeText(82, "FAT32   ");
  image.set([0x55, 0xaa], 510);

  fillCluster(2);
  writeLink(2, 7);
  writeLink(7, 0x0fffffff);
  writeEntry(7, 0, "CHAINED TXT");
  return { image, view, clusterOffset, writeLink, writeEntry, fillCluster, writeLongSlot };
}

function writePartition(image: Uint8Array, tableLba: number, slot: number, type: number, start: number, sectors: number) {
  const offset = tableLba * 512 + 446 + slot * 16;
  const view = new DataView(image.buffer);
  image[offset + 4] = type;
  view.setUint32(offset + 8, start, true);
  view.setUint32(offset + 12, sectors, true);
}

function writeFat16Volume(image: Uint8Array, startLba: number, filename: string) {
  const boot = startLba * 512;
  const view = new DataView(image.buffer);
  image.set(new TextEncoder().encode("MSDOS5.0"), boot + 3);
  view.setUint16(boot + 11, 512, true);
  image[boot + 13] = 1;
  view.setUint16(boot + 14, 1, true);
  image[boot + 16] = 1;
  view.setUint16(boot + 17, 16, true);
  view.setUint16(boot + 22, 1, true);
  image.set(new TextEncoder().encode("FAT16   "), boot + 54);
  const root = boot + 2 * 512;
  image.set(new TextEncoder().encode(filename), root);
  image[root + 11] = 0x20;
  view.setUint16(root + 26, 2, true);
  view.setUint32(root + 28, 5, true);
}

function syntheticExtendedMbr() {
  const image = new Uint8Array(128 * 512);
  for (const lba of [0, 10, 50]) { image[lba * 512 + 510] = 0x55; image[lba * 512 + 511] = 0xaa; }
  writePartition(image, 0, 0, 0x0f, 10, 100);
  writePartition(image, 10, 0, 0x06, 1, 20);
  writePartition(image, 10, 1, 0x0f, 40, 60);
  writePartition(image, 50, 0, 0x06, 1, 20);
  writeFat16Volume(image, 11, "FIRST   TXT");
  writeFat16Volume(image, 51, "SECOND  TXT");
  return image;
}

function syntheticGpt(sectorSize = 512) {
  const sectorCount = 128;
  const image = new Uint8Array(sectorCount * sectorSize);
  const view = new DataView(image.buffer);
  image[510] = 0x55; image[511] = 0xaa;
  writePartition(image, 0, 0, 0xee, 1, sectorCount - 1);
  const entryCount = 128, entrySize = 128, arrayBytes = entryCount * entrySize;
  const arraySectors = arrayBytes / sectorSize;
  const firstUsable = 2 + arraySectors, lastUsable = sectorCount - arraySectors - 2;
  const partitionStart = firstUsable + 6;
  const entries = new Uint8Array(arrayBytes);
  entries.set([0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b]);
  const entryView = new DataView(entries.buffer);
  entryView.setBigUint64(32, BigInt(partitionStart), true);
  entryView.setBigUint64(40, BigInt(partitionStart + 10), true);
  for (let index = 0; index < "CASE".length; index++) entryView.setUint16(56 + index * 2, "CASE".charCodeAt(index), true);
  const arrayCrc = crc32(entries);
  const backupArrayLba = sectorCount - 1 - arraySectors;
  image.set(entries, 2 * sectorSize);
  image.set(entries, backupArrayLba * sectorSize);

  function writeHeader(headerLba: number, alternateLba: number, entryLba: number) {
    const offset = headerLba * sectorSize;
    image.set(new TextEncoder().encode("EFI PART"), offset);
    view.setUint32(offset + 8, 0x00010000, true);
    view.setUint32(offset + 12, 92, true);
    view.setBigUint64(offset + 24, BigInt(headerLba), true);
    view.setBigUint64(offset + 32, BigInt(alternateLba), true);
    view.setBigUint64(offset + 40, BigInt(firstUsable), true);
    view.setBigUint64(offset + 48, BigInt(lastUsable), true);
    image.set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16], offset + 56);
    view.setBigUint64(offset + 72, BigInt(entryLba), true);
    view.setUint32(offset + 80, entryCount, true);
    view.setUint32(offset + 84, entrySize, true);
    view.setUint32(offset + 88, arrayCrc, true);
    view.setUint32(offset + 16, crc32(image.subarray(offset, offset + 92)), true);
  }
  writeHeader(1, sectorCount - 1, 2);
  writeHeader(sectorCount - 1, 1, backupArrayLba);
  return { image, partitionStart, backupArrayLba };
}

function refreshGptHeaderCrc(image: Uint8Array, sectorSize: number, lba: number) {
  const offset = sectorSize * lba;
  const view = new DataView(image.buffer);
  view.setUint32(offset + 16, 0, true);
  view.setUint32(offset + 16, crc32(image.subarray(offset, offset + 92)), true);
}

describe("disk image analyzer", () => {
  it("discovers an MBR FAT16 partition and reads its root directory without loading a different API", async () => {
    const result = await analyzeDiskImage(new MemoryEvidenceReader(syntheticMbrFat16()), "disk.img");
    expect(result.scheme).toBe("MBR");
    expect(result.partitions).toHaveLength(1);
    expect(result.partitions[0]).toMatchObject({ startLba: 1, filesystem: "FAT16" });
    expect(result.partitions[0].entries).toContainEqual(expect.objectContaining({ name: "HELLO.TXT", size: 5, cluster: 2, directoryEntryOffset: 0x600 }));
  });

  it("reads only bounded probes from a large FAT image", async () => {
    const image=new Uint8Array(4096*512);
    image.set(syntheticMbrFat16());
    new DataView(image.buffer).setUint32(446+12,4095,true);
    const reader=new CountingReader(image);
    const result=await analyzeDiskImage(reader,"large-fat.img");
    expect(result.partitions[0].entries[0].name).toBe("HELLO.TXT");
    expect(reader.reads[0]).toEqual({offset:0,bytes:512});
    expect(Math.max(...reader.reads.map(read=>read.bytes))).toBeLessThanOrEqual(4096);
    expect(reader.reads.reduce((sum,read)=>sum+read.bytes,0)).toBeLessThan(12*1024);
  });

  it("detects ISO9660 with a narrow descriptor read", async () => {
    const image=new Uint8Array(2*1024*1024);
    image.set(new TextEncoder().encode("CD001"),0x8001);
    image.set(new TextEncoder().encode("TEST VOLUME"),0x8028);
    const reader=new CountingReader(image);
    const result=await analyzeDiskImage(reader,"disc.iso");
    expect(result.partitions[0].filesystem).toBe("ISO9660");
    expect(result.partitions[0].rows).toContainEqual(["Volume identifier","TEST VOLUME"]);
    expect(Math.max(...reader.reads.map(read=>read.bytes))).toBeLessThanOrEqual(4096);
  });

  it("does not read a FAT root directory from the next partition", async () => {
    const image=syntheticMbrFat16();
    const v=new DataView(image.buffer);
    v.setUint32(446+12,4,true);
    v.setUint16(512+17,32,true);
    v.setUint16(512+22,2,true);
    image.set(new TextEncoder().encode("LEAK    TXT"),5*512);
    image[5*512+11]=0x20;
    const result=await analyzeDiskImage(new MemoryEvidenceReader(image),"boundary.img");
    expect(result.partitions[0].entries).toEqual([]);
    expect(result.warnings).toContain("FAT partition 1 root directory is truncated at the partition boundary.");
  });

  it("reports invalid FAT32 root geometry without aborting the disk analysis", async () => {
    const image=syntheticMbrFat16();
    image.set(new TextEncoder().encode("FAT32   "),512+82);
    const result=await analyzeDiskImage(new MemoryEvidenceReader(image),"bad-fat32.img");
    expect(result.partitions[0].filesystem).toBe("FAT32");
    expect(result.partitions[0].entries).toEqual([]);
    expect(result.warnings).toContain("FAT partition 1 has invalid root directory geometry.");
  });

  it("follows a noncontiguous FAT32 root chain and identifies a standalone volume", async () => {
    const fat = syntheticFat32();
    fat.writeLink(2, 0xf0000007);
    fat.fillCluster(7);
    fat.writeEntry(7, 15, "CHAINED TXT");
    const reader = new CountingReader(fat.image);
    const result = await analyzeDiskImage(reader, "fat32.img");
    expect(result.scheme).toBe("Unknown / unpartitioned");
    expect(result.partitions[0]).toMatchObject({
      scheme: "whole-disk", filesystem: "FAT32", fatRoot: { status: "complete", clustersRead: 2 },
    });
    expect(result.partitions[0].entries).toHaveLength(32);
    expect(result.partitions[0].entries.at(-1)?.name).toBe("CHAINED.TXT");
    expect(result.warnings).toEqual([]);
    expect(reader.reads.filter((read) => read.offset === 32 * 512)).toHaveLength(1);
    expect(reader.reads.reduce((total, read) => total + read.bytes, 0)).toBeLessThan(16 * 1024);
  });

  it("reads the active FAT when mirroring is disabled", async () => {
    const fat = syntheticFat32(2);
    fat.view.setUint16(40, 0x0081, true);
    fat.writeLink(2, 0x0ffffff7);
    fat.writeLink(2, 7, 1);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(fat.image), "active-fat.img");
    expect(result.partitions[0].entries.at(-1)?.name).toBe("CHAINED.TXT");
    expect(result.partitions[0].fatRoot).toEqual({ status: "complete", clustersRead: 2 });
    expect(result.warnings).toEqual([]);
  });

  it("keeps a FAT32 boot sector with boot code in the partition-table area as a standalone volume", async () => {
    const fat = syntheticFat32();
    writePartition(fat.image, 0, 0, 0x0c, 128, 512);
    fat.image[446] = 0xea;
    const result = await analyzeDiskImage(new MemoryEvidenceReader(fat.image), "standalone-fat.img");
    expect(result.partitions[0]).toMatchObject({ scheme: "whole-disk", filesystem: "FAT32" });
    expect(result.partitions[0].entries.at(-1)?.name).toBe("CHAINED.TXT");
  });

  it.each([
    [2, "root directory has a cyclic FAT32 cluster chain."],
    [0x0ffffff7, "root directory FAT32 cluster chain points to a bad cluster."],
    [0, "root directory FAT32 cluster chain points outside the data cluster range."],
    [0x0ffffff5, "root directory FAT32 cluster chain points outside the data cluster range."],
    [70_000, "root directory FAT32 cluster chain points outside the data cluster range."],
  ])("retains FAT32 records before an invalid link %d", async (invalidLink, warning) => {
    const fat = syntheticFat32();
    fat.fillCluster(7);
    fat.writeLink(7, invalidLink);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(fat.image), "invalid-chain.img");
    expect(result.partitions[0].entries).toHaveLength(32);
    expect(result.partitions[0].fatRoot).toEqual({ status: "partial", clustersRead: 2 });
    expect(result.warnings).toEqual([`FAT partition 1 ${warning}`]);
    expect(localizeAnalysisText(result.warnings[0], false)).toMatch(/^FAT 分区 1/);
  });

  it("retains whole records when the second FAT32 directory cluster is cut short", async () => {
    const fat = syntheticFat32();
    fat.writeEntry(7, 1, "PARTIAL TXT");
    const reader = new CountingReader(fat.image.subarray(0, fat.clusterOffset(7) + 40));
    const result = await analyzeDiskImage(reader, "truncated-fat.img");
    expect(result.partitions[0].entries).toHaveLength(17);
    expect(result.partitions[0].entries.at(-1)?.name).toBe("CHAINED.TXT");
    expect(result.partitions[0].fatRoot).toEqual({ status: "partial", clustersRead: 1 });
    expect(result.warnings).toContain("FAT partition 1 root directory is truncated at the partition boundary.");
    expect(reader.reads.at(-1)).toEqual({ offset: fat.clusterOffset(7), bytes: 40 });
  });

  it("checks long names across cluster boundaries against the corresponding short name", async () => {
    const fat = syntheticFat32();
    const alias = "LONGNA~1TXT";
    const name = "abcdefghijkl😀.txt";
    fat.writeLongSlot(2, 15, 0x42, alias, name.slice(13));
    fat.writeLongSlot(7, 0, 1, alias, name.slice(0, 13));
    fat.writeEntry(7, 1, alias);
    fat.writeLongSlot(7, 2, 0x41, "WRONG   TXT", "Stale.txt");
    fat.writeEntry(7, 3, "RIGHT   TXT");
    fat.writeLongSlot(7, 4, 0x41, "DELETED TXT", "Deleted.txt");
    fat.writeEntry(7, 5, "DELETED TXT");
    fat.image[fat.clusterOffset(7) + 5 * 32] = 0xe5;
    fat.writeLongSlot(7, 6, 0x42, "MISSING TXT", "suffix.txt");
    fat.writeEntry(7, 7, "MISSING TXT");
    fat.view.setUint16(fat.clusterOffset(7) + 32 + 20, 0xf001, true);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(fat.image), "long-names.img");
    const entries = result.partitions[0].entries.slice(-4);
    expect(entries).toMatchObject([
      { name, cluster: 65557, directoryEntryOffset: fat.clusterOffset(7) + 32, longNameOffsets: [fat.clusterOffset(7), fat.clusterOffset(2) + 15 * 32] },
      { name: "RIGHT.TXT", directoryEntryOffset: fat.clusterOffset(7) + 3 * 32 },
      { name: "?ELETED.TXT", deleted: true, directoryEntryOffset: fat.clusterOffset(7) + 5 * 32 },
      { name: "MISSING.TXT", directoryEntryOffset: fat.clusterOffset(7) + 7 * 32 },
    ]);
    expect(entries.slice(1).every(entry => entry.longNameOffsets === undefined)).toBe(true);
  });

  it("marks a FAT32 listing partial when the preview cap hides another record", async () => {
    const fat = syntheticFat32();
    for (let cluster = 2; cluster <= 258; cluster++) {
      fat.fillCluster(cluster);
      fat.writeLink(cluster, cluster === 257 ? 0x0fffffff : cluster + 1);
    }
    const reader = new MemoryEvidenceReader(fat.image);
    const exact = await analyzeDiskImage(reader, "exact-limit.img");
    expect(exact.partitions[0].entries).toHaveLength(4096);
    expect(exact.partitions[0].fatRoot).toEqual({ status: "complete", clustersRead: 256 });
    fat.writeLink(257, 258);
    const overflow = await analyzeDiskImage(reader, "over-limit.img");
    expect(overflow.partitions[0].entries).toHaveLength(4096);
    expect(overflow.partitions[0].fatRoot).toEqual({ status: "partial", clustersRead: 257 });
    expect(overflow.warnings).toContain("FAT partition 1 root directory reached the 4096-entry preview limit.");
  });

  it("follows EBR links relative to the extended partition and probes both logical volumes", async () => {
    const result = await analyzeDiskImage(new MemoryEvidenceReader(syntheticExtendedMbr()), "extended.img");
    expect(result.partitions.map(({ index, startLba, filesystem }) => ({ index, startLba, filesystem }))).toEqual([
      { index: 1, startLba: 10, filesystem: "Unknown" },
      { index: 5, startLba: 11, filesystem: "FAT16" },
      { index: 6, startLba: 51, filesystem: "FAT16" }
    ]);
    expect(result.partitions[1].entries[0].name).toBe("FIRST.TXT");
    expect(result.partitions[2].entries[0].name).toBe("SECOND.TXT");
    expect(result.warnings).toEqual([]);
  });

  it("stops a cyclic EBR chain without duplicating logical partitions", async () => {
    const image = syntheticExtendedMbr();
    writePartition(image, 50, 1, 0x0f, 40, 60);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "cyclic.img");
    expect(result.partitions.map(({ startLba }) => startLba)).toEqual([10, 11, 51]);
    expect(result.warnings).toContain("Extended partition 1 has a cyclic EBR link at LBA 50.");
  });

  it("recognizes a Linux extended partition and rejects an EBR without a valid signature", async () => {
    const image = syntheticExtendedMbr();
    image[446 + 4] = 0x85;
    image[50 * 512 + 511] = 0;
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "linux-extended.img");
    expect(result.partitions.map(({ index, startLba }) => ({ index, startLba }))).toEqual([
      { index: 1, startLba: 10 }, { index: 5, startLba: 11 }
    ]);
    expect(result.partitions[0].type).toBe("Linux extended");
    expect(result.warnings).toContain("Extended partition 1 has an invalid EBR at LBA 50.");
  });

  it("rejects an EBR link outside its declared extended partition", async () => {
    const image = syntheticExtendedMbr();
    writePartition(image, 50, 1, 0x0f, 110, 1);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "invalid-link.img");
    expect(result.partitions.map(({ startLba }) => startLba)).toEqual([10, 11, 51]);
    expect(result.warnings).toContain("Extended partition 1 has an EBR outside its bounds at LBA 120.");
  });

  it("does not mistake sector zero for an EBR when an extended entry points at the MBR", async () => {
    const image = syntheticExtendedMbr();
    writePartition(image, 0, 0, 0x0f, 0, 100);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "bad-start.img");
    expect(result.partitions.map(({ startLba }) => startLba)).toEqual([0]);
    expect(result.warnings).toContain("Extended partition 1 has an invalid EBR at LBA 0.");
  });

  it.each([512, 4096])("validates primary and backup GPT on %i-byte sectors", async (sectorSize) => {
    const { image, partitionStart } = syntheticGpt(sectorSize);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "gpt.img");
    expect(result.scheme).toBe("GPT");
    expect(result.sectorSize).toBe(sectorSize);
    expect(result.partitions).toHaveLength(1);
    expect(result.partitions[0]).toMatchObject({ startLba: partitionStart, name: "CASE", type: "EFI System" });
    expect(result.rows).toContainEqual(["GPT source", "Primary"]);
    expect(result.rows).toContainEqual(["Backup GPT", "Valid"]);
    expect(result.warnings).toEqual([]);
  });

  it("validates GPT from a Node Buffer without altering source bytes", async () => {
    const source=Buffer.from(syntheticGpt().image);
    const original=Buffer.from(source);
    const result=await analyzeDiskImage(new MemoryEvidenceReader(source),"buffer-gpt.img");
    expect(result.scheme).toBe("GPT");
    expect(result.rows).toContainEqual(["Backup GPT","Valid"]);
    expect(result.warnings).toEqual([]);
    expect(source).toEqual(original);
  });

  it.each([512, 4096])("uses the validated backup GPT when a %i-byte-sector primary header is damaged", async (sectorSize) => {
    const { image, partitionStart } = syntheticGpt(sectorSize);
    image[sectorSize + 8] ^= 1;
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "damaged-header.img");
    expect(result.scheme).toBe("GPT");
    expect(result.partitions[0].startLba).toBe(partitionStart);
    expect(result.rows).toContainEqual(["GPT source", "Backup"]);
    expect(result.warnings).toContain("Primary GPT header CRC32 mismatch; using the validated backup GPT at LBA 127.");
  });

  it("uses the backup when the primary entry array CRC fails, and reports a damaged backup when primary remains valid", async () => {
    const { image } = syntheticGpt();
    image[2 * 512] ^= 1;
    const recovered = await analyzeDiskImage(new MemoryEvidenceReader(image), "damaged-primary-array.img");
    expect(recovered.rows).toContainEqual(["GPT source", "Backup"]);
    expect(recovered.warnings).toContain("Primary GPT partition entry array CRC32 mismatch; using the validated backup GPT at LBA 127.");
    const { image: second } = syntheticGpt();
    second[95 * 512] ^= 1;
    const primary = await analyzeDiskImage(new MemoryEvidenceReader(second), "damaged-backup-array.img");
    expect(primary.rows).toContainEqual(["GPT source", "Primary"]);
    expect(primary.rows).toContainEqual(["Backup GPT", "Invalid"]);
    expect(primary.warnings).toContain("Backup GPT partition entry array CRC32 mismatch.");
  });

  it("does not trust either GPT table when both entry arrays are damaged", async () => {
    const { image } = syntheticGpt();
    image[2 * 512] ^= 1;
    image[95 * 512] ^= 1;
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "damaged-both.img");
    expect(result.scheme).toBe("MBR");
    expect(result.partitions[0].type).toBe("GPT protective");
    expect(result.warnings).toContain("Protective MBR found, but no GPT table could be validated within the analysis limits.");
  });

  it("uses primary GPT while reporting a missing backup header", async () => {
    const { image } = syntheticGpt();
    image[127 * 512] = 0;
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "missing-backup.img");
    expect(result.scheme).toBe("GPT");
    expect(result.rows).toContainEqual(["GPT source", "Primary"]);
    expect(result.rows).toContainEqual(["Backup GPT", "Missing"]);
    expect(result.warnings).toContain("Backup GPT header is missing.");
  });

  it("reports conflicting GPT headers even when both CRC checks pass", async () => {
    const { image } = syntheticGpt();
    image[127 * 512 + 56] ^= 1;
    refreshGptHeaderCrc(image, 512, 127);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "conflicting-headers.img");
    expect(result.rows).toContainEqual(["GPT source", "Primary"]);
    expect(result.warnings).toContain("Primary and backup GPT tables disagree on disk identity, usable range, or partition entries.");
  });

  it("retains a CRC-verified primary partition map from a truncated image", async () => {
    const { image, partitionStart } = syntheticGpt();
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image.slice(0, 64 * 512)), "truncated.img");
    expect(result.scheme).toBe("GPT");
    expect(result.partitions[0].startLba).toBe(partitionStart);
    expect(result.warnings).toContain("GPT usable LBA range extends beyond the available image.");
    expect(result.warnings).toContain("Backup GPT header is missing.");
  });

  it("rejects an out-of-image entry array before attempting to read it", async () => {
    const { image } = syntheticGpt();
    new DataView(image.buffer).setBigUint64(512 + 72, 1000n, true);
    refreshGptHeaderCrc(image, 512, 1);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "bad-array-location.img");
    expect(result.scheme).toBe("GPT");
    expect(result.rows).toContainEqual(["GPT source", "Backup"]);
    expect(result.warnings).toContain("Primary GPT partition entry array is outside its reserved area; using the validated backup GPT at LBA 127.");
  });

  it("reports the GPT entry-array validation budget without reading the declared oversized array", async () => {
    const { image } = syntheticGpt();
    new DataView(image.buffer).setUint32(512 + 80, 131073, true);
    refreshGptHeaderCrc(image, 512, 1);
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "oversized-array.img");
    expect(result.rows).toContainEqual(["GPT source", "Backup"]);
    expect(result.warnings).toContain("Primary GPT partition entry array exceeds the 16 MiB analysis limit; using the validated backup GPT at LBA 127.");
  });

  it("does not promote a stale backup GPT over legacy MBR partitions", async () => {
    const { image } = syntheticGpt();
    image[446 + 4] = 0x07;
    image[512 + 8] ^= 1;
    const result = await analyzeDiskImage(new MemoryEvidenceReader(image), "legacy.img");
    expect(result.scheme).toBe("MBR");
    expect(result.partitions[0].type).toBe("NTFS/exFAT/HPFS");
    expect(result.warnings).toContain("Validated backup GPT was ignored because legacy MBR partitions are present without a protective entry.");
  });
});
