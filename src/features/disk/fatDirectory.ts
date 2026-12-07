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

export type DiskFileEntry = {
  name: string;
  kind: string;
  size: number;
  cluster: number;
  deleted: boolean;
  /** Absolute byte offset of the short directory entry in the image. */
  directoryEntryOffset: number;
  /** Absolute byte offsets in decoded name-segment order. */
  longNameOffsets?: number[];
};

export type FatRootCoverage = { status: "complete" | "partial"; clustersRead: number };

type FatRootResult = {
  entries: DiskFileEntry[];
  coverage: FatRootCoverage;
  warning?: string;
};

type LongName = { checksum: number; nextOrdinal: number; units: number[]; offsets: number[] };

export const FAT_DIRECTORY_SLOT_BYTES = 32;
const MAX_ROOT_ENTRIES = 4096;
const MAX_ROOT_BYTES = 4 * 1024 * 1024;
const MAX_ROOT_CLUSTERS = 4096;
const FAT32_CLUSTER_MASK = 0x0fffffff;
const FAT32_RESERVED = 0x0ffffff0;
const FAT32_BAD = 0x0ffffff7;
const FAT32_END = 0x0ffffff8;
const LONG_NAME_OFFSETS = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
const shortNameDecoder = new TextDecoder("windows-1252");

function shortNameChecksum(bytes: Uint8Array, offset: number) {
  let checksum = 0;
  for (let index = offset; index < offset + 11; index++) {
    checksum = (((checksum >>> 1) | ((checksum & 1) << 7)) + bytes[index]) & 0xff;
  }
  return checksum;
}

function readLongNameSlot(bytes: Uint8Array, view: DataView, offset: number, imageOffset: number, pending?: LongName): LongName | undefined {
  const id = bytes[offset];
  const ordinal = id & 0x1f;
  if ((id & 0xa0) || ordinal < 1 || ordinal > 20 || bytes[offset + 12] || view.getUint16(offset + 26, true)) return;
  const checksum = bytes[offset + 13];
  const name = id & 0x40 ? { checksum, nextOrdinal: ordinal, units: [], offsets: [] } : pending;
  if (!name || name.nextOrdinal !== ordinal || name.checksum !== checksum) return;
  name.offsets[ordinal - 1] = imageOffset;
  const start = (ordinal - 1) * LONG_NAME_OFFSETS.length;
  LONG_NAME_OFFSETS.forEach((position, index) => {
    name.units[start + index] = view.getUint16(offset + position, true);
  });
  name.nextOrdinal--;
  return name;
}

function shortName(bytes: Uint8Array, offset: number, deleted: boolean) {
  const first = bytes[offset];
  const prefix = deleted ? "?" : first === 0x05 ? shortNameDecoder.decode(Uint8Array.of(0xe5)) : "";
  const base = prefix + shortNameDecoder.decode(bytes.subarray(offset + Number(Boolean(prefix)), offset + 8)).trimEnd();
  const extension = shortNameDecoder.decode(bytes.subarray(offset + 8, offset + 11)).trimEnd();
  return extension ? `${base}.${extension}` : base;
}

class FatDirectory {
  readonly entries: DiskFileEntry[] = [];
  private pendingName?: LongName;

  constructor(private readonly fat32: boolean) {}

  read(bytes: Uint8Array, imageOffset: number): "end" | "more" | "limit" {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    for (let offset = 0; offset + FAT_DIRECTORY_SLOT_BYTES <= bytes.length; offset += FAT_DIRECTORY_SLOT_BYTES) {
      const first = bytes[offset];
      if (first === 0) return "end";
      const attributes = bytes[offset + 11];
      if (attributes === 0x0f) {
        this.pendingName = readLongNameSlot(bytes, view, offset, imageOffset + offset, this.pendingName);
        continue;
      }
      const pendingName = this.pendingName;
      this.pendingName = undefined;
      if (attributes & 0x08) continue;

      const deleted = first === 0xe5;
      let name = "";
      let longNameOffsets: number[] | undefined;
      if (!deleted && pendingName?.nextOrdinal === 0 && pendingName.checksum === shortNameChecksum(bytes, offset)) {
        const end = pendingName.units.findIndex((unit) => unit === 0 || unit === 0xffff);
        const units = end === -1 ? pendingName.units : pendingName.units.slice(0, end);
        if (units.length <= 255) {
          name = String.fromCharCode(...units);
          if (name) longNameOffsets = pendingName.offsets;
        }
      }
      name = name || shortName(bytes, offset, deleted);
      if (!name) continue;
      if (this.entries.length === MAX_ROOT_ENTRIES) return "limit";
      const highCluster = this.fat32 ? view.getUint16(offset + 20, true) & 0x0fff : 0;
      this.entries.push({
        name,
        kind: attributes & 0x10 ? "directory" : "file",
        cluster: (highCluster << 16) | view.getUint16(offset + 26, true),
        size: view.getUint32(offset + 28, true),
        deleted,
        directoryEntryOffset: imageOffset + offset,
        ...(longNameOffsets && { longNameOffsets }),
      });
    }
    return "more";
  }

  result(clustersRead: number, warning?: string): FatRootResult {
    return { entries: this.entries, coverage: { status: warning ? "partial" : "complete", clustersRead }, warning };
  }
}

export async function readFatRoot(
  boot: DataView,
  fat32: boolean,
  { startOffset, size: partitionSize }: { startOffset: number; size: number },
  read: (offset: number, length: number) => Promise<Uint8Array>,
  signal?: AbortSignal,
): Promise<FatRootResult> {
  const directory = new FatDirectory(fat32);
  const bytesPerSector = boot.getUint16(11, true);
  const sectorsPerCluster = boot.getUint8(13);
  const reserved = boot.getUint16(14, true);
  const fatCopies = boot.getUint8(16);
  const rootEntries = boot.getUint16(17, true);
  const sectorsPerFat = fat32 ? boot.getUint32(36, true) : boot.getUint16(22, true);
  const totalSectors = boot.getUint16(19, true) || boot.getUint32(32, true);
  const invalidGeometry = "has invalid root directory geometry.";
  const outsidePartition = "root directory starts outside its partition.";
  const truncated = "root directory is truncated at the partition boundary.";
  const entryLimit = "root directory reached the 4096-entry preview limit.";
  if (![512, 1024, 2048, 4096].includes(bytesPerSector) || !sectorsPerCluster || sectorsPerCluster > 128 ||
      (sectorsPerCluster & (sectorsPerCluster - 1)) || !reserved || !fatCopies || !sectorsPerFat) {
    return directory.result(0, invalidGeometry);
  }

  const firstRootSector = reserved + fatCopies * sectorsPerFat;
  if (!fat32) {
    const offset = firstRootSector * bytesPerSector;
    const length = rootEntries * FAT_DIRECTORY_SLOT_BYTES;
    if (!length) return directory.result(0, invalidGeometry);
    if (offset >= partitionSize) return directory.result(0, outsidePartition);
    const volumeRemaining = totalSectors ? Math.max(0, (totalSectors - firstRootSector) * bytesPerSector) : length;
    const data = await read(offset, Math.min(length, volumeRemaining));
    const outcome = directory.read(data, startOffset + offset);
    return directory.result(0, data.length < length ? truncated : outcome === "limit" ? entryLimit : undefined);
  }

  const flags = boot.getUint16(40, true);
  const activeFat = flags & 0x80 ? flags & 0x0f : 0;
  const fatStart = (reserved + activeFat * sectorsPerFat) * bytesPerSector;
  const maxCluster = Math.floor((totalSectors - firstRootSector) / sectorsPerCluster) + 1;
  const fatEntryCount = sectorsPerFat * bytesPerSector / 4;
  const validCluster = (cluster: number) => cluster >= 2 && cluster < FAT32_RESERVED && cluster <= maxCluster && cluster < fatEntryCount;
  let cluster = boot.getUint32(44, true) & FAT32_CLUSTER_MASK;
  if (activeFat >= fatCopies || !validCluster(cluster)) return directory.result(0, invalidGeometry);

  const clusterBytes = bytesPerSector * sectorsPerCluster;
  const visited = new Set<number>();
  let cachedSector = -1;
  let fatSector: DataView | undefined;
  while (true) {
    signal?.throwIfAborted();
    if (visited.has(cluster)) return directory.result(visited.size, "root directory has a cyclic FAT32 cluster chain.");
    if (visited.size >= MAX_ROOT_CLUSTERS || (visited.size + 1) * clusterBytes > MAX_ROOT_BYTES) {
      return directory.result(visited.size, "root directory reached the FAT32 read limit.");
    }
    const offset = (firstRootSector + (cluster - 2) * sectorsPerCluster) * bytesPerSector;
    if (offset >= partitionSize) return directory.result(visited.size, visited.size ? truncated : outsidePartition);
    const data = await read(offset, clusterBytes);
    const outcome = directory.read(data, startOffset + offset);
    if (data.length < clusterBytes) return directory.result(visited.size, truncated);
    visited.add(cluster);
    if (outcome === "limit") return directory.result(visited.size, entryLimit);
    if (outcome === "end") return directory.result(visited.size);

    const entryOffset = cluster * 4;
    const sector = Math.floor(entryOffset / bytesPerSector);
    if (sector !== cachedSector) {
      const bytes = await read(fatStart + sector * bytesPerSector, bytesPerSector);
      fatSector = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      cachedSector = sector;
    }
    const entryInSector = entryOffset % bytesPerSector;
    if (!fatSector || entryInSector + 4 > fatSector.byteLength) return directory.result(visited.size, truncated);
    const next = fatSector.getUint32(entryInSector, true) & FAT32_CLUSTER_MASK;
    if (next >= FAT32_END) return directory.result(visited.size);
    if (next === FAT32_BAD) return directory.result(visited.size, "root directory FAT32 cluster chain points to a bad cluster.");
    if (!validCluster(next)) return directory.result(visited.size, "root directory FAT32 cluster chain points outside the data cluster range.");
    cluster = next;
  }
}
