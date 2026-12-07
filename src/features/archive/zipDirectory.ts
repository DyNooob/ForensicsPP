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

export type ZipDirectoryEntry = {
  name: string;
  method: number;
  compressed: number;
  uncompressed: number;
  encrypted: boolean;
  zip?: { headerOffset: number; crc32: number; directoryOffset: number };
  /**
   * Raw offset of the entry's payload inside the archive content bytes. Only
   * populated for tar/cpio entries (which store content contiguously); ZIP
   * entries are inflated on demand by fflate and leave this undefined.
   */
  dataOffset?: number;
  dataLength?: number;
};

export type ZipDirectory = {
  entries: ZipDirectoryEntry[];
  skipped: number;
  declaredEntries: number;
  totalCompressed: number;
  totalUncompressed: number;
  eocdOffset: number;
  issue?: "entry-limit" | "directory-limit" | "malformed";
};

export type ZipExpansionPolicy = {
  maxEntries: number;
  maxEntryUncompressed: number;
  maxTotalUncompressed: number;
  maxCompressionRatio: number;
  ratioGuardMinimum: number;
};

const END_RECORD_BYTES = 22;
const END_SEARCH_BYTES = 65_535 + END_RECORD_BYTES;
const MAX_DIRECTORY_BYTES = 16 * 1024 * 1024;
export const MAX_CLASSIC_ZIP_ENTRIES = 0xfffe;
const utf8Decoder = new TextDecoder();
const legacyDecoder = new TextDecoder("windows-1252");

export type ZipEndRecord = {
  archiveOffset: number;
  eocdOffset: number;
  endOffset: number;
  directoryOffset: number;
  directorySize: number;
  declaredEntries: number;
};

/** Parse a classic end record within a source window. Directory offsets are relative to the ZIP. */
export function readZipEndRecord(bytes: Uint8Array, offset: number, windowOffset: number, sourceSize: number): ZipEndRecord | null {
  if (offset < 0 || offset + END_RECORD_BYTES > bytes.length) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, END_RECORD_BYTES);
  if (view.getUint32(0, true) !== 0x06054b50 || view.getUint16(4, true) || view.getUint16(6, true)) return null;
  const declaredEntries = view.getUint16(10, true);
  const directorySize = view.getUint32(12, true);
  const directoryOffset = view.getUint32(16, true);
  const eocdOffset = windowOffset + offset;
  const archiveOffset = eocdOffset - directoryOffset - directorySize;
  const endOffset = eocdOffset + END_RECORD_BYTES + view.getUint16(20, true);
  if (archiveOffset < 0 || endOffset > sourceSize || view.getUint16(8, true) !== declaredEntries ||
      declaredEntries > MAX_CLASSIC_ZIP_ENTRIES || directorySize === 0xffffffff || directoryOffset === 0xffffffff ||
      (declaredEntries > 0 && directorySize < 46)) return null;
  return { archiveOffset, eocdOffset, endOffset, directoryOffset, directorySize, declaredEntries };
}

function locateZipEnd(bytes: Uint8Array, fileSize: number): ZipEndRecord | null {
  const baseOffset = fileSize - bytes.length;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const searchStart = Math.max(0, bytes.length - END_SEARCH_BYTES);
  let beforeTrailingBytes: ZipEndRecord | null = null;
  for (let offset = bytes.length - END_RECORD_BYTES; offset >= searchStart; offset--) {
    if (view.getUint32(offset, true) !== 0x06054b50) continue;
    const end = readZipEndRecord(bytes, offset, baseOffset, fileSize);
    if (!end || end.archiveOffset !== 0) continue;
    if (end.endOffset === fileSize) return end;
    beforeTrailingBytes ??= end;
  }
  return beforeTrailingBytes;
}

export function parseZipDirectoryRegion(bytes: Uint8Array, end: ZipEndRecord, maxEntries: number): ZipDirectory {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries: ZipDirectoryEntry[] = [];
  let offset = 0;
  let totalCompressed = 0;
  let totalUncompressed = 0;
  while (offset + 46 <= bytes.length && entries.length < Math.min(maxEntries, end.declaredEntries)) {
    if (view.getUint32(offset, true) !== 0x02014b50) break;
    const flags = view.getUint16(offset + 8, true);
    const method = view.getUint16(offset + 10, true);
    const crc32 = view.getUint32(offset + 16, true);
    const compressed = view.getUint32(offset + 20, true);
    const uncompressed = view.getUint32(offset + 24, true);
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    const nameOffset = offset + 46;
    const nextOffset = nameOffset + nameLength + extraLength + commentLength;
    if (nextOffset > bytes.length) break;
    const name = (flags & 0x800 ? utf8Decoder : legacyDecoder).decode(bytes.subarray(nameOffset, nameOffset + nameLength));
    const headerOffset = view.getUint32(offset + 42, true);
    entries.push({
      name, method, compressed, uncompressed, encrypted: Boolean(flags & 1),
      zip: { headerOffset, crc32, directoryOffset: end.directoryOffset }
    });
    totalCompressed += compressed;
    totalUncompressed += uncompressed;
    offset = nextOffset;
  }

  const skipped = end.declaredEntries - entries.length;
  const hasSignature = offset + 6 <= bytes.length && view.getUint32(offset, true) === 0x05054b50 &&
    offset + 6 + view.getUint16(offset + 4, true) === bytes.length;
  let issue: ZipDirectory["issue"];
  if (skipped && entries.length === maxEntries) issue = "entry-limit";
  else if (bytes.length < end.directorySize) issue = "directory-limit";
  else if (skipped || (offset !== bytes.length && !hasSignature)) issue = "malformed";
  return {
    entries,
    skipped,
    declaredEntries: end.declaredEntries,
    totalCompressed,
    totalUncompressed,
    eocdOffset: end.eocdOffset - end.archiveOffset,
    ...(issue ? { issue } : {})
  };
}

/** Read a classic single-disk ZIP directory without reading or expanding entry data. */
export function parseZipCentralDirectory(bytes: Uint8Array, maxEntries = 20_000): ZipDirectory | null {
  const end = locateZipEnd(bytes, bytes.length);
  return end ? parseZipDirectoryRegion(bytes.subarray(end.directoryOffset, end.eocdOffset), end, maxEntries) : null;
}

export async function readZipDirectory(
  file: Blob,
  { maxEntries = 20_000, maxDirectoryBytes = MAX_DIRECTORY_BYTES } = {}
): Promise<ZipDirectory | null> {
  const tailOffset = Math.max(0, file.size - END_SEARCH_BYTES);
  const tail = new Uint8Array(await file.slice(tailOffset, file.size).arrayBuffer());
  const end = locateZipEnd(tail, file.size);
  if (!end) return null;
  const directoryEnd = end.directoryOffset + Math.min(end.directorySize, maxDirectoryBytes);
  const bytes = end.directoryOffset >= tailOffset
    ? tail.subarray(end.directoryOffset - tailOffset, directoryEnd - tailOffset)
    : new Uint8Array(await file.slice(end.directoryOffset, directoryEnd).arrayBuffer());
  return parseZipDirectoryRegion(bytes, end, maxEntries);
}

const ZIP_LOCAL_HEADER_BYTES = 30;

function zipLocalHeaderOffset(entry: ZipDirectoryEntry) {
  const position = entry.zip;
  if (!position || position.headerOffset + ZIP_LOCAL_HEADER_BYTES > position.directoryOffset) {
    throw new Error("ZIP entry points outside the file data.");
  }
  return position;
}

function zipPayloadRange(header: Uint8Array, position: NonNullable<ZipDirectoryEntry["zip"]>, entry: ZipDirectoryEntry, fileSize: number) {
  if (header.byteLength !== ZIP_LOCAL_HEADER_BYTES) throw new Error("ZIP entry header is incomplete.");
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  if (entry.encrypted || view.getUint32(0, true) !== 0x04034b50 || view.getUint16(8, true) !== entry.method || (view.getUint16(6, true) & 1)) {
    throw new Error("ZIP entry header does not agree with its directory.");
  }
  const start = position.headerOffset + ZIP_LOCAL_HEADER_BYTES + view.getUint16(26, true) + view.getUint16(28, true);
  const end = start + entry.compressed;
  if (end > Math.min(position.directoryOffset, fileSize)) throw new Error("ZIP entry data is incomplete.");
  return { start, end };
}

/** Resolve and read only the chosen entry's compressed bytes. */
export async function readZipEntryPayload(file: Blob, entry: ZipDirectoryEntry): Promise<ArrayBuffer> {
  const position = zipLocalHeaderOffset(entry);
  const header = await file.slice(position.headerOffset, position.headerOffset + ZIP_LOCAL_HEADER_BYTES).arrayBuffer();
  const { start, end } = zipPayloadRange(new Uint8Array(header), position, entry, file.size);
  return file.slice(start, end).arrayBuffer();
}

export function zipEntryPayload(bytes: Uint8Array, entry: ZipDirectoryEntry): Uint8Array {
  const position = zipLocalHeaderOffset(entry);
  const header = bytes.subarray(position.headerOffset, position.headerOffset + ZIP_LOCAL_HEADER_BYTES);
  const { start, end } = zipPayloadRange(header, position, entry, bytes.byteLength);
  return bytes.subarray(start, end);
}

export function validateZipExpansion(bytes: Uint8Array, policy: ZipExpansionPolicy) {
  const directory = parseZipCentralDirectory(bytes, policy.maxEntries);
  if (!directory || directory.issue === "malformed") throw new Error("ZIP central directory is malformed, unsupported, or Zip64.");
  if (directory.issue === "entry-limit") {
    throw new Error(`ZIP contains too many entries (${directory.declaredEntries}; limit ${policy.maxEntries}).`);
  }
  if (directory.totalUncompressed > policy.maxTotalUncompressed) {
    throw new Error(`ZIP expands to ${directory.totalUncompressed} bytes; browser safety limit is ${policy.maxTotalUncompressed} bytes.`);
  }
  for (const entry of directory.entries) {
    if (entry.uncompressed > policy.maxEntryUncompressed) {
      throw new Error(`ZIP entry ${entry.name} expands to ${entry.uncompressed} bytes; per-entry safety limit is ${policy.maxEntryUncompressed} bytes.`);
    }
    const ratio = entry.compressed > 0 ? entry.uncompressed / entry.compressed : entry.uncompressed ? Number.POSITIVE_INFINITY : 0;
    if (entry.uncompressed >= policy.ratioGuardMinimum && ratio > policy.maxCompressionRatio) {
      throw new Error(`ZIP entry ${entry.name} has suspicious compression ratio ${ratio.toFixed(1)}:1.`);
    }
  }
  return directory;
}
