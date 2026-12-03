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

export type CpioEntryKind = "file" | "directory" | "symlink" | "other";

export type CpioEntry = {
  name: string;
  mode: number;
  mtime: number;
  size: number;
  kind: CpioEntryKind;
  dataOffset: number;
  dataLength: number;
};

export type CpioParseResult = {
  entries: CpioEntry[];
  skipped: number;
  incomplete?: true;
};

const S_IFMT = 0xf000;
const S_IFDIR = 0x4000;
const S_IFLNK = 0xa000;
const S_IFREG = 0x8000;
const decoder = new TextDecoder();

function classify(mode: number): CpioEntryKind {
  const type = mode & S_IFMT;
  if (type === S_IFDIR) return "directory";
  if (type === S_IFLNK) return "symlink";
  if (type === S_IFREG) return "file";
  return "other";
}

function decodeName(bytes: Uint8Array, start: number, length: number): string {
  const end = start + Math.max(0, length - 1);
  return decoder.decode(bytes.subarray(start, end));
}

function readHex(bytes: Uint8Array, start: number, length: number): number | null {
  let value = 0;
  for (let index = 0; index < length; index += 1) {
    const byte = bytes[start + index];
    const digit =
      byte >= 0x30 && byte <= 0x39 ? byte - 0x30 :
      byte >= 0x61 && byte <= 0x66 ? byte - 0x61 + 10 :
      byte >= 0x41 && byte <= 0x46 ? byte - 0x41 + 10 : -1;
    if (digit < 0) return null;
    value = value * 16 + digit;
  }
  return value;
}

function readOctal(bytes: Uint8Array, start: number, length: number): number | null {
  let value = 0;
  let found = false;
  for (let index = 0; index < length; index += 1) {
    const byte = bytes[start + index];
    if (byte === 0x20 || byte === 0) {
      if (!found) continue;
      break;
    }
    if (byte < 0x30 || byte > 0x37) return null;
    found = true;
    value = value * 8 + (byte - 0x30);
  }
  return found ? value : 0;
}

function padToBoundary(value: number, boundary: number): number {
  const remainder = value % boundary;
  return remainder === 0 ? 0 : boundary - remainder;
}

function cpioMagic(bytes: Uint8Array, offset: number) {
  return String.fromCharCode(...bytes.subarray(offset, offset + 6));
}

/**
 * Parse a cpio container (newc/SVR4 070701/070702 and ASCII odc 070707) without
 * inflating entry data. The trailing "TRAILER!!!" marker ends the archive.
 */
export function parseCpio(bytes: Uint8Array, maxEntries = 2000): CpioParseResult {
  const entries: CpioEntry[] = [];
  let skipped = 0;
  let offset = 0;

  while (offset + 6 <= bytes.length) {
    const magic = cpioMagic(bytes, offset);

    let mode: number | null;
    let mtime: number | null;
    let namesize: number | null;
    let filesize: number | null;
    let nameOffset: number;
    let boundary: number;
    if (magic === "070701" || magic === "070702") {
      nameOffset = offset + 110;
      if (nameOffset > bytes.length) break;
      const fields: (number | null)[] = [];
      for (let index = 0; index < 13; index += 1) {
        fields.push(readHex(bytes, offset + 6 + index * 8, 8));
      }
      if (fields.some(field => field === null)) break;
      mode = fields[1];
      mtime = fields[5];
      filesize = fields[6];
      namesize = fields[11];
      boundary = 4;
    } else if (magic === "070707") {
      nameOffset = offset + 76;
      if (nameOffset > bytes.length) break;
      mode = readOctal(bytes, offset + 18, 6);
      mtime = readOctal(bytes, offset + 48, 11);
      namesize = readOctal(bytes, offset + 59, 6);
      filesize = readOctal(bytes, offset + 65, 11);
      boundary = 1;
    } else {
      break;
    }
    if (mode === null || mtime === null || namesize === null || filesize === null || namesize < 1) break;
    const nameEnd = nameOffset + namesize;
    if (nameEnd > bytes.length || bytes[nameEnd - 1] !== 0) break;
    const name = decodeName(bytes, nameOffset, namesize);
    if (magic === "070707") {
      const unpaddedNext = nameEnd + filesize;
      const paddedNext = unpaddedNext + padToBoundary(nameEnd, 2) + padToBoundary(filesize, 2);
      // Older workspaces also recognized nonstandard even-aligned ODC writers.
      if (paddedNext !== unpaddedNext && cpioMagic(bytes, unpaddedNext) !== magic && cpioMagic(bytes, paddedNext) === magic) {
        boundary = 2;
      }
    }
    const dataOffset = nameEnd + padToBoundary(nameEnd, boundary);
    const end = dataOffset + filesize;
    if (end > bytes.length) return { entries, skipped: skipped + 1, incomplete: true };
    if (name === "TRAILER!!!") return { entries, skipped };
    const kind = classify(mode);
    const entryName = kind === "directory" && !name.endsWith("/") ? `${name}/` : name;
    if (entries.length < maxEntries) {
      entries.push({ name: entryName, mode, mtime, size: filesize, kind, dataOffset, dataLength: filesize });
    } else {
      skipped += 1;
    }
    offset = end + padToBoundary(filesize, boundary);
  }

  return { entries, skipped, incomplete: true };
}

export function detectCpio(bytes: Uint8Array): boolean {
  if (bytes.length < 6) return false;
  const magic = cpioMagic(bytes, 0);
  return magic === "070701" || magic === "070702" || magic === "070707";
}
