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

import { inflateCompressedStream } from "../archive/compressedStream";
import { detectCpio, parseCpio, type CpioEntry } from "../archive/cpio";
import { detectTar, parseTar, type TarEntry } from "../archive/tar";
import { validateZipExpansion, zipEntryPayload } from "../archive/zipDirectory";
import { inflateZipEntry } from "../archive/zipEntry";

export type ExpandedContainerEntry = {
  name: string;
  bytes: Uint8Array;
  sourceKind: "zip" | "gzip" | "zlib" | "tar" | "cpio";
  entryNumber: number;
};

export type ContainerExpansionLimits = {
  maxEntries: number;
  maxEntryBytes: number;
  maxTotalBytes: number;
  maxCompressionRatio?: number;
};

function safeName(name: string) {
  return name.replace(/\\/g, "/").replace(/^\/+/, "").split("/")
    .map(part => part === ".." ? "_" : part).join("/").slice(0, 1024) || "entry.bin";
}

function isZip(bytes: Uint8Array) {
  return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && [0x03, 0x05, 0x07].includes(bytes[2]);
}

function isGzip(bytes: Uint8Array) {
  return bytes.length >= 3 && bytes[0] === 0x1f && bytes[1] === 0x8b && bytes[2] === 0x08;
}

function isZlib(bytes: Uint8Array) {
  if (bytes.length < 2) return false;
  const header = (bytes[0] << 8) | bytes[1];
  return (bytes[0] & 0x0f) === 8 && header % 31 === 0;
}

function expandStoredEntries(
  bytes: Uint8Array,
  kind: "tar" | "cpio",
  entries: (TarEntry | CpioEntry)[],
  limits: ContainerExpansionLimits,
) {
  const output: ExpandedContainerEntry[] = [];
  let total = 0;
  for (const [index, { name, kind: entryKind, dataOffset, dataLength }] of entries.entries()) {
    if (entryKind !== "file" || !dataLength || dataLength > limits.maxEntryBytes || total + dataLength > limits.maxTotalBytes) continue;
    output.push({ name: safeName(name), bytes: bytes.slice(dataOffset, dataOffset + dataLength), sourceKind: kind, entryNumber: index + 1 });
    total += dataLength;
  }
  return output;
}

export function containerKind(bytes: Uint8Array): ExpandedContainerEntry["sourceKind"] | null {
  if (isZip(bytes)) return "zip";
  if (isGzip(bytes)) return "gzip";
  if (detectCpio(bytes)) return "cpio";
  if (detectTar(bytes)) return "tar";
  if (isZlib(bytes)) return "zlib";
  return null;
}

export function expandContainer(bytes: Uint8Array, limits: ContainerExpansionLimits): ExpandedContainerEntry[] {
  const kind = containerKind(bytes);
  if (!kind) return [];
  if (kind === "zip") {
    const directory = validateZipExpansion(bytes, {
      maxEntries: limits.maxEntries,
      maxEntryUncompressed: limits.maxEntryBytes,
      maxTotalUncompressed: limits.maxTotalBytes,
      maxCompressionRatio: limits.maxCompressionRatio ?? 250,
      ratioGuardMinimum: 1024 * 1024
    });
    const output: ExpandedContainerEntry[] = [];
    for (const [index, entry] of directory.entries.entries()) {
      if (!entry.zip || !entry.uncompressed || entry.name.endsWith("/") || entry.encrypted || (entry.method !== 0 && entry.method !== 8)) continue;
      try {
        const compressed = zipEntryPayload(bytes, entry);
        const data = inflateZipEntry(compressed, entry.method, entry.uncompressed, entry.zip.crc32);
        output.push({ name: safeName(entry.name), bytes: entry.method === 0 ? data.slice() : data, sourceKind: "zip", entryNumber: index + 1 });
      } catch {
        // A damaged payload does not invalidate readable siblings in the directory.
      }
    }
    return output;
  }
  if (kind === "gzip" || kind === "zlib") {
    const inflated = inflateCompressedStream(bytes, kind, Math.min(limits.maxEntryBytes, limits.maxTotalBytes));
    if (!inflated?.length) return [];
    return [{ name: kind === "gzip" ? "gunzip.bin" : "unzlib.bin", bytes: inflated, sourceKind: kind, entryNumber: 1 }];
  }
  const parsed = kind === "tar" ? parseTar(bytes, limits.maxEntries) : parseCpio(bytes, limits.maxEntries);
  return expandStoredEntries(bytes, kind, parsed.entries, limits);
}
