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

import type { ToolId } from "../../config/app";
import { analyzerForZipDirectory } from "../../core/analyzerRouting";
import type { EvidenceReader } from "../../core/evidence/reader";
import { parseZipDirectoryRegion, readZipEndRecord, type ZipEndRecord } from "../archive/zipDirectory";

const LOCAL_HEADER_BYTES = 30;
const MAX_DIRECTORY_BYTES = 16 * 1024 * 1024;
const DIRECTORY_READ_BUDGET = 32 * 1024 * 1024;

type LocalZipLead = { offset: number; size: number; nextOffset?: number };

export type FirmwareZipBoundary = {
  label: "ZIP" | "ZIP header";
  offset: number;
  size: number;
  extent: "exact" | "unknown";
  analyzer: ToolId;
  count?: number;
};

type VerifiedZip = FirmwareZipBoundary & { eocdOffset: number };

export function createFirmwareZipScan(maxRecords: number) {
  return {
    maxRecords,
    ends: new Map<number, ZipEndRecord>(),
    headers: new Map<number, LocalZipLead>(),
    limited: false
  };
}

type FirmwareZipScan = ReturnType<typeof createFirmwareZipScan>;

function localZipLead(view: DataView, offset: number, windowOffset: number, sourceSize: number): LocalZipLead | null {
  if (offset + LOCAL_HEADER_BYTES > view.byteLength) return null;
  const version = view.getUint16(offset + 4, true);
  const nameLength = view.getUint16(offset + 26, true);
  if (version < 10 || version > 63 || !nameLength) return null;
  const start = offset + windowOffset;
  const headerLength = LOCAL_HEADER_BYTES + nameLength + view.getUint16(offset + 28, true);
  const nextOffset = start + headerLength + view.getUint32(offset + 18, true);
  const hasDescriptor = Boolean(view.getUint16(offset + 6, true) & 8);
  return {
    offset: start,
    size: Math.min(headerLength, sourceSize - start),
    ...(!hasDescriptor && nextOffset <= sourceSize ? { nextOffset } : {})
  };
}

export function collectFirmwareZipRecords(scan: FirmwareZipScan, bytes: Uint8Array, offset: number, sourceSize: number) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let position = bytes.indexOf(0x50); position >= 0 && position + 4 <= bytes.length; position = bytes.indexOf(0x50, position + 1)) {
    if (bytes[position + 1] !== 0x4b) continue;
    const signature = view.getUint16(position + 2, true);
    if (signature === 0x0605) {
      const end = readZipEndRecord(bytes, position, offset, sourceSize);
      if (!end || scan.ends.has(end.eocdOffset)) continue;
      if (scan.ends.size >= scan.maxRecords) scan.limited = true;
      else scan.ends.set(end.eocdOffset, end);
    } else if (signature === 0x0403 && scan.headers.size < scan.maxRecords) {
      const local = localZipLead(view, position, offset, sourceSize);
      if (local) scan.headers.set(local.offset, local);
    }
  }
}

export async function resolveFirmwareZipBoundaries(
  reader: EvidenceReader, scan: FirmwareZipScan, name: string, signal?: AbortSignal
) {
  const archives = new Map<number, VerifiedZip>();
  let directoryBytes = 0;
  for (const record of scan.ends.values()) {
    signal?.throwIfAborted();
    const { archiveOffset, directoryOffset, directorySize, declaredEntries, endOffset } = record;
    if ((!declaredEntries && directoryOffset !== 0) || (declaredEntries && directoryOffset < LOCAL_HEADER_BYTES)) continue;
    if (directorySize > MAX_DIRECTORY_BYTES || directoryBytes + directorySize > DIRECTORY_READ_BUDGET) {
      scan.limited = true;
      continue;
    }
    if (declaredEntries) {
      const header = await reader.read(archiveOffset, 4, { signal });
      if (header.length !== 4 || new DataView(header.buffer, header.byteOffset, 4).getUint32(0, true) !== 0x04034b50) continue;
    }
    const data = await reader.read(archiveOffset + directoryOffset, directorySize, { signal });
    directoryBytes += data.length;
    if (data.length !== directorySize) continue;
    const directory = parseZipDirectoryRegion(data, record, declaredEntries);
    if (directory.issue || directory.entries.some(entry => !entry.zip || entry.zip.headerOffset + LOCAL_HEADER_BYTES > directoryOffset)) continue;
    const size = endOffset - archiveOffset;
    if ((archives.get(archiveOffset)?.size ?? 0) >= size) continue;
    archives.set(archiveOffset, {
      label: "ZIP", offset: archiveOffset, size, extent: "exact",
      analyzer: analyzerForZipDirectory(directory, archiveOffset === 0 && endOffset === reader.size ? name.toLowerCase() : ""),
      count: declaredEntries, eocdOffset: record.eocdOffset
    });
  }

  const comments = [...archives.values()].filter(candidate => candidate.offset + candidate.size > candidate.eocdOffset + 22)
    .sort((a, b) => a.eocdOffset - b.eocdOffset);
  const verified: FirmwareZipBoundary[] = [];
  let commentIndex = 0;
  let commentEnd = 0;
  for (const candidate of [...archives.values()].sort((a, b) => a.offset - b.offset)) {
    while (commentIndex < comments.length && comments[commentIndex].eocdOffset + 22 <= candidate.offset) {
      const comment = comments[commentIndex++];
      commentEnd = Math.max(commentEnd, comment.offset + comment.size);
    }
    if (candidate.count === 0 && candidate.offset + candidate.size <= commentEnd) continue;
    const { eocdOffset: _eocdOffset, ...boundary } = candidate;
    verified.push(boundary);
  }
  const fallback: FirmwareZipBoundary[] = [];
  const continuedHeaders = new Set<number>();
  let index = 0;
  let coveredUntil = 0;
  for (const header of scan.headers.values()) {
    while (index < verified.length && verified[index].offset <= header.offset) {
      const candidate = verified[index++];
      coveredUntil = Math.max(coveredUntil, candidate.offset + candidate.size);
    }
    if (header.offset < coveredUntil) continue;
    if (header.nextOffset !== undefined) continuedHeaders.add(header.nextOffset);
    if (!continuedHeaders.has(header.offset)) {
      fallback.push({ label: "ZIP header", offset: header.offset, size: header.size, extent: "unknown", analyzer: "binary" });
    }
  }
  return [...verified, ...fallback];
}
