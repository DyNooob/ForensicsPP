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

import { sqliteWalChecksum, type SqliteWalInspection } from "./wal";

export const SQLITE_SHM_HEADER_BYTES = 136;

export type SqliteShmSource = { name: string; size: number; header: Uint8Array };

export type SqliteShmInspection = {
  name: string;
  size: number;
  status: "invalid-header" | "header-copies-differ" | "header-only" | "wal-disagrees" | "wal-agrees";
  headerChecksums?: [boolean, boolean];
  byteOrder?: "little" | "big";
  pageSize?: number;
  changeCounter?: number;
  lastCommitFrame?: number;
  databasePages?: number;
  checkpointedFrames?: number;
  attemptedCheckpointFrames?: number;
};

export function inspectSqliteShm(source: SqliteShmSource, wal?: Uint8Array | null, analysis?: SqliteWalInspection | null): SqliteShmInspection {
  const { name, size, header } = source;
  const invalid: SqliteShmInspection = { name, size, status: "invalid-header" };
  if (header.byteLength < SQLITE_SHM_HEADER_BYTES || size < SQLITE_SHM_HEADER_BYTES) return invalid;
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const validHeader = (offset: number) => {
    const little = view.getUint32(offset, true) === 3007000;
    if (view.getUint32(offset, little) !== 3007000 || header[offset + 12] !== 1 || header[offset + 13] > 1) return null;
    const checksum = sqliteWalChecksum(header, offset, 40, little, [0, 0]);
    return checksum.every((value, index) => value === view.getUint32(offset + 40 + index * 4, little))
      ? { offset, little } : null;
  };
  const first = validHeader(0);
  const second = validHeader(48);
  const selected = first ?? second;
  const headerChecksums: [boolean, boolean] = [Boolean(first), Boolean(second)];
  if (!selected) return { ...invalid, headerChecksums };
  const { offset, little } = selected;
  const rawPageSize = view.getUint16(offset + 14, little);
  const pageSize = rawPageSize === 1 ? 65536 : rawPageSize;
  const lastCommitFrame = view.getUint32(offset + 16, little);
  const databasePages = view.getUint32(offset + 20, little);
  const checkpointedFrames = view.getUint32(96, little);
  const attemptedCheckpointFrames = view.getUint32(128, little);
  if ((pageSize || lastCommitFrame) && (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) !== 0)) return { ...invalid, headerChecksums };
  const copiesAgree = first && second && header.subarray(0, 48).every((byte, index) => byte === header[index + 48]);
  let status: SqliteShmInspection["status"] = copiesAgree ? "header-only" : "header-copies-differ";
  if (copiesAgree && wal && analysis) {
    const walView = new DataView(wal.buffer, wal.byteOffset, wal.byteLength);
    const last = analysis.frames[lastCommitFrame - 1];
    const agrees = lastCommitFrame === analysis.info.committedFrames && pageSize === analysis.info.pageSize
      && checkpointedFrames <= lastCommitFrame && attemptedCheckpointFrames <= lastCommitFrame
      && header[offset + 13] === (walView.getUint32(0) === 0x377f0683 ? 1 : 0)
      && header.subarray(offset + 32, offset + 40).every((byte, index) => byte === wal[16 + index])
      && (!lastCommitFrame || (last?.committed && databasePages === last.commitPages
        && view.getUint32(offset + 24, little) === walView.getUint32(last.offset + 16)
        && view.getUint32(offset + 28, little) === walView.getUint32(last.offset + 20)));
    status = agrees ? "wal-agrees" : "wal-disagrees";
  }
  return {
    name, size, status, headerChecksums, pageSize, lastCommitFrame, databasePages, checkpointedFrames, attemptedCheckpointFrames,
    byteOrder: little ? "little" : "big", changeCounter: view.getUint32(offset + 8, little),
  };
}
