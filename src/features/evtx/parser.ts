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

import { BinaryReader } from "@ts-evtx/core/dist/src/binary/BinaryReader.js";
import { ChunkHeader } from "@ts-evtx/core/dist/src/evtx/ChunkHeader.js";
import { FileHeader } from "@ts-evtx/core/dist/src/evtx/FileHeader.js";
import { Record } from "@ts-evtx/core/dist/src/evtx/Record.js";
import { eventFromXml, type EvtxEvent, type EvtxFileAnalysis, type EvtxRecordLocation } from "./analyzer";

export const EVTX_CHUNK_BYTES = 0x10000;
const EVTX_HEADER_BYTES = 0x1000;
const CHUNK_HEADER_BYTES = 0x200;
const MIN_RECORD_BYTES = 0x1c;

export function renderEvtxChunkRecord(bytes: Uint8Array, location: EvtxRecordLocation) {
  const offset = location.offset - location.chunkOffset;
  if (bytes.length !== EVTX_CHUNK_BYTES || !Number.isSafeInteger(offset) || offset < CHUNK_HEADER_BYTES
    || !Number.isSafeInteger(location.length) || location.length < MIN_RECORD_BYTES || offset + location.length > bytes.length) {
    throw new Error("Invalid EVTX source record range.");
  }
  const reader = new BinaryReader(bytes);
  const chunk = new ChunkHeader(reader, 0);
  if (!chunk.checkMagic() || offset + location.length > chunk.nextRecordOffset()) throw new Error("Invalid EVTX source chunk.");
  const record = new Record(reader, offset, chunk);
  if (record.size() !== location.length || !record.verify() || record.recordNum().toString() !== location.headerRecordId) {
    throw new Error("The EVTX source record no longer matches the saved event.");
  }
  return record.renderXml();
}

export function parseEvtxBytes(bytes: Uint8Array, source: string, maxRecords = 250_000): EvtxFileAnalysis {
  if (bytes.byteLength < EVTX_HEADER_BYTES) throw new Error("EVTX file is smaller than its required 4 KiB header.");
  const header = new FileHeader(new BinaryReader(bytes), 0);
  if (!header.verify()) throw new Error("Invalid EVTX header or checksum.");
  const events: EvtxEvent[] = [];
  let skippedRecords = 0;
  let truncated = false;
  outer: for (const chunk of header.chunks()) {
    try {
      const validChunk = chunk.checkMagic();
      const chunkDataEnd = Math.min(EVTX_CHUNK_BYTES, chunk.nextRecordOffset());
      for (const record of chunk.records()) {
        if (events.length >= maxRecords) {
          truncated = true;
          break outer;
        }
        try {
          const timestamp = record.timestampAsDate();
          const xml = record.renderXml();
          const headerRecordId = record.recordNum().toString();
          const event = eventFromXml(
            xml,
            source,
            headerRecordId,
            Number.isNaN(timestamp.getTime()) ? "" : timestamp.toISOString()
          );
          const length = record.size();
          const relative = record.offset - chunk.offset;
          if (validChunk && relative >= CHUNK_HEADER_BYTES && length >= MIN_RECORD_BYTES && relative + length <= chunkDataEnd && record.verify()) {
            event.location = { offset: record.offset, length, chunkOffset: chunk.offset, headerRecordId };
          }
          events.push(event);
        } catch {
          skippedRecords += 1;
        }
      }
    } catch {
      skippedRecords += 1;
    }
  }
  return {
    source,
    size: bytes.byteLength,
    chunkCount: header.chunkCount(),
    nextRecordNumber: header.nextRecordNumber().toString(),
    dirty: header.isDirty(),
    full: header.isFull(),
    version: `${header.majorVersion()}.${header.minorVersion()}`,
    parsedRecords: events.length,
    skippedRecords,
    truncated,
    events
  };
}
