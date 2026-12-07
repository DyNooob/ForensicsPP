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

import type { EvidenceReader } from "../../core/evidence/reader";
import {
  PCAPNG_SECTION_HEADER, isPcapngFrameBlock, pcapngTicksPerMs, readClassicCaptureMagic, readClassicLinkType,
  readClassicPacketHeader, readPcapngBlockHeader, readPcapngFrameHeader, readPcapngInterfaceHeader, type PcapngInterface,
} from "./captureFormat";

const CHECKPOINT_INTERVAL = 512;
const INDEX_READ_SIZE = 2 * 1024 * 1024;
const PAGE_READ_SIZE = 256 * 1024;
export const CAPTURE_PAGE_SIZE = 100;

type CaptureFormat =
  | { name: "PCAP"; little: boolean; fractionPerMs: number; linkType: number }
  | { name: "PCAPNG" };

type Section = { little: boolean; number: number; interfaces: PcapngInterface[] };
type Checkpoint = { offset: number; section: Section | null };

export type IndexedFrame = {
  no: number;
  frameOffset: number;
  timestampMs: number | null;
  captured: number;
  original: number;
  linkType: number;
  section: number;
  interfaceId: number;
  legacyBlock: boolean;
};

export type CaptureFrameIndex = {
  format: CaptureFormat;
  fileSize: number;
  scannedBytes: number;
  frameCount: number;
  capturedBytes: number;
  truncatedFrames: number;
  legacyFrames: number;
  firstTimestampMs: number | null;
  lastTimestampMs: number | null;
  stopReason: "invalid-record" | null;
  checkpoints: Checkpoint[];
};

export type CaptureIndexProgress = { processedBytes: number; totalBytes: number; frameCount: number };

export type CaptureFrameBounds = { first: number; last: number };
export type CaptureFrameFilter = CaptureFrameBounds & { fromUtcMs?: number; throughUtcMs?: number };
export type CaptureFrameSelection = {
  filter: CaptureFrameFilter;
  count: number;
  /** Time filters store only the first and last source frame on each result page. */
  pages?: CaptureFrameBounds[];
};
export type CaptureFrameScanProgress = { scanned: number; total: number; matched: number };

class CaptureWindow {
  base = 0;
  view = new DataView(new ArrayBuffer(0));

  constructor(private reader: EvidenceReader, private readSize: number, private signal?: AbortSignal) {}

  has(offset: number, length: number) {
    return offset >= this.base && offset + length <= this.base + this.view.byteLength;
  }

  async fill(offset: number) {
    const bytes = await this.reader.read(offset, this.readSize, { signal: this.signal });
    this.base = offset;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
}

function readFormat(view: DataView): CaptureFormat {
  if (view.byteLength < 4) throw new Error("CAPTURE_INDEX_FORMAT");
  const magic = view.getUint32(0);
  if (magic === PCAPNG_SECTION_HEADER) return { name: "PCAPNG" };
  const classic = readClassicCaptureMagic(view);
  if (!classic || view.byteLength < 24) {
    throw new Error("CAPTURE_INDEX_FORMAT");
  }
  const { little, nano } = classic;
  return { name: "PCAP", little, fractionPerMs: nano ? 1_000_000 : 1_000, linkType: readClassicLinkType(view, little) };
}

async function readInterface(window: CaptureWindow, offset: number, end: number, little: boolean) {
  const info = readPcapngInterfaceHeader(window.view, offset - window.base, little);
  for (let cursor = offset + 16; cursor < end;) {
    if (cursor + 4 > end) return null;
    if (!window.has(cursor, 4)) await window.fill(cursor);
    const at = cursor - window.base;
    const code = window.view.getUint16(at, little);
    const length = window.view.getUint16(at + 2, little);
    if (code === 0) return length === 0 ? info : null;
    const next = cursor + 4 + Math.ceil(length / 4) * 4;
    if (next > end) return null;
    const data = cursor + 4;
    if (code === 9 && length === 1) {
      if (!window.has(data, 1)) await window.fill(data);
      info.ticksPerMs = pcapngTicksPerMs(window.view.getUint8(data - window.base));
    } else if (code === 14 && length === 8) {
      if (!window.has(data, length)) await window.fill(data);
      info.offsetMs = Number(window.view.getBigInt64(data - window.base, little)) * 1000;
    }
    cursor = next;
  }
  return info;
}

async function walkCapture({
  reader, window, format, start, count, stopAt, onFrame, signal, onProgress,
}: {
  reader: EvidenceReader;
  window: CaptureWindow;
  format: CaptureFormat;
  start: Checkpoint;
  count: number;
  stopAt: number;
  onFrame: (frame: IndexedFrame, offset: number, section: Section | null) => void;
  signal?: AbortSignal;
  onProgress?: (progress: CaptureIndexProgress) => void;
}) {
  let { offset, section } = start;
  let lastProgress = offset;
  let stopReason: CaptureFrameIndex["stopReason"] = null;
  while (offset < reader.size && count < stopAt) {
    if (signal?.aborted) throw new DOMException("Capture indexing cancelled", "AbortError");
    const remaining = reader.size - offset;
    const headerLength = Math.min(format.name === "PCAP" ? 16 : 28, remaining);
    if (remaining < (format.name === "PCAP" ? 16 : 12)) {
      stopReason = "invalid-record";
      break;
    }
    if (!window.has(offset, headerLength)) await window.fill(offset);
    const view = window.view;
    const at = offset - window.base;
    let nextOffset: number;
    let frame: IndexedFrame | null = null;
    if (format.name === "PCAP") {
      const { little, fractionPerMs, linkType } = format;
      const { seconds, fraction, captured, original } = readClassicPacketHeader(view, at, little);
      const frameOffset = offset + 16;
      nextOffset = frameOffset + captured;
      if (nextOffset > reader.size) {
        stopReason = "invalid-record";
        break;
      }
      frame = {
        no: count + 1, frameOffset, captured, original, linkType, section: 0, interfaceId: 0, legacyBlock: false,
        timestampMs: seconds * 1000 + fraction / fractionPerMs,
      };
    } else {
      const block = readPcapngBlockHeader(view, at, section?.little);
      if (!block) {
        stopReason = "invalid-record";
        break;
      }
      const { type: blockType, length: blockLength, little, isSection } = block;
      nextOffset = offset + blockLength;
      if (nextOffset > reader.size) {
        stopReason = "invalid-record";
        break;
      }
      const trailer = nextOffset - 4;
      if ((window.has(trailer, 4)
        ? view.getUint32(trailer - window.base, little)
        : await reader.read(trailer, 4, { signal }).then((bytes) => new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, little))) !== blockLength) {
        stopReason = "invalid-record";
        break;
      }
      if (isSection) {
        section = { little, number: (section?.number ?? -1) + 1, interfaces: [] };
      } else if (blockType === 1 && section) {
        const info = await readInterface(window, offset, trailer, little);
        if (!info) {
          stopReason = "invalid-record";
          break;
        }
        // Checkpoints share stable section state until a new interface is declared.
        section = { ...section, interfaces: [...section.interfaces, info] };
      } else if (isPcapngFrameBlock(blockType) && section) {
        const header = readPcapngFrameHeader(view, at, blockLength, blockType, little, section.interfaces);
        if (!header) {
          stopReason = "invalid-record";
          break;
        }
        const { dataOffset, captured, original, timestampMs, linkType, interfaceId } = header;
        frame = { no: count + 1, frameOffset: offset + dataOffset, captured, original, timestampMs, linkType, section: section.number, interfaceId, legacyBlock: blockType !== 6 };
      }
    }
    if (frame) {
      count += 1;
      onFrame(frame, offset, section);
    }
    offset = nextOffset;
    if (onProgress && offset - lastProgress >= 8 * INDEX_READ_SIZE) {
      onProgress({ processedBytes: offset, totalBytes: reader.size, frameCount: count });
      lastProgress = offset;
    }
  }
  return { scannedBytes: offset, frameCount: count, stopReason };
}

export async function buildCaptureFrameIndex(
  reader: EvidenceReader,
  { signal, onProgress }: { signal?: AbortSignal; onProgress?: (progress: CaptureIndexProgress) => void } = {},
): Promise<CaptureFrameIndex> {
  const window = new CaptureWindow(reader, INDEX_READ_SIZE, signal);
  await window.fill(0);
  const format = readFormat(window.view);
  const checkpoints: Checkpoint[] = [];
  let capturedBytes = 0;
  let truncatedFrames = 0;
  let legacyFrames = 0;
  let firstTimestampMs: number | null = null;
  let lastTimestampMs: number | null = null;
  const stats = await walkCapture({
    reader, window, format, start: { offset: format.name === "PCAP" ? 24 : 0, section: null },
    count: 0, stopAt: Infinity, signal, onProgress,
    onFrame(frame, offset, section) {
      if ((frame.no - 1) % CHECKPOINT_INTERVAL === 0) checkpoints.push({ offset, section });
      capturedBytes += frame.captured;
      if (frame.captured < frame.original) truncatedFrames += 1;
      if (frame.legacyBlock) legacyFrames += 1;
      if (frame.timestampMs != null) {
        firstTimestampMs = Math.min(firstTimestampMs ?? Infinity, frame.timestampMs);
        lastTimestampMs = Math.max(lastTimestampMs ?? -Infinity, frame.timestampMs);
      }
    },
  });
  onProgress?.({ processedBytes: stats.scannedBytes, totalBytes: reader.size, frameCount: stats.frameCount });
  return { format, fileSize: reader.size, ...stats, capturedBytes, truncatedFrames, legacyFrames, firstTimestampMs, lastTimestampMs, checkpoints };
}

export async function readCaptureFramePage(reader: EvidenceReader, index: CaptureFrameIndex, startNo: number, signal?: AbortSignal) {
  if (!Number.isSafeInteger(startNo) || startNo < 1 || startNo > index.frameCount || reader.size !== index.fileSize) return [];
  const bounds = { first: startNo, last: Math.min(startNo + CAPTURE_PAGE_SIZE - 1, index.frameCount) };
  return readCaptureFrameRange(reader, index, bounds, bounds, signal);
}

function hasTimeFilter(filter: CaptureFrameFilter) {
  return filter.fromUtcMs !== undefined || filter.throughUtcMs !== undefined;
}

function matchesTime(frame: IndexedFrame, filter: CaptureFrameFilter) {
  if (!hasTimeFilter(filter)) return true;
  // Use the same millisecond precision as the frame table and CSV.
  const time = frame.timestampMs === null ? null : Math.trunc(frame.timestampMs);
  return time !== null && time >= (filter.fromUtcMs ?? -Infinity) && time <= (filter.throughUtcMs ?? Infinity);
}

function validateFrameBounds(reader: EvidenceReader, index: CaptureFrameIndex, { first, last }: CaptureFrameBounds) {
  if (reader.size !== index.fileSize) throw new Error("Capture does not match the frame index.");
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || first < 1 || last < first || last > index.frameCount) {
    throw new RangeError("Frame range exceeds the capture index.");
  }
}

async function scanCaptureFrameRange(
  reader: EvidenceReader,
  index: CaptureFrameIndex,
  bounds: CaptureFrameBounds,
  filter: CaptureFrameFilter,
  readSize: number,
  onMatch: (frame: IndexedFrame) => void,
  signal?: AbortSignal,
  onProgress?: (progress: CaptureFrameScanProgress) => void,
) {
  validateFrameBounds(reader, index, bounds);
  const { first, last } = bounds;
  const checkpoint = Math.floor((first - 1) / CHECKPOINT_INTERVAL);
  const total = last - first + 1;
  let matched = 0;
  let scanned = 0;
  await walkCapture({
    reader, window: new CaptureWindow(reader, readSize, signal), format: index.format,
    start: index.checkpoints[checkpoint], count: checkpoint * CHECKPOINT_INTERVAL,
    stopAt: last, signal,
    onFrame(frame) {
      if (frame.no < first) return;
      scanned += 1;
      if (matchesTime(frame, filter)) {
        matched += 1;
        onMatch(frame);
      }
      if (onProgress && scanned % 8192 === 0 && scanned < total) onProgress({ scanned, total, matched });
    },
  });
  if (scanned !== total) throw new Error("Could not read all frames in the requested range.");
  onProgress?.({ scanned, total, matched });
  return matched;
}

export async function readCaptureFrameRange(
  reader: EvidenceReader, index: CaptureFrameIndex, bounds: CaptureFrameBounds, filter: CaptureFrameFilter, signal?: AbortSignal,
) {
  const frames: IndexedFrame[] = [];
  await scanCaptureFrameRange(reader, index, bounds, filter, PAGE_READ_SIZE, (frame) => frames.push(frame), signal);
  return frames;
}

export async function selectCaptureFrames(
  reader: EvidenceReader, index: CaptureFrameIndex, filter: CaptureFrameFilter,
  { signal, onProgress }: { signal?: AbortSignal; onProgress?: (progress: CaptureFrameScanProgress) => void } = {},
): Promise<CaptureFrameSelection> {
  if (!hasTimeFilter(filter)) {
    validateFrameBounds(reader, index, filter);
    if (signal?.aborted) throw new DOMException("Capture selection cancelled", "AbortError");
    return { filter, count: filter.last - filter.first + 1 };
  }
  const pages: CaptureFrameBounds[] = [];
  let nextMatch = 0;
  const count = await scanCaptureFrameRange(reader, index, filter, filter, INDEX_READ_SIZE, (frame) => {
    if (nextMatch % CAPTURE_PAGE_SIZE === 0) pages.push({ first: frame.no, last: frame.no });
    else pages[pages.length - 1].last = frame.no;
    nextMatch += 1;
  }, signal, onProgress);
  return { filter, count, pages };
}

const CAPTURE_CSV_TYPE = "text/csv;charset=utf-8";
const CAPTURE_CSV_HEADER = "frame,utc,byte_offset,captured_bytes,original_bytes,link_type,section,interface\n";

function captureFrameCsvRow(frame: IndexedFrame) {
  const utc = frame.timestampMs === null ? "" : new Date(frame.timestampMs).toISOString();
  return `${frame.no},${utc},${frame.frameOffset},${frame.captured},${frame.original},${frame.linkType},${frame.section + 1},${frame.interfaceId}\n`;
}

export function captureFramePageCsv(frames: IndexedFrame[]) {
  return new Blob([CAPTURE_CSV_HEADER, ...frames.map(captureFrameCsvRow)], { type: CAPTURE_CSV_TYPE });
}

export async function exportCaptureFramesCsv(
  reader: EvidenceReader, index: CaptureFrameIndex, filter: CaptureFrameFilter,
  { signal, onProgress }: { signal?: AbortSignal; onProgress?: (progress: CaptureFrameScanProgress) => void } = {},
) {
  const parts = [new Blob([CAPTURE_CSV_HEADER])];
  const rows: string[] = [];
  const count = await scanCaptureFrameRange(reader, index, filter, filter, INDEX_READ_SIZE, (frame) => {
    rows.push(captureFrameCsvRow(frame));
    if (rows.length === 2048) {
      parts.push(new Blob(rows));
      rows.length = 0;
    }
  }, signal, onProgress);
  if (signal?.aborted) throw new DOMException("Capture export cancelled", "AbortError");
  if (rows.length) parts.push(new Blob(rows));
  return { blob: new Blob(parts, { type: CAPTURE_CSV_TYPE }), count };
}
