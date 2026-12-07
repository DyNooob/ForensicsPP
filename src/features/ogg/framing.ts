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

const capture = [0x4f, 0x67, 0x67, 0x53];
const PAGE_LIMIT = 100_000;
const STREAM_LIMIT = 4096;
const crcTable = Uint32Array.from({ length: 256 }, (_, byte) => {
  let value = byte << 24;
  for (let bit = 0; bit < 8; bit += 1) value = (value << 1) ^ (value < 0 ? 0x04c11db7 : 0);
  return value >>> 0;
});

export function oggPageChecksum(bytes: Uint8Array, offset = 0, end = bytes.length) {
  let crc = 0;
  const checksumStart = offset + 22;
  for (let index = offset; index < end; index += 1) {
    const value = index >= checksumStart && index < checksumStart + 4 ? 0 : bytes[index];
    crc = (crc << 8) ^ crcTable[(crc >>> 24) ^ value];
  }
  return crc >>> 0;
}

type PageIssue = "header" | "segments" | "body" | "invalid";

function hasCapturePrefix(bytes: Uint8Array, offset: number) {
  const length = Math.min(capture.length, bytes.length - offset);
  if (length <= 0) return false;
  for (let index = 0; index < length; index += 1) {
    if (bytes[offset + index] !== capture[index]) return false;
  }
  return true;
}

function readPage(bytes: Uint8Array, offset: number) {
  const available = bytes.length - offset;
  if (!hasCapturePrefix(bytes, offset)) return null;
  if (available < 27) return { issue: "header" as PageIssue };
  const flags = bytes[offset + 5];
  if (bytes[offset + 4] !== 0 || (flags & ~7) !== 0) return { issue: "invalid" as PageIssue };
  const segments = bytes[offset + 26];
  const table = offset + 27;
  const dataStart = table + segments;
  if (dataStart > bytes.length) return { issue: "segments" as PageIssue };
  let end = dataStart;
  for (let index = table; index < dataStart; index += 1) end += bytes[index];
  if (end > bytes.length) return { issue: "body" as PageIssue };
  return { end, flags, continuedPacket: Boolean(segments && bytes[dataStart - 1] === 255), segments };
}

export function hasOggStart(bytes: Uint8Array, offset: number) {
  if (offset < 0 || offset + 27 > bytes.length) return false;
  const page = readPage(bytes, offset);
  if (!page || "issue" in page || (page.flags & 3) !== 2) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return view.getUint32(offset + 22, true) === oggPageChecksum(bytes, offset, page.end);
}

type OggInspection = {
  size: number;
  extent: "structural" | "unknown";
  confidence: "medium" | "low";
  detail: string;
  scannedEnd: number;
  pages: number;
  links: number;
  streams: number;
  badChecksums: number;
  streamErrors: number;
};

export function inspectOgg(bytes: Uint8Array, offset = 0, followChains = false): OggInspection | null {
  if (offset < 0 || bytes.length - offset < capture.length || !hasCapturePrefix(bytes, offset)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const active = new Map<number, { nextSequence: number; continuedPacket: boolean }>();
  const serials = new Set<number>();
  let cursor = offset;
  let pages = 0;
  let links = 0;
  let streams = 0;
  let badChecksums = 0;
  let streamErrors = 0;
  let dataStarted = false;
  let verifiedPages = 0;
  const result = (extent: OggInspection["extent"], end: number, scannedEnd: number, detail: string): OggInspection => ({
    size: end - offset, extent, confidence: extent === "unknown" ? "low" : "medium",
    scannedEnd, detail, pages, links, streams, badChecksums, streamErrors
  });
  const incomplete = (detail: string, scannedEnd = cursor) => {
    // Offset advancement only claims bytes belonging to a recognized Ogg chain.
    return result("unknown", bytes.length, verifiedPages ? scannedEnd : offset + 1, detail);
  };

  while (cursor < bytes.length && pages < PAGE_LIMIT) {
    const page = readPage(bytes, cursor);
    if (!page) return incomplete("An Ogg logical stream is missing its end-of-stream page.");
    if ("issue" in page) {
      const detail = page.issue === "invalid" ? "An Ogg page header has an invalid version or flags."
        : page.issue === "header" ? "An Ogg page header is truncated."
          : page.issue === "segments" ? "An Ogg page segment table is truncated." : "An Ogg page body is truncated.";
      return incomplete(detail, page.issue === "invalid" ? cursor : bytes.length);
    }

    const continued = Boolean(page.flags & 1);
    const bos = Boolean(page.flags & 2);
    const eos = Boolean(page.flags & 4);
    const serial = view.getUint32(cursor + 14, true);
    const sequence = view.getUint32(cursor + 18, true);
    const validChecksum = view.getUint32(cursor + 22, true) === oggPageChecksum(bytes, cursor, page.end);

    // A verified BOS for a new serial after data has started may belong to the next
    // file even when the previous stream lacks EOS. Keep the two candidates distinct.
    if (bos && dataStarted && !serials.has(serial) && validChecksum && sequence === 0 && !continued && !followChains) {
      return result("unknown", cursor, cursor, "An Ogg logical stream is missing its end-of-stream page.");
    }
    if (validChecksum) verifiedPages += 1;
    else badChecksums += 1;

    const prior = active.get(serial);
    if (bos) {
      if (prior || serials.has(serial) || dataStarted || sequence !== 0 || continued) streamErrors += 1;
    } else {
      dataStarted = true;
      if (!prior || prior.nextSequence !== sequence || (page.segments > 0 && prior.continuedPacket !== continued)) streamErrors += 1;
    }
    if (!serials.has(serial)) {
      if (serials.size >= STREAM_LIMIT) return incomplete("The Ogg logical stream scan limit was reached.");
      serials.add(serial);
      streams += 1;
    }
    if (eos) {
      if (page.continuedPacket || (page.segments === 0 && prior?.continuedPacket)) streamErrors += 1;
      active.delete(serial);
    } else {
      active.set(serial, { nextSequence: (sequence + 1) >>> 0, continuedPacket: page.segments ? page.continuedPacket : prior?.continuedPacket ?? false });
    }
    pages += 1;
    cursor = page.end;
    if (active.size) continue;

    if (!badChecksums && !streamErrors) {
      links += 1;
      if (!followChains || !hasCapturePrefix(bytes, cursor)) {
        return result("structural", cursor, cursor, "Ogg page checksums and logical stream boundaries");
      }
      serials.clear();
      dataStarted = false;
    } else {
      const detail = badChecksums ? "An Ogg page checksum does not match." : "Ogg logical stream flags or page sequence numbers are inconsistent.";
      if (!followChains && hasOggStart(bytes, cursor)) return result("unknown", cursor, cursor, detail);
      return incomplete(detail);
    }
  }
  return incomplete(pages >= PAGE_LIMIT && cursor < bytes.length
    ? "The Ogg page scan limit was reached." : "An Ogg logical stream is missing its end-of-stream page.");
}
