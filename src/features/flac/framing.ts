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

import { readFlacFrame } from "./frame";

const METADATA_LIMIT = 4096;
const FRAME_LIMIT = 100_000;
const marker = [0x66, 0x4c, 0x61, 0x43];

function readStreamInfo(bytes: Uint8Array, offset: number, view: DataView) {
  if (offset + 42 > bytes.length || (bytes[offset + 4] & 0x7f) !== 0 ||
      bytes[offset + 5] !== 0 || bytes[offset + 6] !== 0 || bytes[offset + 7] !== 34) return null;
  const minBlock = view.getUint16(offset + 8);
  const maxBlock = view.getUint16(offset + 10);
  const fields = view.getUint32(offset + 18);
  const bits = ((fields >>> 4) & 31) + 1;
  if (minBlock < 16 || maxBlock < minBlock || bits < 4) return null;
  return {
    minBlock, maxBlock, bits, channels: ((fields >>> 9) & 7) + 1,
    sampleRate: fields >>> 12,
    totalSamples: (fields & 15) * 2 ** 32 + view.getUint32(offset + 22)
  };
}

export function hasFlacStart(bytes: Uint8Array, offset: number) {
  return offset >= 0 && marker.every((value, index) => bytes[offset + index] === value) &&
    Boolean(readStreamInfo(bytes, offset, new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)));
}

const frameIssueDetails = {
  truncated: "A FLAC frame is truncated.",
  header: "The FLAC frame header could not be read.",
  subframe: "The FLAC subframe layout could not be read.",
  "header-crc": "The FLAC frame header checksum does not match.",
  "frame-crc": "The FLAC frame footer checksum does not match."
};

export function inspectFlac(bytes: Uint8Array, offset = 0) {
  if (offset < 0 || !marker.every((value, index) => bytes[offset + index] === value)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const info = readStreamInfo(bytes, offset, view);
  let metadataBlocks = 0;
  let frames = 0;
  let samples = 0;
  const result = (extent: "unknown" | "heuristic" | "structural", end: number, detail: string) => ({
    size: end - offset, extent, confidence: extent === "structural" ? "medium" as const : "low" as const,
    detail, info, metadataBlocks, frames, samples
  });
  const unresolved = (detail: string) => result("unknown", bytes.length, detail);
  if (!info) return unresolved("FLAC STREAMINFO is incomplete or invalid.");
  let cursor = offset + 4;
  while (true) {
    if (metadataBlocks >= METADATA_LIMIT) return unresolved("The FLAC metadata scan limit was reached.");
    if (cursor + 4 > bytes.length) return unresolved("The FLAC metadata block header is truncated.");
    const header = view.getUint32(cursor);
    const type = (header >>> 24) & 0x7f;
    if (type === 127 || (type === 0 && metadataBlocks > 0)) return unresolved("A FLAC metadata block has an invalid type.");
    cursor += 4 + (header & 0x00ff_ffff);
    if (cursor > bytes.length) return unresolved("A FLAC metadata block is truncated.");
    metadataBlocks += 1;
    if (header >>> 31) break;
  }

  let variable: boolean | undefined;
  let firstBlock = 0;
  let previousBlock = 0;
  while (cursor < bytes.length && frames < FRAME_LIMIT) {
    if (frames && hasFlacStart(bytes, cursor)) {
      return result("heuristic", cursor, "Another FLAC start follows, but the preceding sample count could not be verified.");
    }
    const frame = readFlacFrame(bytes, cursor, info.bits);
    if ("issue" in frame) return unresolved(frameIssueDetails[frame.issue]);
    variable ??= frame.variable;
    if (variable !== frame.variable || frame.number !== (variable ? samples : frames) ||
        (frames > 0 && (previousBlock < info.minBlock || (!variable && firstBlock !== previousBlock)))) {
      return unresolved("The FLAC frame sequence or block sizes are inconsistent.");
    }
    if (frame.blockSize > info.maxBlock) return unresolved("A FLAC frame exceeds the declared maximum block size.");
    if (!frames) firstBlock = frame.blockSize;
    frames += 1;
    samples += frame.blockSize;
    previousBlock = frame.blockSize;
    cursor = frame.end;
    if (info.totalSamples && samples > info.totalSamples) return unresolved("FLAC frames exceed the declared sample count.");
    if (info.totalSamples && samples === info.totalSamples) {
      if (bytes[cursor] === 0xff && (bytes[cursor + 1] & 0xfe) === 0xf8) {
        const next = readFlacFrame(bytes, cursor, info.bits);
        if (!("issue" in next) && next.variable === variable && next.number === (variable ? samples : frames)) {
          return unresolved("FLAC frames exceed the declared sample count.");
        }
      }
      return result("structural", cursor, "FLAC metadata, frame checksums and declared sample count");
    }
  }
  if (frames >= FRAME_LIMIT && cursor < bytes.length) return unresolved("The FLAC frame scan limit was reached.");
  if (info.totalSamples) return unresolved("The FLAC sample count could not be reached.");
  return unresolved("The FLAC total sample count is unavailable.");
}
