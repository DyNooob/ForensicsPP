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

import type { ImageFinding, WebpChunk, WebpFrame, WebpStructure } from "../../models";
import { readAscii } from "../../utils/binary";
import { walkRiffChunks, walkWebp } from "./boundaries";
import { ANIMATION_PREVIEW_PIXELS } from "./animationPreview";

type Dimensions = { width: number; height: number };
const DETAIL_LIMIT = 10_000;
const VP8X_FEATURES = [[0x20, "ICC"], [0x10, "Alpha"], [0x08, "EXIF"], [0x04, "XMP"], [0x02, "Animation"]] as const;
const CONTAINER_CHUNKS = new Set(["VP8X", "ANIM", "ANMF", "ICCP", "EXIF", "XMP "]);

function uint24(bytes: Uint8Array, offset: number) {
  return bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16);
}

function readCanvas(bytes: Uint8Array, start: number): Dimensions {
  return { width: uint24(bytes, start + 4) + 1, height: uint24(bytes, start + 7) + 1 };
}

function readBitstreamHeader(bytes: Uint8Array, view: DataView, fourcc: string, start: number, end: number) {
  if (fourcc === "VP8L" && end - start >= 5 && bytes[start] === 0x2f) {
    const header = view.getUint32(start + 1, true);
    if (header >>> 29) return null;
    return { width: (header & 0x3fff) + 1, height: ((header >>> 14) & 0x3fff) + 1, alpha: Boolean(header & 0x10000000) };
  }
  if (fourcc === "VP8 " && end - start >= 10 && (bytes[start] & 1) === 0 &&
      bytes[start + 3] === 0x9d && bytes[start + 4] === 0x01 && bytes[start + 5] === 0x2a) {
    const width = view.getUint16(start + 6, true) & 0x3fff;
    const height = view.getUint16(start + 8, true) & 0x3fff;
    if (width && height) return { width, height, alpha: false };
  }
  return null;
}

export function guessWebpDimensions(bytes: Uint8Array): Dimensions {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let canvas: Dimensions | undefined;
  let picture: Dimensions | undefined;
  walkWebp(bytes, 0, (fourcc, _offset, start, end) => {
    if (fourcc === "VP8X" && end - start >= 10) canvas ??= readCanvas(bytes, start);
    else picture ??= readBitstreamHeader(bytes, view, fourcc, start, end) ?? undefined;
  });
  const dimensions = canvas ?? picture;
  return dimensions ? { width: dimensions.width, height: dimensions.height } : { width: 0, height: 0 };
}

export function getWebpExifPayload(bytes: Uint8Array): Uint8Array | undefined {
  let payload: Uint8Array | undefined;
  walkWebp(bytes, 0, (fourcc, _offset, start, end) => {
    if (payload || fourcc !== "EXIF") return;
    const data = end - start >= 6 && readAscii(bytes, start, 6) === "Exif\0\0" ? start + 6 : start;
    if (end - data < 8) return;
    const marker = readAscii(bytes, data, 4);
    if (marker === "II*\0" || marker === "MM\0*") payload = bytes.subarray(data, end);
  });
  return payload;
}

/** Wrap the frame's image subchunks as a standalone WebP at the frame's dimensions. */
export function buildWebpFramePatch(file: Blob, frame: WebpFrame, profile?: WebpChunk) {
  if (frame.width * frame.height > ANIMATION_PREVIEW_PIXELS) return null;
  const bitstream = file.slice(frame.bitstream.offset, frame.bitstream.endOffset);
  const alpha = frame.alpha && file.slice(frame.alpha.offset, frame.alpha.endOffset);
  const icc = profile && file.slice(profile.offset, profile.endOffset);
  const header = new Uint8Array(alpha || icc ? 30 : 12);
  header.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  header.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  const view = new DataView(header.buffer);
  view.setUint32(4, header.length - 8 + bitstream.size + (alpha?.size ?? 0) + (icc?.size ?? 0), true);
  if (header.length > 12) {
    header.set([0x56, 0x50, 0x38, 0x58], 12); // VP8X
    view.setUint32(16, 10, true);
    header[20] = (frame.hasAlpha ? 0x10 : 0) | (icc ? 0x20 : 0);
    const width = frame.width - 1;
    const height = frame.height - 1;
    header.set([width & 0xff, (width >>> 8) & 0xff, width >>> 16, height & 0xff, (height >>> 8) & 0xff, height >>> 16], 24);
  }
  return new Blob([header, ...(icc ? [icc] : []), ...(alpha ? [alpha] : []), bitstream], { type: "image/webp" });
}

function readAnimationFrame(bytes: Uint8Array, view: DataView, start: number, end: number, canvas?: Dimensions) {
  if (end - start < 16) return null;
  const width = uint24(bytes, start + 6) + 1;
  const height = uint24(bytes, start + 9) + 1;
  const left = uint24(bytes, start) * 2;
  const top = uint24(bytes, start + 3) * 2;
  if (canvas && (left + width > canvas.width || top + height > canvas.height)) return null;

  const image: Pick<WebpFrame, "alpha" | "hasAlpha"> & { bitstream?: WebpFrame["bitstream"] } =
    { alpha: null, hasAlpha: false };
  let invalid = false;
  const { complete, nonZeroPadding } = walkRiffChunks(bytes, start + 16, end, (fourcc, offset, dataStart, dataEnd) => {
    const endOffset = dataEnd + ((dataEnd - dataStart) & 1);
    if (fourcc === "ALPH") {
      if (image.alpha || image.bitstream || dataEnd === dataStart) invalid = true;
      else image.alpha = { offset, endOffset };
    } else if (fourcc === "VP8 " || fourcc === "VP8L") {
      const header = readBitstreamHeader(bytes, view, fourcc, dataStart, dataEnd);
      if (image.bitstream || (fourcc === "VP8L" && image.alpha) || header?.width !== width || header.height !== height) invalid = true;
      else {
        image.bitstream = { fourcc, offset, endOffset };
        image.hasAlpha = Boolean(image.alpha) || header.alpha;
      }
    } else if (CONTAINER_CHUNKS.has(fourcc) || !image.bitstream) invalid = true;
  });
  if (!complete || invalid || !image.bitstream) return null;
  return {
    left, top, width, height, durationMs: uint24(bytes, start + 12),
    blend: (bytes[start + 15] & 2) === 0,
    disposeToBackground: Boolean(bytes[start + 15] & 1),
    bitstream: image.bitstream, alpha: image.alpha, hasAlpha: image.hasAlpha,
    nonZeroPadding
  };
}

export function parseWebpStructure(bytes: Uint8Array): { rows: Array<[string, string]>; findings: ImageFinding[]; webp: WebpStructure } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunks: WebpChunk[] = [];
  const frames: WebpFrame[] = [];
  const findings: ImageFinding[] = [];
  const fields: { canvas?: Dimensions; picture?: Dimensions; flags?: number } = {};
  let chunkCount = 0;
  let hasAlpha = false;
  let hasExif = false;
  let hasXmp = false;
  let hasIcc = false;
  let loopCount: number | null = null;
  let backgroundRgba: string | null = null;
  let frameCount = 0;
  let invalidFrameCount = 0;
  let durationMs = 0;
  let framePadding = 0;
  const boundary = walkWebp(bytes, 0, (fourcc, offset, start, end) => {
    const size = end - start;
    const endOffset = end + (size & 1);
    chunkCount += 1;
    if (chunks.length < DETAIL_LIMIT) chunks.push({ fourcc, size, offset, dataOffset: start, dataEnd: end, endOffset });
    if (fourcc === "VP8X" && size >= 10 && !fields.canvas) {
      fields.canvas = readCanvas(bytes, start);
      fields.flags = bytes[start];
    } else if (fourcc === "VP8 " || fourcc === "VP8L") {
      const header = readBitstreamHeader(bytes, view, fourcc, start, end);
      if (header) {
        fields.picture ??= header;
        hasAlpha ||= header.alpha;
      }
    } else if (fourcc === "ALPH" && size > 0) hasAlpha = true;
    else if (fourcc === "EXIF" && size > 0) hasExif = true;
    else if (fourcc === "XMP " && size > 0) hasXmp = true;
    else if (fourcc === "ICCP" && size > 0) hasIcc = true;
    else if (fourcc === "ANIM" && size === 6 && loopCount === null) {
      loopCount = view.getUint16(start + 4, true);
      backgroundRgba = "#" + [bytes[start + 2], bytes[start + 1], bytes[start], bytes[start + 3]]
        .map(value => value.toString(16).padStart(2, "0")).join("").toUpperCase();
    }
    else if (fourcc === "ANMF") {
      const result = readAnimationFrame(bytes, view, start, end, fields.canvas);
      if (!result) { invalidFrameCount += 1; return; }
      const { nonZeroPadding, ...frame } = result;
      if (frames.length < DETAIL_LIMIT) frames.push({
        ...frame, index: frameCount + invalidFrameCount, offset, endOffset,
        startTimeMs: invalidFrameCount ? null : durationMs
      });
      frameCount += 1;
      durationMs += frame.durationMs;
      hasAlpha ||= frame.hasAlpha;
      framePadding += nonZeroPadding;
    }
  });

  const dimensions = fields.canvas ?? fields.picture;
  const declared = fields.flags ?? 0;
  const declaredFeatures = VP8X_FEATURES.filter(([flag]) => Boolean(declared & flag)).map(([, name]) => name);
  const isAnimation = frameCount > 0;
  const webp: WebpStructure = {
    logicalEnd: boundary.end, declaredEnd: boundary.declaredEnd, chunkCount, chunks,
    hasVp8x: Boolean(fields.canvas), canvasWidth: dimensions?.width ?? 0, canvasHeight: dimensions?.height ?? 0,
    hasAlpha, isAnimation, hasExif, hasXmp, hasIcc, declaredFeatures,
    loopCount, backgroundRgba, frameCount, invalidFrameCount, durationMs, frames
  };
  const rows: Array<[string, string]> = [
    ["WEBP chunks", String(chunkCount)],
    ["Canvas", dimensions ? `${dimensions.width} × ${dimensions.height}` : "--"]
  ];
  if (isAnimation) rows.push(["Frames", String(frameCount)], ["Frame duration sum (ms)", String(durationMs)]);
  if (boundary.status === "invalid-header" || boundary.status === "invalid-size") findings.push({
    level: "warn", title: "WEBP RIFF header invalid", detail: "A complete RIFF/WEBP header and an even RIFF size are required to establish the container range."
  });
  if (boundary.status === "truncated") findings.push({
    level: "warn", title: "WEBP RIFF data truncated", detail: "The declared RIFF range extends beyond the available file bytes."
  });
  if (boundary.status === "invalid-chunk") findings.push({
    level: "warn", title: "WEBP chunk boundary invalid", detail: "A chunk has an invalid FourCC or its header, payload or pad byte crosses the declared RIFF boundary."
  });
  if (boundary.nonZeroPadding + framePadding > 0) findings.push({
    level: "warn", title: "WEBP nonzero padding", detail: `${boundary.nonZeroPadding + framePadding} RIFF pad byte(s) are nonzero.`
  });
  if (invalidFrameCount) findings.push({
    level: "warn", title: "WEBP animation frame invalid", detail: `${invalidFrameCount} animation frame(s) have invalid dimensions or image subchunks.`
  });
  if (fields.canvas && (Boolean(declared & 0x20) !== hasIcc || Boolean(declared & 0x08) !== hasExif ||
      Boolean(declared & 0x04) !== hasXmp || Boolean(declared & 0x02) !== isAnimation)) findings.push({
    level: "warn", title: "WEBP feature flags differ from data", detail: "VP8X feature flags and the parsed metadata or animation chunks differ."
  });
  if (boundary.status === "complete" && !fields.picture && !isAnimation) findings.push({
    level: "warn", title: "WEBP image header unavailable", detail: "The parsed RIFF range contains no readable VP8 or VP8L image header."
  });
  if (hasExif) findings.push({ level: "info", title: "WEBP EXIF present", detail: "An EXIF chunk is present within the declared RIFF range." });
  if (hasIcc) findings.push({ level: "info", title: "WEBP ICC profile", detail: "An embedded ICC color profile is present." });
  if (chunkCount > chunks.length || frameCount > frames.length) findings.push({
    level: "info", title: "WEBP detail list limited", detail: `Showing up to ${DETAIL_LIMIT} chunks and frames per list. Counts cover all parsed entries.`
  });
  return { rows, findings, webp };
}
