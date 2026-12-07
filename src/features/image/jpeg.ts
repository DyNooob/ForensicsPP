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

import type { ImageFinding, JpegMarker, JpegStructure, JpegThumbnail } from "../../models";
import { readAscii } from "../../utils/binary";
import { walkJpeg } from "./boundaries";
import { readTiffJpegThumbnail } from "./tiff";

const MARKER_LIMIT = 10_000;
const COMMENT_LIMIT = 512;
const COMMENT_BYTES = 4096;
const PALETTE_BYTES = 256 * 3;
const markerNames: Record<number, string> = { 0x01: "TEM", 0xc4: "DHT", 0xcc: "DAC", 0xd8: "SOI", 0xd9: "EOI", 0xda: "SOS", 0xdb: "DQT", 0xdc: "DNL", 0xdd: "DRI", 0xde: "DHP", 0xdf: "EXP", 0xfe: "COM" };

function jpegMarkerLabel(code: number) {
  if (code >= 0xe0 && code <= 0xef) return `APP${code - 0xe0}`;
  if (code >= 0xd0 && code <= 0xd7) return `RST${code - 0xd0}`;
  return markerNames[code] ?? (code >= 0xc0 && code <= 0xcf && code !== 0xc8 ? "SOF" : "marker");
}

function u16(bytes: Uint8Array, offset: number) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function readSof(bytes: Uint8Array, start: number, end: number): JpegStructure["sof"] {
  if (end - start < 6 || end - start < 6 + 3 * bytes[start + 5]) return null;
  return { precision: bytes[start], height: u16(bytes, start + 1), width: u16(bytes, start + 3), components: bytes[start + 5] };
}

function readCompressedThumbnail(bytes: Uint8Array, offset: number, endOffset: number, limit: number): JpegThumbnail | undefined {
  if (endOffset > limit || endOffset - offset < 4) return;
  const image = bytes.subarray(offset, endOffset);
  const dimensions: { value: JpegStructure["sof"] } = { value: null };
  const boundary = walkJpeg(image, 0, (code, _offset, start, end) => {
    if (!dimensions.value && jpegMarkerLabel(code) === "SOF") dimensions.value = readSof(image, start, end);
  });
  const sof = dimensions.value;
  if (boundary.end !== image.length || !sof?.width || !sof.height || !sof.components) return;
  return { encoding: "jpeg", offset, dataOffset: offset, endOffset, width: sof.width, height: sof.height };
}

function readPixelThumbnail(encoding: "rgb" | "indexed", offset: number, limit: number, width: number, height: number): JpegThumbnail | undefined {
  const dataOffset = encoding === "indexed" ? offset + PALETTE_BYTES : offset;
  const endOffset = dataOffset + width * height * (encoding === "rgb" ? 3 : 1);
  if (!width || !height || endOffset > limit) return;
  return { encoding, offset, dataOffset, endOffset, width, height };
}

export function renderJpegThumbnailPixels(bytes: Uint8Array, thumbnail: JpegThumbnail) {
  const { encoding, offset, dataOffset, width, height } = thumbnail;
  if (encoding === "jpeg") return null;
  const pixels = new Uint8ClampedArray(width * height * 4);
  for (let index = 0; index < width * height; index++) {
    const sample = encoding === "rgb" ? dataOffset + index * 3 : offset + bytes[dataOffset + index] * 3;
    pixels.set([bytes[sample], bytes[sample + 1], bytes[sample + 2], 255], index * 4);
  }
  return pixels;
}

export function readJpegComment(bytes: Uint8Array, start: number, end: number) {
  const preview = bytes.subarray(start, Math.min(end, start + COMMENT_BYTES));
  const truncated = preview.length < end - start;
  const text = new TextDecoder().decode(preview, { stream: truncated }).replace(/\0+$/, "");
  return truncated ? `${text}…` : text;
}

export function parseJpegStructure(bytes: Uint8Array): { rows: Array<[string, string]>; findings: ImageFinding[]; jpeg: JpegStructure } {
  const markers: JpegMarker[] = [];
  const comments: string[] = [];
  const findings: ImageFinding[] = [];
  const details: Pick<JpegStructure, "app0" | "sof"> = { app0: null, sof: null };
  let markerCount = 0;
  let appSegments = 0;
  let commentCount = 0;
  let thumbnailCount = 0;
  let invalidThumbnails = 0;
  let hasExif = false;
  let hasXmp = false;
  let hasAdobe: number | null = null;

  const record = (code: number, offset: number, dataOffset: number, endOffset: number) => {
    markerCount++;
    const label = jpegMarkerLabel(code);
    const length = endOffset - dataOffset;
    const item: JpegMarker = { marker: `0xFF${code.toString(16).padStart(2, "0").toUpperCase()}`, offset, dataOffset, endOffset, label };
    const tagged = (tag: string) => length >= tag.length && readAscii(bytes, dataOffset, tag.length) === tag;
    if (code >= 0xe0 && code <= 0xef) appSegments++;

    if (label === "APP0" && tagged("JFIF\0")) {
      item.detail = "JFIF";
      if (length >= 14) {
        const unit = bytes[dataOffset + 7];
        const density = `${u16(bytes, dataOffset + 8)}×${u16(bytes, dataOffset + 10)}`;
        details.app0 ??= { version: `${bytes[dataOffset + 5]}.${bytes[dataOffset + 6]}`, density: unit === 1 ? `${density} DPI` : unit === 2 ? `${density} DPCM` : "none" };
        const width = bytes[dataOffset + 12], height = bytes[dataOffset + 13];
        if (width || height) {
          item.thumbnail = readPixelThumbnail("rgb", dataOffset + 14, endOffset, width, height);
          item.invalidThumbnail = !item.thumbnail;
        }
      }
    } else if (label === "APP0" && tagged("JFXX\0")) {
      item.detail = "JFXX";
      const kind = bytes[dataOffset + 5];
      if (length >= 6 && kind === 0x10) {
        item.thumbnail = readCompressedThumbnail(bytes, dataOffset + 6, endOffset, endOffset);
        item.invalidThumbnail = !item.thumbnail;
      } else if (length >= 6 && (kind === 0x11 || kind === 0x13)) {
        if (length >= 8) item.thumbnail = readPixelThumbnail(kind === 0x11 ? "indexed" : "rgb", dataOffset + 8, endOffset, bytes[dataOffset + 6], bytes[dataOffset + 7]);
        item.invalidThumbnail = !item.thumbnail;
      }
    } else if (label === "APP1" && tagged("Exif\0\0")) {
      item.detail = "EXIF";
      hasExif = true;
      const tiff = dataOffset + 6;
      const reference = readTiffJpegThumbnail(bytes.subarray(tiff, endOffset));
      if (reference) {
        if (reference.offset >= 8) item.thumbnail = readCompressedThumbnail(bytes, tiff + reference.offset, tiff + reference.offset + reference.length, endOffset);
        item.invalidThumbnail = !item.thumbnail;
      }
    } else if (label === "APP1" && tagged("http://ns.adobe.com/xap/1.0/\0")) {
      item.detail = "XMP";
      hasXmp = true;
    } else if (label === "APP1" && tagged("http://ns.adobe.com/xmp/extension/\0")) {
      item.detail = "Extended XMP";
      hasXmp = true;
    } else if (label === "APP2" && tagged("ICC_PROFILE\0")) {
      item.detail = "ICC";
    } else if (label === "APP14" && tagged("Adobe")) {
      item.detail = "Adobe";
      if (length >= 12) hasAdobe = bytes[dataOffset + 11];
    } else if (label === "COM") {
      commentCount++;
      if (length && comments.length < COMMENT_LIMIT) {
        const text = readJpegComment(bytes, dataOffset, endOffset);
        if (text) comments.push(text);
      }
    } else if (label === "SOF") {
      item.detail = `SOF${code - 0xc0}`;
      details.sof ??= readSof(bytes, dataOffset, endOffset);
    }
    if (item.thumbnail) thumbnailCount++;
    if (item.invalidThumbnail) invalidThumbnails++;
    if (markers.length < MARKER_LIMIT) markers.push(item);
  };
  if (bytes[0] === 0xff && bytes[1] === 0xd8) record(0xd8, 0, 2, 2);
  const { end: logicalEnd } = walkJpeg(bytes, 0, record);
  const { sof, app0 } = details;
  const rows: Array<[string, string]> = [["JPEG markers", String(markerCount)], ["APP segments", String(appSegments)], ["Comments", String(commentCount)]];
  if (sof) rows.push(["SOF dimensions", `${sof.width} × ${sof.height} @ ${sof.precision}-bit, ${sof.components} comp`]);
  if (app0) rows.push(["JFIF", `${app0.version} (${app0.density})`]);
  rows.push(["EXIF (APP1)", hasExif ? "present" : "absent"], ["XMP (APP1)", hasXmp ? "present" : "absent"],
    ["Adobe (APP14)", hasAdobe === null ? "absent" : `transform ${hasAdobe}`]);
  if (thumbnailCount) findings.push({ level: "info", title: "JPEG embedded thumbnail", detail: `${thumbnailCount} thumbnail(s) have a verified byte range.` });
  if (invalidThumbnails) findings.push({ level: "warn", title: "Invalid JPEG thumbnail declaration", detail: `${invalidThumbnails} thumbnail declaration(s) could not be verified within their APP segment.` });
  if (hasExif) findings.push({ level: "info", title: "JPEG EXIF present", detail: "EXIF metadata is present (parsed separately on the EXIF tab)." });
  if (commentCount) findings.push({ level: "info", title: "JPEG comment", detail: `${commentCount} COM segment(s); may carry annotation or hidden text.` });
  if (markerCount > markers.length) findings.push({ level: "info", title: "JPEG marker list limited", detail: `Showing the first ${markers.length} of ${markerCount} parsed JPEG markers.` });
  return { rows, findings, jpeg: { logicalEnd, markerCount, markers, sof, app0, hasExif, hasXmp, hasAdobe, commentCount, comments, hasThumbnail: thumbnailCount > 0, thumbnailCount } };
}
