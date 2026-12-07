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

import { strFromU8, unzlibSync } from "fflate";
import type { GifFrame, GifStructure, ImageFinding, ImageFormatLayer, ImageInfo, ImagePixelScope, PngChunkInfo, PngTextEntry } from "../../models";
import { findEmbeddedFileSignatures, hexPreview, previewText, readAscii, shannonEntropy } from "../../utils/binary";
import { readZipEndRecord } from "../archive/zipDirectory";
import { formatBytes } from "../../utils/files";
import { inspectHeif, parseHeifStructure, sniffHeifMime } from "./heif";
import { inspectIsoMedia } from "../isobmff/media";
import { inspectOgg } from "../ogg/framing";
import { inspectFlac } from "../flac/framing";
import { gifColorTableBytes, isWebp, walkGif, walkJpeg, walkWebp } from "./boundaries";
import { getBmpLogicalEnd, guessBmpDimensions, parseBmpStructure } from "./bmp";
import { buildPngChunk } from "../png/encode";
import { guessTiffDimensions, parseTiffStructure } from "./tiff";
import { parseJpegStructure } from "./jpeg";
import { guessWebpDimensions, parseWebpStructure } from "./webp";
import { pngChunkSeverity, knownPngChunks, parsePngFile, pngCriticalChunks } from "../png/parser";

const imageObjectUrls = new Set<string>();
type ImageMetadata = Record<string, unknown> | number;
type ImagePixelData = { data: Uint8ClampedArray; width: number; height: number };

function imageMetadataFieldCount(metadata: ImageMetadata) {
  return typeof metadata === "number" ? metadata : Object.keys(metadata).length;
}

function revokeImageObjectUrls(keep?: string) {
  for (const url of imageObjectUrls) {
    if (url === keep) continue;
    URL.revokeObjectURL(url);
    imageObjectUrls.delete(url);
  }
}

function bytesToDataUrl(bytes: Uint8Array, type: string) {
  const source = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
    ? bytes.buffer as ArrayBuffer
    : bytes.slice().buffer;
  const blob = new Blob([source], { type });
  if (bytes.byteLength > 4 * 1024 * 1024) {
    const url = URL.createObjectURL(blob);
    imageObjectUrls.add(url);
    return Promise.resolve(url);
  }
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = reject;
    reader.readAsDataURL(blob);
  });
}

function findPngEnd(bytes: Uint8Array) {
  try {
    const parsed = parsePngFile(bytes);
    const iend = parsed.chunks.find((chunk) => chunk.type === "IEND");
    return iend ? iend.offset + 12 + iend.length : -1;
  } catch {
    return -1;
  }
}

function detectImageFormat(bytes: Uint8Array, fileType: string) {
  const head = hexPreview(bytes, 16);
  if (head.startsWith("89 50 4E 47 0D 0A 1A 0A")) return "PNG";
  if (head.startsWith("FF D8 FF")) return "JPEG";
  if (readAscii(bytes, 0, 6) === "GIF87a" || readAscii(bytes, 0, 6) === "GIF89a") return "GIF";
  if (isWebp(bytes)) return "WEBP";
  if (head.startsWith("42 4D")) return "BMP";
  if (head.startsWith("49 49 2A 00") || head.startsWith("4D 4D 00 2A")) return "TIFF";
  if (sniffHeifMime(bytes) || /^image\/(?:heic|heif|avif)(?:-sequence)?$/i.test(fileType)) return "HEIF/AVIF";
  return fileType || "unknown";
}

function imageMimeForFormat(format: string, fallback = "application/octet-stream", bytes?: Uint8Array) {
  if (format === "JPEG") return "image/jpeg";
  if (format === "PNG") return "image/png";
  if (format === "GIF") return "image/gif";
  if (format === "WEBP") return "image/webp";
  if (format === "BMP") return "image/bmp";
  if (format === "TIFF") return "image/tiff";
  if (format === "HEIF/AVIF") return (bytes && sniffHeifMime(bytes)) || (/^image\/(?:heic|heif|avif)(?:-sequence)?$/i.test(fallback) ? fallback : "image/heif");
  return fallback;
}

function imageExtensionForMime(mime: string, fallback = "bin") {
  if (/png/i.test(mime)) return "png";
  if (/jpe?g/i.test(mime)) return "jpg";
  if (/gif/i.test(mime)) return "gif";
  if (/webp/i.test(mime)) return "webp";
  if (/bmp/i.test(mime)) return "bmp";
  if (/tiff?/i.test(mime)) return "tiff";
  if (/avif/i.test(mime)) return "avif";
  if (/heic/i.test(mime)) return "heic";
  if (/heif/i.test(mime)) return "heif";
  return fallback;
}

function getImageLogicalEnd(bytes: Uint8Array, format: string) {
  if (format === "PNG") return findPngEnd(bytes);
  if (format === "JPEG") return walkJpeg(bytes).end;
  if (format === "GIF") return walkGif(bytes).end;
  if (format === "WEBP") return walkWebp(bytes).end;
  if (format === "BMP") return getBmpLogicalEnd(bytes);
  if (format === "HEIF/AVIF" && bytes.length >= 8) {
    return inspectHeif(bytes, false).logicalEnd;
  }
  return -1;
}

function imagePlaceholderDataUrl(title: string, detail: string, tone: "info" | "warn" | "danger" = "info") {
  const colors = {
    info: ["#E8F2FF", "#0061A4", "#0E2A3F"],
    warn: ["#FFF4D8", "#8A5B00", "#332200"],
    danger: ["#FFF4D8", "#8A5B00", "#332200"]
  }[tone];
  const escape = (value: string) => value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="960" height="640" viewBox="0 0 960 640">`,
    `<rect width="960" height="640" fill="${colors[0]}"/>`,
    `<rect x="56" y="56" width="848" height="528" rx="18" fill="white" stroke="${colors[1]}" stroke-width="4"/>`,
    `<path d="M210 388h540L610 234 500 346l-68-78-222 120z" fill="${colors[1]}" opacity=".18"/>`,
    `<circle cx="292" cy="212" r="42" fill="${colors[1]}" opacity=".25"/>`,
    `<text x="96" y="118" font-family="Arial, sans-serif" font-size="34" font-weight="700" fill="${colors[2]}">${escape(title)}</text>`,
    `<foreignObject x="96" y="148" width="768" height="210">`,
    `<div xmlns="http://www.w3.org/1999/xhtml" style="font-family:Arial,sans-serif;font-size:22px;line-height:1.45;color:${colors[2]};overflow-wrap:anywhere">${escape(detail)}</div>`,
    `</foreignObject>`,
    `<text x="96" y="540" font-family="Arial, sans-serif" font-size="18" font-weight="700" fill="${colors[1]}">Forensics++ Image Workbench</text>`,
    `</svg>`
  ].join("");
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

function emptyImageChannels(src: string): ImageInfo["channelDataUrls"] {
  return {
    red: src,
    green: src,
    blue: src,
    alpha: src,
    lsb: src,
    lsbRed: src,
    lsbGreen: src,
    lsbBlue: src,
    lowBitHeatmap: src,
    noiseMap: src,
    bitPlanes: [
      "R bit 0",
      "G bit 0",
      "B bit 0",
      "A bit 0",
      "R bit 1",
      "G bit 1",
      "B bit 1",
      "A bit 1"
    ].map((label) => ({ label, src }))
  };
}

function guessImageDimensions(bytes: Uint8Array, format: string) {
  try {
    if (format === "HEIF/AVIF") { const { width, height } = inspectHeif(bytes, false); return { width, height }; }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (format === "PNG" && bytes.length >= 24) return { width: view.getUint32(16), height: view.getUint32(20) };
    if (format === "GIF" && bytes.length >= 10) return { width: view.getUint16(6, true), height: view.getUint16(8, true) };
    if (format === "BMP") return guessBmpDimensions(bytes);
    if (format === "TIFF") return guessTiffDimensions(bytes);
    if (format === "WEBP") return guessWebpDimensions(bytes);
    if (format === "JPEG" && bytes[0] === 0xff && bytes[1] === 0xd8) {
      let offset = 2;
      while (offset + 9 < bytes.length) {
        while (offset < bytes.length && bytes[offset] !== 0xff) offset += 1;
        while (offset < bytes.length && bytes[offset] === 0xff) offset += 1;
        const marker = bytes[offset];
        if (marker === 0xda || marker === 0xd9) break;
        if (offset + 2 >= bytes.length) break;
        const length = view.getUint16(offset + 1);
        if (length < 2 || offset + 1 + length > bytes.length) break;
        if ((marker >= 0xc0 && marker <= 0xc3) || (marker >= 0xc5 && marker <= 0xc7) || (marker >= 0xc9 && marker <= 0xcb) || (marker >= 0xcd && marker <= 0xcf)) {
          return { width: view.getUint16(offset + 6), height: view.getUint16(offset + 4) };
        }
        offset += 1 + length;
      }
    }
  } catch {
    // Dimension guessing is best-effort; structure findings carry the real evidence.
  }
  return { width: 0, height: 0 };
}

function topLeftPixelScope(image: HTMLImageElement, maxPixels: number, maxEdge = Infinity): ImagePixelScope {
  const sourceWidth = image.naturalWidth;
  const sourceHeight = image.naturalHeight;
  if (!sourceWidth || !sourceHeight) throw new Error("Image pixels are not available");
  const width = Math.min(sourceWidth, maxPixels, maxEdge);
  const height = Math.min(sourceHeight, Math.floor(maxPixels / width), maxEdge);
  return { width, height, sourceWidth, sourceHeight };
}

function concatBytes(parts: Uint8Array[]) {
  const size = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function tryRebuildPngContainer(bytes: Uint8Array) {
  if (hexPreview(bytes, 8) !== "89 50 4E 47 0D 0A 1A 0A") return null;
  try {
    const parsed = parsePngFile(bytes);
    const critical = parsed.chunks.filter((chunk) => ["IHDR", "PLTE", "IDAT"].includes(chunk.type));
    if (!critical.some((chunk) => chunk.type === "IHDR") || !critical.some((chunk) => chunk.type === "IDAT")) return null;
    const signature = bytes.slice(0, 8);
    const chunks = critical.map((chunk) => buildPngChunk(chunk.type, bytes.slice(chunk.dataOffset, chunk.dataOffset + chunk.length)));
    chunks.push(buildPngChunk("IEND", new Uint8Array()));
    const rebuilt = concatBytes([signature, ...chunks]);
    const removedAncillary = parsed.chunks.filter((chunk) => !["IHDR", "PLTE", "IDAT", "IEND"].includes(chunk.type));
    const badChunks = parsed.chunks.filter((chunk) => !chunk.ok);
    const notes = [
      "Rebuilt a PNG candidate from IHDR/PLTE/IDAT and a fresh IEND chunk.",
      badChunks.length ? `Recomputed CRC for ${badChunks.length} chunk(s) with mismatched CRC.` : "",
      removedAncillary.length ? `Removed ${removedAncillary.length} ancillary/unknown chunk(s), including metadata chunks if present.` : "",
      parsed.trailer.length ? `Removed ${formatBytes(parsed.trailer.length)} after IEND.` : ""
    ].filter(Boolean);
    return { bytes: rebuilt, notes };
  } catch {
    return null;
  }
}

function findImageSignatureOffset(bytes: Uint8Array) {
  const signatures = [
    { format: "PNG", bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
    { format: "JPEG", bytes: [0xff, 0xd8, 0xff] },
    { format: "GIF", bytes: [0x47, 0x49, 0x46, 0x38] },
    { format: "BMP", bytes: [0x42, 0x4d] },
    { format: "TIFF", bytes: [0x49, 0x49, 0x2a, 0x00] },
    { format: "TIFF", bytes: [0x4d, 0x4d, 0x00, 0x2a] },
    { format: "WEBP", bytes: [0x52, 0x49, 0x46, 0x46] }
  ];
  const limit = Math.min(bytes.length, 1024 * 1024);
  for (let offset = 1; offset < limit; offset += 1) {
    for (const signature of signatures) {
      if (offset + signature.bytes.length > bytes.length) continue;
      if (!signature.bytes.every((byte, index) => bytes[offset + index] === byte)) continue;
      if (signature.format === "WEBP" && readAscii(bytes, offset + 8, 4) !== "WEBP") continue;
      if (signature.format === "BMP" && getBmpLogicalEnd(bytes, offset) < 0) continue;
      return { offset, format: signature.format };
    }
  }
  return null;
}

function buildImageRepairCandidates(bytes: Uint8Array, format: string) {
  const candidates: Array<{ label: string; bytes: Uint8Array; mime: string; note: string }> = [];
  const boundary = format === "JPEG" ? walkJpeg(bytes) : format === "GIF" ? walkGif(bytes) : undefined;
  const logicalEnd = boundary?.end ?? getImageLogicalEnd(bytes, format);
  if (logicalEnd > 0 && logicalEnd < bytes.length) {
    candidates.push({
      label: "Trimmed at logical image end",
      bytes: bytes.slice(0, logicalEnd),
      mime: imageMimeForFormat(format, undefined, bytes),
      note: format === "HEIF/AVIF"
        ? `Removed ${formatBytes(bytes.length - logicalEnd)} after the last complete HEIF box.`
        : `Removed ${formatBytes(bytes.length - logicalEnd)} after the logical ${format} end marker.`
    });
  }
  if (format === "JPEG" && boundary?.canAppendEnd && bytes.length > 2) {
    candidates.push({
      label: "Appended JPEG EOI marker",
      bytes: concatBytes([bytes, new Uint8Array([0xff, 0xd9])]),
      mime: "image/jpeg",
      note: "Added a missing JPEG EOI marker (FF D9) so decoders can attempt to display the remaining scan data."
    });
  }
  if (format === "GIF" && boundary?.canAppendEnd) {
    candidates.push({
      label: "Appended GIF trailer",
      bytes: concatBytes([bytes, new Uint8Array([0x3b])]),
      mime: "image/gif",
      note: "Added a missing GIF trailer byte (3B) for display recovery."
    });
  }
  if (format === "PNG" && logicalEnd < 0 && hexPreview(bytes, 8) === "89 50 4E 47 0D 0A 1A 0A") {
    candidates.push({
      label: "Appended PNG IEND chunk",
      bytes: concatBytes([bytes, buildPngChunk("IEND", new Uint8Array())]),
      mime: "image/png",
      note: "Added a fresh PNG IEND chunk so decoders can attempt to display a PNG that appears truncated before its logical end."
    });
  }
  const embeddedImage = format === "HEIF/AVIF" && sniffHeifMime(bytes) ? null : findImageSignatureOffset(bytes);
  if (embeddedImage) {
    candidates.push({
      label: `Removed ${embeddedImage.offset} leading byte(s) before ${embeddedImage.format} signature`,
      bytes: bytes.slice(embeddedImage.offset),
      mime: imageMimeForFormat(embeddedImage.format),
      note: `Found a ${embeddedImage.format} signature at offset ${embeddedImage.offset}; created a display candidate by removing leading bytes before the signature.`
    });
  }
  return candidates;
}

function previewLsbText(bytes: Uint8Array, maxChars: number) {
  const text = new TextDecoder().decode(bytes).replace(/\u0000/g, "");
  const printable = text.match(/[\t\n\r -~\u00a0-\uffff]/g)?.join("") ?? "";
  const asciiPrintable = text.match(/[\t\n\r -~]/g)?.join("") ?? "";
  const printableRatio = text.length ? printable.length / text.length : 0;
  const asciiRatio = text.length ? asciiPrintable.length / text.length : 0;
  const replacementRatio = text.length ? (text.match(/\ufffd/g)?.length ?? 0) / text.length : 0;
  const signal = /(https?:\/\/|flag\{|ctf|password|secret|key=|PK\x03\x04|%PDF|MZ|BEGIN [A-Z ]+KEY|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/i.test(printable);
  const plainTextLike = asciiPrintable.length > 96
    && asciiRatio > 0.9
    && printableRatio > 0.9
    && replacementRatio < 0.02
    && /[A-Za-z]{3,}/.test(asciiPrintable)
    && /[\s:;,.=_-]/.test(asciiPrintable);
  if (signal) return printable.slice(0, maxChars);
  if (plainTextLike) return asciiPrintable.slice(0, maxChars);
  return "";
}

function extractLsbCandidatesFromImageData(source: ImagePixelData, maxChars = 4096) {
  const channelSets: Array<{ mode: string; indexes: number[] }> = [
    { mode: "RGB", indexes: [0, 1, 2] },
    { mode: "R", indexes: [0] },
    { mode: "G", indexes: [1] },
    { mode: "B", indexes: [2] },
    { mode: "A", indexes: [3] },
    { mode: "RGBA", indexes: [0, 1, 2, 3] }
  ];
  const candidates: Array<{ mode: string; text: string }> = [];
  const seen = new Set<string>();
  for (const channelSet of channelSets) {
    for (const bitPlane of [0, 1] as const) {
      for (const order of ["msb", "lsb"] as const) {
        const text = previewLsbText(buildLsbByteStream(source, channelSet.indexes, bitPlane, order, maxChars), maxChars);
        const normalized = text.replace(/\s+/g, " ").slice(0, 200);
        if (text && !seen.has(normalized)) {
          seen.add(normalized);
          candidates.push({ mode: `${channelSet.mode} bit ${bitPlane} ${order.toUpperCase()}`, text });
        }
      }
    }
  }
  return candidates.slice(0, 8);
}

function payloadMetaForSignature(label: string) {
  const normalized = label.replace(/^Trailer\s+/i, "").replace(/^PNG chunk\s+/i, "").replace(/^LSB .*? (ZIP empty|ZIP spanned|ZIP|RAR|7z|PDF|EXE\/DLL|ELF|SQLite|OLE|PNG|JPEG|GIF|WEBP|BMP|TIFF|HEIF|HEIC|AVIF|Ogg|FLAC|ISO BMFF \/ MP4)$/i, "$1");
  const map: Record<string, { extension: string; mime: string }> = {
    ZIP: { extension: "zip", mime: "application/zip" },
    "ZIP empty": { extension: "zip", mime: "application/zip" },
    "ZIP spanned": { extension: "zip", mime: "application/zip" },
    RAR: { extension: "rar", mime: "application/vnd.rar" },
    "7z": { extension: "7z", mime: "application/x-7z-compressed" },
    PDF: { extension: "pdf", mime: "application/pdf" },
    "EXE/DLL": { extension: "bin", mime: "application/octet-stream" },
    ELF: { extension: "elf", mime: "application/octet-stream" },
    SQLite: { extension: "sqlite", mime: "application/vnd.sqlite3" },
    OLE: { extension: "ole", mime: "application/octet-stream" },
    PNG: { extension: "png", mime: "image/png" },
    JPEG: { extension: "jpg", mime: "image/jpeg" },
    GIF: { extension: "gif", mime: "image/gif" },
    WEBP: { extension: "webp", mime: "image/webp" },
    BMP: { extension: "bmp", mime: "image/bmp" },
    TIFF: { extension: "tiff", mime: "image/tiff" },
    HEIF: { extension: "heif", mime: "image/heif" },
    HEIC: { extension: "heic", mime: "image/heic" },
    AVIF: { extension: "avif", mime: "image/avif" },
    Ogg: { extension: "ogg", mime: "application/ogg" },
    FLAC: { extension: "flac", mime: "audio/flac" },
    "ISO BMFF / MP4": { extension: "mp4", mime: "video/mp4" }
  };
  return map[normalized] ?? { extension: "bin", mime: "application/octet-stream" };
}

function inferPayloadLabel(bytes: Uint8Array) {
  return findEmbeddedFileSignatures(bytes, 0)[0]?.label ?? "Binary";
}

function findZipEnd(bytes: Uint8Array) {
  // Embedded archives can be followed by the rest of the image or bit stream.
  for (let marker = bytes.indexOf(0x50); marker >= 0 && marker + 22 <= bytes.length; marker = bytes.indexOf(0x50, marker + 1)) {
    if (bytes[marker + 1] !== 0x4b || bytes[marker + 2] !== 0x05 || bytes[marker + 3] !== 0x06) continue;
    const end = readZipEndRecord(bytes, marker, 0, bytes.length);
    if (!end || end.archiveOffset !== 0) continue;
    if (!end.declaredEntries) {
      if (marker === 0) return end.endOffset;
      continue;
    }
    if (end.directoryOffset >= 30 && readAscii(bytes, end.directoryOffset, 4) === "PK\x01\x02") return end.endOffset;
  }
  return -1;
}

function findPdfEnd(bytes: Uint8Array) {
  const marker = new TextEncoder().encode("%%EOF");
  for (let offset = bytes.length - marker.length; offset >= 0; offset -= 1) {
    if (marker.every((byte, index) => bytes[offset + index] === byte)) {
      let end = offset + marker.length;
      while (end < bytes.length && [0x0a, 0x0d, 0x20, 0x09, 0x00].includes(bytes[end])) end += 1;
      return end;
    }
  }
  return -1;
}

function payloadEnd(label: string, bytes: Uint8Array) {
  const normalized = label.replace(/^Trailer\s+/i, "").replace(/^LSB .*? (ZIP empty|ZIP spanned|ZIP|RAR|7z|PDF|EXE\/DLL|ELF|SQLite|OLE|PNG|JPEG|GIF|WEBP|BMP|TIFF|HEIF|HEIC|AVIF|Ogg|FLAC|ISO BMFF \/ MP4)$/i, "$1");
  let end = -1;
  if (normalized === "PNG") end = findPngEnd(bytes);
  if (normalized === "JPEG") end = walkJpeg(bytes).end;
  if (normalized === "GIF") end = walkGif(bytes).end;
  if (normalized === "WEBP") end = walkWebp(bytes).end;
  if (normalized === "BMP") end = getBmpLogicalEnd(bytes);
  if (normalized === "ZIP" || normalized === "ZIP empty" || normalized === "ZIP spanned") end = findZipEnd(bytes);
  if (normalized === "PDF") end = findPdfEnd(bytes);
  if (["HEIF", "HEIC", "AVIF"].includes(normalized)) end = inspectHeif(bytes, false).logicalEnd;
  if (normalized === "Ogg") {
    const ogg = inspectOgg(bytes, 0, true);
    if (ogg?.extent === "structural") end = ogg.size;
  }
  if (normalized === "FLAC") {
    const flac = inspectFlac(bytes);
    if (flac?.extent === "structural") end = flac.size;
  }
  if (normalized === "ISO BMFF / MP4") {
    const media = inspectIsoMedia(bytes);
    if (media?.extent === "structural") end = media.size;
  }
  return end;
}

function carvePayloadBytes(label: string, bytes: Uint8Array) {
  const end = payloadEnd(label, bytes);
  return end > 0 ? bytes.subarray(0, end) : bytes;
}

function collectHiddenPayloads(bytes: Uint8Array, container: ReturnType<typeof inspectImageContainerBytes>) {
  const payloads: ImageInfo["hiddenPayloads"] = [];
  const addPayload = (label: string, source: string, offset: number, payloadBytes: Uint8Array) => {
    if (!payloadBytes.length) return;
    if (payloads.some((item) => item.source === source && item.offset === offset && item.size === payloadBytes.length)) return;
    const meta = payloadMetaForSignature(label);
    payloads.push({
      label,
      source,
      offset,
      offsetBasis: "file",
      size: payloadBytes.length,
      extension: meta.extension,
      mime: meta.mime,
      preview: previewText(payloadBytes, 4096),
      bytes: payloadBytes
    });
  };
  const { trailer, logicalEnd, trailerHits, embeddedHits } = container;
  if (trailer.length && logicalEnd >= 0) {
    const candidates = trailerHits.flatMap(({ label, offset }) => {
      const end = payloadEnd(label, trailer.subarray(offset));
      return end > 0 ? [{ label, start: offset, end: offset + end }] : [];
    });
    const whole = candidates.find(({ start, end }) => start === 0 && end === trailer.length);
    addPayload(`Trailer ${whole?.label ?? "Binary"}`, "Container trailer", logicalEnd, trailer);
    for (const { label, start, end } of candidates) {
      if (start === 0 && end === trailer.length) continue;
      addPayload(label, "Embedded in trailer", logicalEnd + start, trailer.subarray(start, end));
    }
  }
  for (const hit of embeddedHits.slice(0, 12)) {
    const offset = hit.offset;
    if (offset <= 16) continue;
    addPayload(hit.label, "Embedded container bytes", offset, carvePayloadBytes(hit.label, bytes.subarray(offset)));
  }
  return payloads;
}

function collectPngChunkPayloads(bytes: Uint8Array, chunks: PngChunkInfo[]) {
  const payloads: ImageInfo["hiddenPayloads"] = [];
  for (const chunk of chunks) {
    if (pngCriticalChunks.has(chunk.type) || !chunk.length) continue;
    const suspicious = chunk.risk.length || chunk.privateUse || !knownPngChunks.has(chunk.type) || chunk.length > 4096 || chunk.entropy > 7.35;
    if (!suspicious) continue;
    const payloadBytes = bytes.subarray(chunk.dataOffset, chunk.dataOffset + chunk.length);
    const inferred = inferPayloadLabel(payloadBytes);
    const label = inferred === "Binary" ? `PNG chunk ${chunk.type}` : `PNG chunk ${chunk.type} / ${inferred}`;
    const carvedBytes = carvePayloadBytes(inferred, payloadBytes);
    const meta = payloadMetaForSignature(inferred);
    payloads.push({
      label,
      source: `PNG ancillary chunk ${chunk.type}`,
      offset: chunk.dataOffset,
      offsetBasis: "file",
      size: carvedBytes.length,
      extension: meta.extension,
      mime: meta.mime,
      preview: previewText(carvedBytes, 4096),
      bytes: carvedBytes
    });
  }
  return payloads.slice(0, 16);
}

function buildLsbByteStream(source: ImagePixelData, channelIndexes: number[], bitPlane: number, bitOrder: "msb" | "lsb", maxBytes = 262_144) {
  const byteLimit = Math.min(Math.floor(source.width * source.height * channelIndexes.length / 8), maxBytes);
  const bytes = new Uint8Array(byteLimit);
  let value = 0;
  let bitCount = 0;
  let byteIndex = 0;
  for (let pixel = 0; byteIndex < byteLimit; pixel += 1) {
    const base = pixel * 4;
    for (const channel of channelIndexes) {
      const bit = (source.data[base + channel] >> bitPlane) & 1;
      if (bitOrder === "msb") value = (value << 1) | bit;
      else value |= bit << (bitCount % 8);
      bitCount += 1;
      if (bitCount % 8 === 0) {
        bytes[byteIndex++] = value;
        value = 0;
        if (byteIndex === byteLimit) return bytes;
      }
    }
  }
  return bytes;
}

function collectLsbPayloadsFromImageData(source: ImagePixelData) {
  const payloads: ImageInfo["hiddenPayloads"] = [];
  const modes = [
    { label: "RGB", indexes: [0, 1, 2] },
    { label: "R", indexes: [0] },
    { label: "G", indexes: [1] },
    { label: "B", indexes: [2] },
    { label: "A", indexes: [3] }
  ];
  for (const mode of modes) {
    for (const bitPlane of [0, 1] as const) {
      for (const bitOrder of ["msb", "lsb"] as const) {
        const stream = buildLsbByteStream(source, mode.indexes, bitPlane, bitOrder);
        const hits = findEmbeddedFileSignatures(stream, 0);
        for (const hit of hits.slice(0, 3)) {
          if (hit.offset > 4096) continue;
          const label = `LSB ${mode.label} bit ${bitPlane} ${bitOrder.toUpperCase()} ${hit.label}`;
          const payloadOffset = hit.offset;
          const payloadBytes = carvePayloadBytes(hit.label, stream.slice(payloadOffset));
          if (payloads.some((item) => item.label === label && item.offset === payloadOffset)) continue;
          const meta = payloadMetaForSignature(hit.label);
          payloads.push({
            label,
            source: `LSB byte stream (${mode.label} bit ${bitPlane} ${bitOrder.toUpperCase()})`,
            offset: payloadOffset,
            offsetBasis: "lsb-stream",
            size: payloadBytes.length,
            extension: meta.extension,
            mime: meta.mime,
            preview: previewText(payloadBytes, 4096),
            bytes: payloadBytes
          });
        }
      }
    }
  }
  return payloads.slice(0, 12);
}

type FilePayloadDescriptor = Omit<ImageInfo["hiddenPayloads"][number], "bytes">;

function describeImagePayload(payload: Pick<FilePayloadDescriptor, "label" | "offset" | "offsetBasis">) {
  const offset = `0x${payload.offset.toString(16).toUpperCase()}`;
  return `${payload.label} @ ${payload.offsetBasis === "lsb-stream" ? "LSB stream" : "file"} ${offset}`;
}

function loadBrowserImage(src: string) {
  return new Promise<HTMLImageElement>((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = reject;
    img.src = src;
  });
}

function readUint16Le(bytes: Uint8Array, offset: number) {
  return bytes[offset] | (bytes[offset + 1] << 8);
}
const IMAGE_STRUCTURE_LIMIT = 512;
const GIF_FRAME_INDEX_LIMIT = 10_000;
const IMAGE_COMMENT_BYTES = 4096;

function readGifComment(bytes: Uint8Array, offset: number, end: number) {
  const buffer = new Uint8Array(Math.min(end - offset, IMAGE_COMMENT_BYTES));
  let size = 0;
  for (let cursor = offset; cursor < end;) {
    const length = bytes[cursor++];
    if (length === 0) break;
    const count = Math.min(length, buffer.length - size);
    buffer.set(bytes.subarray(cursor, cursor + count), size);
    size += count;
    if (count < length) return `${new TextDecoder().decode(buffer.subarray(0, size), { stream: true })}…`;
    cursor += length;
  }
  return new TextDecoder().decode(buffer.subarray(0, size));
}

function parseGifStructure(bytes: Uint8Array): { rows: Array<[string, string]>; findings: ImageFinding[]; gif: GifStructure } {
  const rows: Array<[string, string]> = [];
  const findings: ImageFinding[] = [];
  const version = readAscii(bytes, 0, 6);
  const screenWidth = readUint16Le(bytes, 6);
  const screenHeight = readUint16Le(bytes, 8);
  const globalColorTableSize = gifColorTableBytes(bytes[10]) / 3;
  const disposalNames = ["unspecified", "leave-in-place", "restore-background", "restore-previous", "4", "5", "6", "7"];
  const frames: GifFrame[] = [];
  const comments: string[] = [];
  const applicationExtensions: string[] = [];
  let loopCount: number | null = null;
  let pendingControl: { offset: number; disposal: number; transparentFlag: boolean; transparentIndex: number; delay: number } | null = null;
  let frameCount = 0;
  let durationCentiseconds = 0;
  let commentCount = 0;
  let extensionCount = 0;
  let minDelay = Infinity;
  let maxDelay = 0;
  let zeroDelayFrames = 0;
  let usedTransparency = false;
  const disposals = new Set<string>();
  const { end: logicalEnd } = walkGif(bytes, 0, (kind, offset, blocks, end) => {
    if (kind === "extension") {
      const label = bytes[offset + 1];
      if (label === 0xf9) {
        const packed = bytes[offset + 3];
        pendingControl = {
          offset,
          disposal: (packed >> 2) & 7,
          transparentFlag: Boolean(packed & 1),
          transparentIndex: bytes[offset + 6],
          delay: readUint16Le(bytes, offset + 4)
        };
      } else if (label === 0xfe && bytes[blocks] !== 0) {
        commentCount += 1;
        if (comments.length < IMAGE_STRUCTURE_LIMIT) comments.push(readGifComment(bytes, blocks, end));
      } else if (label === 0xff) {
        const appId = readAscii(bytes, blocks + 1, 11);
        extensionCount += 1;
        if (applicationExtensions.length < IMAGE_STRUCTURE_LIMIT) applicationExtensions.push(appId.trim());
        const appBlocks = blocks + 12;
        if (/NETSCAPE/i.test(appId) && appBlocks + 4 < end && bytes[appBlocks] === 3 && bytes[appBlocks + 1] === 1) {
          loopCount = readUint16Le(bytes, appBlocks + 2);
        }
      } else if (label === 0x01) {
        pendingControl = null; // A plain-text extension consumes the graphic control block.
      }
      return;
    }

    const delay = pendingControl?.delay ?? 0;
    const disposal = pendingControl ? disposalNames[pendingControl.disposal] : "n/a";
    if (frames.length < GIF_FRAME_INDEX_LIMIT) {
      frames.push({
        index: frameCount,
        offset,
        dataOffset: blocks - 1,
        endOffset: end,
        controlOffset: pendingControl?.offset ?? null,
        startCentiseconds: durationCentiseconds,
        left: readUint16Le(bytes, offset + 1),
        top: readUint16Le(bytes, offset + 3),
        width: readUint16Le(bytes, offset + 5),
        height: readUint16Le(bytes, offset + 7),
        disposalMethod: disposal,
        transparentFlag: pendingControl?.transparentFlag ?? false,
        transparentColorIndex: pendingControl?.transparentIndex ?? -1,
        delayCentiseconds: delay,
        localColorTable: gifColorTableBytes(bytes[offset + 9]) > 0
      });
    }
    frameCount += 1;
    durationCentiseconds += delay;
    minDelay = Math.min(minDelay, delay);
    maxDelay = Math.max(maxDelay, delay);
    if (delay === 0) zeroDelayFrames += 1;
    if (pendingControl?.transparentFlag) usedTransparency = true;
    disposals.add(disposal);
    pendingControl = null;
  });
  const trailingBytes = logicalEnd < 0 ? 0 : bytes.length - logicalEnd;
  const gif: GifStructure = {
    version, logicalEnd, screenWidth, screenHeight,
    globalColorTable: globalColorTableSize > 0, globalColorTableSize,
    backgroundIndex: bytes[11], pixelAspectRatio: bytes[12],
    loopCount, frameCount, durationCentiseconds, frames, commentCount, comments, applicationExtensions, trailingBytes
  };
  rows.push(["GIF version", version]);
  rows.push(["Logical screen", `${screenWidth} × ${screenHeight}`]);
  rows.push(["Global color table", globalColorTableSize ? `${globalColorTableSize} entries` : "absent"]);
  rows.push(["Frames", String(frameCount)]);
  rows.push(["Loop count", loopCount === null ? "not specified (play once)" : loopCount === 0 ? "infinite" : String(loopCount)]);
  rows.push(["Comment blocks", String(commentCount)]);
  if (frameCount) {
    rows.push(["Frame delays (cs)", `${minDelay}–${maxDelay} (${zeroDelayFrames} zero)`]);
    rows.push(["Disposal methods", [...disposals].join(", ")]);
    if (usedTransparency) rows.push(["Transparent index used", "yes"]);
  }
  if (commentCount) findings.push({ level: "info", title: "GIF comment extension", detail: `${commentCount} comment block(s); may carry annotation or hidden text.` });
  if (applicationExtensions.length) findings.push({ level: "info", title: "GIF application extension", detail: applicationExtensions.join(", ") });
  if (frameCount > frames.length || commentCount > comments.length || extensionCount > applicationExtensions.length) findings.push({
    level: "info", title: "GIF detail list limited",
    detail: `Indexed ${frames.length} of ${frameCount} frames, ${comments.length} of ${commentCount} comments, and ${applicationExtensions.length} of ${extensionCount} application extensions.`
  });
  if (trailingBytes) findings.push({ level: "warn", title: "Data after GIF trailer", detail: `${trailingBytes} byte(s) follow the 0x3B trailer; possible appended data.` });
  return { rows, findings, gif };
}

function buildFormatLayer(bytes: Uint8Array, format: string, pngChunks: PngChunkInfo[] = [], pngText?: PngTextEntry[]): ImageFormatLayer | null {
  if (format === "GIF") {
    const parsed = parseGifStructure(bytes);
    return { format: "GIF", rows: parsed.rows, findings: parsed.findings, gif: parsed.gif };
  }
  if (format === "JPEG") {
    const parsed = parseJpegStructure(bytes);
    return { format: "JPEG", rows: parsed.rows, findings: parsed.findings, jpeg: parsed.jpeg };
  }
  if (format === "WEBP") {
    const parsed = parseWebpStructure(bytes);
    return { format: "WEBP", rows: parsed.rows, findings: parsed.findings, webp: parsed.webp };
  }
  if (format === "BMP") {
    const parsed = parseBmpStructure(bytes);
    return { format: "BMP", rows: parsed.rows, findings: parsed.findings, bmp: parsed.bmp };
  }
  if (format === "TIFF") {
    const parsed = parseTiffStructure(bytes);
    return { format: "TIFF", rows: parsed.rows, findings: parsed.findings, tiff: parsed.tiff };
  }
  if (format === "HEIF/AVIF") {
    const parsed = parseHeifStructure(bytes);
    return { format: "HEIF/AVIF", rows: parsed.rows, findings: parsed.findings, heif: parsed.heif };
  }
  if (format === "PNG") {
    const badChunks = pngChunks.filter((chunk) => !chunk.ok);
    const riskChunks = pngChunks.filter((chunk) => chunk.risk.some(risk => risk !== "CRC mismatch"));
    const textEntries = pngText ?? pngChunks.map((chunk) => decodePngTextChunk(bytes, chunk)).filter(entry => entry !== null);
    const findings: ImageFinding[] = [];
    if (pngChunks[0]?.type !== "IHDR") findings.push({ level: "danger", title: "PNG IHDR is not first", detail: "Critical PNG chunk order is invalid; viewers may reject or recover differently." });
    if (!pngChunks.some((chunk) => chunk.type === "IEND")) findings.push({ level: "danger", title: "PNG IEND missing", detail: "The PNG logical end chunk was not parsed; the file may be truncated." });
    if (badChunks.length) findings.push({ level: "danger", title: "PNG CRC mismatch", detail: badChunks.map((chunk) => `${chunk.type}@${chunk.offset}`).join(", ") });
    if (riskChunks.length) findings.push({ level: riskChunks.some(chunk => pngChunkSeverity(chunk) === "danger") ? "danger" : "warn", title: riskChunks.some(chunk => pngChunkSeverity(chunk) === "danger") ? "Invalid PNG chunk structure" : "Risky / private PNG chunks", detail: riskChunks.map((chunk) => `${chunk.type}@${chunk.offset}`).join(", ") });
    if (textEntries.length) findings.push({ level: "info", title: "PNG text metadata", detail: textEntries.map((entry) =>
      `${entry.keyword}: ${entry.decodeError ? "Text could not be decoded" : entry.text.slice(0, 80)}`).join(" / ") });
    const rows: Array<[string, string]> = [
      ["PNG chunks", String(pngChunks.length)],
      ["Critical chunks", pngChunks.filter((chunk) => pngCriticalChunks.has(chunk.type)).map((chunk) => chunk.type).join(", ") || "--"],
      ["CRC errors", String(badChunks.length)],
      ["Text chunks", String(textEntries.length)],
      ["Risk / private", String(riskChunks.length)]
    ];
    return { format: "PNG", rows, findings };
  }
  return null;
}

function scoreImageNoise(source: ImagePixelData) {
  if (source.width < 3 || source.height < 3) {
    return { rows: [["Local noise anomaly", "not available; image too small"]] as Array<[string, string]>, findings: [] as Array<{ level: string; title: string; detail: string }> };
  }
  let total = 0;
  let strong = 0;
  let checked = 0;
  const luminanceAt = (pixel: number) => {
    const base = pixel * 4;
    return source.data[base] * 0.299 + source.data[base + 1] * 0.587 + source.data[base + 2] * 0.114;
  };
  for (let y = 1; y < source.height - 1; y += 1) {
    for (let x = 1; x < source.width - 1; x += 1) {
      const pixel = y * source.width + x;
      const center = luminanceAt(pixel);
      const neighborAverage = (
        luminanceAt(pixel - 1) +
        luminanceAt(pixel + 1) +
        luminanceAt(pixel - source.width) +
        luminanceAt(pixel + source.width)
      ) / 4;
      const delta = Math.abs(center - neighborAverage);
      total += delta;
      if (delta > 52) strong += 1;
      checked += 1;
    }
  }
  const mean = checked ? total / checked : 0;
  const strongRatio = checked ? strong / checked : 0;
  const rows: Array<[string, string]> = [
    ["Local noise mean", mean.toFixed(2)],
    ["Strong local noise pixels", `${(strongRatio * 100).toFixed(2)}%`]
  ];
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  if (strongRatio > 0.18 && mean > 26) {
    findings.push({
      level: "warn",
      title: "High local noise anomaly",
      detail: `${(strongRatio * 100).toFixed(2)}% of interior pixels differ strongly from their immediate neighborhood; inspect the noise map for pasted blocks, hidden masks, or generated noise.`
    });
  }
  return { rows, findings };
}

function yieldToBrowser() {
  return new Promise<void>((resolve) => setTimeout(resolve, 0));
}

function canvasToPngUrl(canvas: HTMLCanvasElement) {
  return new Promise<string>((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (!blob) {
        try {
          resolve(canvas.toDataURL("image/png"));
        } catch (caught) {
          reject(caught);
        }
        return;
      }
      const url = URL.createObjectURL(blob);
      imageObjectUrls.add(url);
      resolve(url);
    }, "image/png");
  });
}

function revokeGeneratedImageUrl(url: string) {
  if (!url.startsWith("blob:")) return;
  URL.revokeObjectURL(url);
  imageObjectUrls.delete(url);
}

function revokeImagePreviewUrl(url: string) {
  revokeGeneratedImageUrl(url);
}

function revokeImagePreviewUrls(channels: ImageInfo["channelDataUrls"]) {
  [
    channels.red,
    channels.green,
    channels.blue,
    channels.alpha,
    channels.lsb,
    channels.lsbRed,
    channels.lsbGreen,
    channels.lsbBlue,
    channels.lowBitHeatmap,
    channels.noiseMap,
    ...channels.bitPlanes.map((plane) => plane.src)
  ].forEach(revokeGeneratedImageUrl);
}

async function createChannelPreviews(image: HTMLImageElement, shouldCancel: () => boolean = () => false) {
  const generatedUrls: string[] = [];
  const cancel = () => {
    generatedUrls.forEach(revokeGeneratedImageUrl);
    return null;
  };
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("2d", { willReadFrequently: true });
  if (!context) throw new Error("Canvas is not available");

  const pixelScope = topLeftPixelScope(image, 220_000, 8192);
  canvas.width = pixelScope.width;
  canvas.height = pixelScope.height;
  context.drawImage(image, 0, 0);
  const source = context.getImageData(0, 0, canvas.width, canvas.height);
  await yieldToBrowser();
  if (shouldCancel()) return cancel();

  const makeChannel = async (channel: "red" | "green" | "blue" | "alpha" | "lsb" | "lsbRed" | "lsbGreen" | "lsbBlue" | "lowBitHeatmap" | "noiseMap") => {
    const output = context.createImageData(source.width, source.height);
    const luminanceAt = (pixel: number) => {
      const base = pixel * 4;
      return source.data[base] * 0.299 + source.data[base + 1] * 0.587 + source.data[base + 2] * 0.114;
    };
    for (let index = 0; index < source.data.length; index += 4) {
      const red = source.data[index];
      const green = source.data[index + 1];
      const blue = source.data[index + 2];
      const alpha = source.data[index + 3];
      const pixel = index / 4;
      const x = pixel % source.width;
      const y = Math.floor(pixel / source.width);
      let value = 0;
      if (channel === "red") value = red;
      if (channel === "green") value = green;
      if (channel === "blue") value = blue;
      if (channel === "alpha") value = alpha;
      if (channel === "lsb") value = ((red & 1) | ((green & 1) << 1) | ((blue & 1) << 2)) * 36;
      if (channel === "lsbRed") value = (red & 1) ? 255 : 0;
      if (channel === "lsbGreen") value = (green & 1) ? 255 : 0;
      if (channel === "lsbBlue") value = (blue & 1) ? 255 : 0;
      if (channel === "lowBitHeatmap") {
        output.data[index] = (red & 3) * 85;
        output.data[index + 1] = (green & 3) * 85;
        output.data[index + 2] = (blue & 3) * 85;
      } else if (channel === "noiseMap") {
        const hasNeighbors = x > 0 && x < source.width - 1 && y > 0 && y < source.height - 1;
        const neighborAverage = hasNeighbors
          ? (luminanceAt(pixel - 1) + luminanceAt(pixel + 1) + luminanceAt(pixel - source.width) + luminanceAt(pixel + source.width)) / 4
          : luminanceAt(pixel);
        const delta = Math.min(255, Math.abs(luminanceAt(pixel) - neighborAverage) * 4);
        output.data[index] = delta;
        output.data[index + 1] = delta > 96 ? Math.min(255, delta + 50) : delta;
        output.data[index + 2] = delta > 96 ? 30 : delta;
      } else {
        output.data[index] = value;
        output.data[index + 1] = value;
        output.data[index + 2] = value;
      }
      output.data[index + 3] = 255;
    }
    context.putImageData(output, 0, 0);
    try {
      const url = await canvasToPngUrl(canvas);
      generatedUrls.push(url);
      return url;
    } catch (caught) {
      generatedUrls.forEach(revokeGeneratedImageUrl);
      throw caught;
    }
  };

  const makeBitPlane = async (channelIndex: 0 | 1 | 2 | 3, bit: number) => {
    const output = context.createImageData(source.width, source.height);
    for (let index = 0; index < source.data.length; index += 4) {
      const value = ((source.data[index + channelIndex] >> bit) & 1) ? 255 : 0;
      output.data[index] = value;
      output.data[index + 1] = value;
      output.data[index + 2] = value;
      output.data[index + 3] = 255;
    }
    context.putImageData(output, 0, 0);
    try {
      const url = await canvasToPngUrl(canvas);
      generatedUrls.push(url);
      return url;
    } catch (caught) {
      generatedUrls.forEach(revokeGeneratedImageUrl);
      throw caught;
    }
  };

  const channels: ImageInfo["channelDataUrls"] = {
    red: "",
    green: "",
    blue: "",
    alpha: "",
    lsb: "",
    lsbRed: "",
    lsbGreen: "",
    lsbBlue: "",
    lowBitHeatmap: "",
    noiseMap: "",
    bitPlanes: []
  };
  const channelNames: Array<"red" | "green" | "blue" | "alpha" | "lsb" | "lsbRed" | "lsbGreen" | "lsbBlue" | "lowBitHeatmap" | "noiseMap"> = [
    "red", "green", "blue", "alpha", "lsb", "lsbRed", "lsbGreen", "lsbBlue", "lowBitHeatmap", "noiseMap"
  ];
  for (const channel of channelNames) {
    await yieldToBrowser();
    if (shouldCancel()) return cancel();
    const src = await makeChannel(channel);
    if (shouldCancel()) {
      return cancel();
    }
    channels[channel] = src;
  }
  const bitPlanes: Array<[string, 0 | 1 | 2 | 3, number]> = [
    ["R bit 0", 0, 0], ["G bit 0", 1, 0], ["B bit 0", 2, 0], ["A bit 0", 3, 0],
    ["R bit 1", 0, 1], ["G bit 1", 1, 1], ["B bit 1", 2, 1], ["A bit 1", 3, 1]
  ];
  for (const [label, channelIndex, bit] of bitPlanes) {
    await yieldToBrowser();
    if (shouldCancel()) return cancel();
    const src = await makeBitPlane(channelIndex, bit);
    if (shouldCancel()) {
      return cancel();
    }
    channels.bitPlanes.push({ label, src });
  }
  return { channels, pixelScope };
}

function buildAutoRevealPreviews(channels: ImageInfo["channelDataUrls"], hasAlphaSignal: boolean) {
  const previews = [
    {
      label: "Noise anomaly map",
      src: channels.noiseMap,
      detail: "局部噪声异常图。亮色块、规则边界或文字轮廓可能对应拼接、擦写、局部隐写或异常压缩区域。"
    },
    {
      label: "Low-bit heatmap",
      src: channels.lowBitHeatmap,
      detail: "RGB 低 2 位热力图。规则色块、文字轮廓或明显块状图案通常需要进一步检查。"
    },
    {
      label: "RGB LSB",
      src: channels.lsb,
      detail: "RGB 最低有效位组合图。出现清晰文字、形状或大块规律纹理时，优先怀疑 LSB 隐写。"
    },
    {
      label: "Red LSB",
      src: channels.lsbRed,
      detail: "红色通道最低位。单通道隐藏内容常会在这里形成高对比黑白图。"
    },
    {
      label: "Green LSB",
      src: channels.lsbGreen,
      detail: "绿色通道最低位。用于和 R/B 通道交叉比对，排除自然噪声。"
    },
    {
      label: "Blue LSB",
      src: channels.lsbBlue,
      detail: "蓝色通道最低位。很多简单隐写工具会优先使用 B 通道。"
    }
  ];
  if (hasAlphaSignal) {
    previews.unshift({
      label: "Alpha",
      src: channels.alpha,
      detail: "透明通道可视化。非透明区域异常、文字轮廓或规则图案可能表示隐藏信息。"
    });
  }
  channels.bitPlanes.forEach((plane) => {
    previews.push({
      label: plane.label,
      src: plane.src,
      detail: "自动位平面可视化。若能看到文字、二维码轮廓、规则图案或边界，优先按隐写线索处理。"
    });
  });
  return previews;
}

function scoreImageBitPlanes(source: ImagePixelData) {
  const rows: Array<[string, string]> = [];
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  const channels = [
    { label: "R", index: 0 },
    { label: "G", index: 1 },
    { label: "B", index: 2 },
    { label: "A", index: 3 }
  ];
  const pixels = source.width * source.height;
  for (const channel of channels) {
    for (const bitPlane of [0, 1, 2, 3]) {
      let ones = 0;
      let horizontalTransitions = 0;
      let compared = 0;
      for (let y = 0; y < source.height; y += 1) {
        let previous = -1;
        for (let x = 0; x < source.width; x += 1) {
          const pixel = y * source.width + x;
          const bit = (source.data[pixel * 4 + channel.index] >> bitPlane) & 1;
          ones += bit;
          if (previous >= 0) {
            horizontalTransitions += previous === bit ? 0 : 1;
            compared += 1;
          }
          previous = bit;
        }
      }
      const oneRatio = pixels ? ones / pixels : 0;
      const transitionRatio = compared ? horizontalTransitions / compared : 0;
      const label = `${channel.label} bit ${bitPlane}`;
      rows.push([label, `ones ${(oneRatio * 100).toFixed(2)}% / transitions ${(transitionRatio * 100).toFixed(2)}%`]);
      const normalOpaqueAlpha = channel.label === "A" && oneRatio === 1 && transitionRatio === 0;
      if (!normalOpaqueAlpha && bitPlane <= 1 && (oneRatio < 0.30 || oneRatio > 0.70 || transitionRatio < 0.18 || transitionRatio > 0.82)) {
        findings.push({
          level: "info",
          title: `${label} distribution note`,
          detail: `ones ${(oneRatio * 100).toFixed(2)}%, horizontal transitions ${(transitionRatio * 100).toFixed(2)}%. Inspect the bit-plane preview only when it shows readable text, QR outlines, or regular shapes.`
        });
      }
    }
  }
  return { rows, findings };
}

function inspectImageContainerBytes(bytes: Uint8Array, fileType: string, exif: ImageMetadata) {
  const format = detectImageFormat(bytes, fileType);
  const pictureLayer = format === "GIF" || format === "JPEG" || format === "WEBP" || format === "BMP" || format === "HEIF/AVIF" ? buildFormatLayer(bytes, format) : null;
  const logicalEnd = pictureLayer?.format === "GIF"
    ? pictureLayer.gif.logicalEnd
    : pictureLayer?.format === "JPEG" ? pictureLayer.jpeg.logicalEnd
      : pictureLayer?.format === "WEBP" ? pictureLayer.webp.logicalEnd
        : pictureLayer?.format === "BMP" ? pictureLayer.bmp.logicalEnd
          : pictureLayer?.format === "HEIF/AVIF" ? pictureLayer.heif.logicalEnd : getImageLogicalEnd(bytes, format);
  const trailer = logicalEnd >= 0 && logicalEnd < bytes.length ? bytes.slice(logicalEnd) : new Uint8Array();
  const rows: Array<[string, string]> = [
    ["Detected format", format],
    ["Header", hexPreview(bytes, 16)],
    ["File entropy", `${shannonEntropy(bytes).toFixed(4)} / 8`],
    ["Logical end", logicalEnd >= 0 ? String(logicalEnd) : "--"],
    ["Trailing bytes", logicalEnd >= 0 ? formatBytes(trailer.length) : "--"]
  ];
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  if (["PNG", "JPEG", "GIF"].includes(format) && logicalEnd < 0) {
    findings.push({
      level: "warn",
      title: "Image end marker not found",
      detail: `${format} logical end marker could not be located. The file may be truncated or structurally damaged.`
    });
  }
  const embeddedHits = format === "UNKNOWN" || logicalEnd < 0 ? findEmbeddedFileSignatures(bytes) : [];
  if (embeddedHits.length) {
    rows.push(["Embedded signatures", embeddedHits.map((hit) => `${hit.label}@${hit.offset}`).join(", ")]);
    findings.push({ level: "warn", title: "Embedded file signature", detail: embeddedHits.map((hit) => `${hit.label} at offset ${hit.offset}`).join(", ") });
  }
  let pngChunks: ImageInfo["pngChunks"] = [];
  let pngTextEntries: PngTextEntry[] = [];
  if (format === "PNG") {
    try {
      const parsed = parsePngFile(bytes);
      pngChunks = parsed.chunks;
      pngTextEntries = parsed.chunks.map((chunk) => decodePngTextChunk(bytes, chunk)).filter(entry => entry !== null);
    } catch (error) {
      findings.push({ level: "warn", title: "PNG structure parse failed", detail: error instanceof Error ? error.message : String(error) });
    }
  }
  // Per-format structural detail (PNG / GIF / JPEG / WEBP / BMP / TIFF /
  // HEIF-AVIF) is surfaced through the dedicated format layer produced by
  // buildFormatLayer() and rendered on the Structure page, so it is intentionally
  // NOT duplicated into the generic container `rows`/`findings` below.
  const trailerHits = trailer.length ? findEmbeddedFileSignatures(trailer, 0) : [];
  if (trailer.length) {
    rows.push(["Trailer entropy", `${shannonEntropy(trailer).toFixed(4)} / 8`]);
    rows.push(["Trailer signatures", trailerHits.length ? trailerHits.map((hit) => `${hit.label}@${hit.offset}`).join(", ") : "--"]);
    findings.push({
      level: "warn",
      title: "Trailing data after image end",
      detail: `${formatBytes(trailer.length)} after ${format} logical end; this is a common place for appended payload candidates.${trailerHits.length ? ` Signature: ${trailerHits.map((hit) => hit.label).join(", ")}` : ""}`
    });
  }
  const metadataFields = imageMetadataFieldCount(exif);
  if (metadataFields > 20) findings.push({ level: "info", title: "Large metadata surface", detail: `${metadataFields} metadata fields were parsed.` });
  const formatLayer = pictureLayer ?? buildFormatLayer(bytes, format, pngChunks, pngTextEntries);
  return { format, logicalEnd, trailer, rows, findings, embeddedHits, trailerHits, pngChunks, pngTextEntries, formatLayer };
}

type HiddenFileContext = Pick<ReturnType<typeof inspectImageContainerBytes>, "rows" | "findings" | "embeddedHits" | "pngChunks" | "pngTextEntries"> & {
  trailerLength: number;
  hiddenPayloads: FilePayloadDescriptor[];
  metadataFields: number;
};

function hiddenFileContext(container: ReturnType<typeof inspectImageContainerBytes>, hiddenPayloads: FilePayloadDescriptor[], exif: ImageMetadata): HiddenFileContext {
  const { rows, findings, embeddedHits, pngChunks, pngTextEntries } = container;
  return { rows, findings, embeddedHits, pngChunks, pngTextEntries, trailerLength: container.trailer.length, hiddenPayloads, metadataFields: imageMetadataFieldCount(exif) };
}

function summarizeHiddenWithoutPixels(container: HiddenFileContext, attempts: number) {
  const { hiddenPayloads } = container;
  const findings = [
    {
      level: "warn",
      title: "Pixel decode failed",
      detail: `The browser could not decode the image pixels after ${attempts} attempt(s). Container-level evidence is still available; original pixels cannot be reliably reconstructed in-browser.`
    },
    ...container.findings
  ];
  if (hiddenPayloads.length) {
    findings.push({
      level: "warn",
      title: "Extractable payload candidate",
      detail: hiddenPayloads.map((payload) => `${describeImagePayload(payload)} (${formatBytes(payload.size)})`).join(", ")
    });
  }
  const hiddenRows: Array<[string, string]> = [
    ["Trailing payload", container.trailerLength ? `${formatBytes(container.trailerLength)} after logical end` : "not detected"],
    ["Extractable payloads", hiddenPayloads.length ? hiddenPayloads.map(describeImagePayload).join(", ") : "not detected"],
    ["LSB binary payloads", "not available; pixel decode failed"],
    ["PNG extra chunks", container.pngChunks.filter((chunk) => !pngCriticalChunks.has(chunk.type) && chunk.risk.length).map((chunk) => `${chunk.type}@${chunk.offset}`).join(", ") || "not detected"],
    ["Embedded file signatures", container.embeddedHits.length ? container.embeddedHits.map((hit) => `${hit.label}@${hit.offset}`).join(", ") : "not detected"],
    ["Readable LSB candidates", "not available; pixel decode failed"],
    ["PNG text metadata", container.pngTextEntries.length ? container.pngTextEntries.map((entry) => `${entry.keyword}@${entry.offset}`).join(", ") : "not detected"],
    ["Alpha anomaly", "not available; pixel decode failed"],
    ["Metadata fields", String(container.metadataFields)]
  ];
  return { findings, hiddenRows };
}

function analyzeUndecodedImageBytes(bytes: Uint8Array, fileType: string, exif: ImageMetadata, recoveryRows: Array<[string, string]>) {
  const container = inspectImageContainerBytes(bytes, fileType, exif);
  const hiddenPayloads = [
    ...collectHiddenPayloads(bytes, container),
    ...collectPngChunkPayloads(bytes, container.pngChunks)
  ];
  return {
    rows: container.rows,
    ...summarizeHiddenWithoutPixels(hiddenFileContext(container, hiddenPayloads, exif), recoveryRows.length),
    stegoRows: [["Pixel-level LSB analysis", "not available; image pixels could not be decoded"]] as Array<[string, string]>,
    trailerBytes: container.trailer,
    trailerPreview: container.trailer.length ? hexPreview(container.trailer, 256) : "",
    trailerText: container.trailer.length ? previewText(container.trailer, 4096) : "",
    lsbText: "",
    lsbCandidates: [],
    hiddenPayloads,
    pngTextEntries: container.pngTextEntries,
    pngChunks: container.pngChunks,
    formatLayer: container.formatLayer
  };
}

function analyzeImageBasics(bytes: Uint8Array, fileType: string, exif: ImageMetadata) {
  const container = inspectImageContainerBytes(bytes, fileType, exif);
  const tiffFile = container.formatLayer?.format === "TIFF"
    ? hiddenFileContext(container, collectHiddenPayloads(bytes, container).map(({ bytes: _view, ...payload }) => payload), exif)
    : undefined;
  return {
    rows: container.rows,
    findings: container.findings,
    hiddenRows: [],
    stegoRows: [],
    trailerBytes: container.trailer,
    trailerPreview: container.trailer.length ? hexPreview(container.trailer, 256) : "",
    trailerText: container.trailer.length ? previewText(container.trailer, 4096) : "",
    lsbText: "",
    lsbCandidates: [],
    hiddenPayloads: [],
    pngTextEntries: container.pngTextEntries,
    pngChunks: container.pngChunks,
    formatLayer: container.formatLayer,
    tiffHidden: tiffFile ? { file: tiffFile, noPixels: summarizeHiddenWithoutPixels(tiffFile, 1) } : undefined
  };
}

function createImageAnalysisPixels(image: HTMLImageElement): ImagePixelData {
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("2d", { willReadFrequently: true });
  if (!context) throw new Error("Canvas is not available");
  const { width, height } = topLeftPixelScope(image, 1_000_000);
  const tileSize = 8192;
  try {
    if (width <= tileSize && height <= tileSize) {
      canvas.width = width;
      canvas.height = height;
      context.drawImage(image, 0, 0);
      return context.getImageData(0, 0, width, height);
    }
    // Read in native tiles for unusually wide or tall images. Joining whole
    // rows preserves the byte order expected by the LSB stream.
    const data = new Uint8ClampedArray(width * height * 4);
    for (let y = 0; y < height; y += tileSize) {
      for (let x = 0; x < width; x += tileSize) {
        const tileWidth = Math.min(tileSize, width - x);
        const tileHeight = Math.min(tileSize, height - y);
        canvas.width = tileWidth;
        canvas.height = tileHeight;
        context.drawImage(image, x, y, tileWidth, tileHeight, 0, 0, tileWidth, tileHeight);
        const tile = context.getImageData(0, 0, tileWidth, tileHeight).data;
        const rowBytes = tileWidth * 4;
        for (let row = 0; row < tileHeight; row += 1) {
          data.set(tile.subarray(row * rowBytes, (row + 1) * rowBytes), ((y + row) * width + x) * 4);
        }
      }
    }
    return { data, width, height };
  } finally {
    canvas.width = 1;
    canvas.height = 1;
  }
}

function analyzeHiddenPixels(file: HiddenFileContext, imageData: ImagePixelData) {
  const { pngTextEntries, pngChunks, embeddedHits } = file;
  const rows = [...file.rows];
  const findings = [...file.findings];
  let alphaTransparent = 0;
  let alphaNon255 = 0;
  let redOnes = 0;
  let greenOnes = 0;
  let blueOnes = 0;
  const pixels = imageData.width * imageData.height;
  for (let index = 0; index < imageData.data.length; index += 4) {
    if (imageData.data[index + 3] === 0) alphaTransparent += 1;
    if (imageData.data[index + 3] !== 255) alphaNon255 += 1;
    redOnes += imageData.data[index] & 1;
    greenOnes += imageData.data[index + 1] & 1;
    blueOnes += imageData.data[index + 2] & 1;
  }
  rows.push(["Alpha pixels != 255", String(alphaNon255)]);
  rows.push(["Red LSB one ratio", `${(redOnes / pixels * 100).toFixed(2)}%`]);
  rows.push(["Green LSB one ratio", `${(greenOnes / pixels * 100).toFixed(2)}%`]);
  rows.push(["Blue LSB one ratio", `${(blueOnes / pixels * 100).toFixed(2)}%`]);
  const lsbRatios = [
    ["Red", redOnes / pixels],
    ["Green", greenOnes / pixels],
    ["Blue", blueOnes / pixels]
  ] as Array<[string, number]>;
  const unusualRatios = lsbRatios.filter(([, ratio]) => ratio < 0.38 || ratio > 0.62);
  if (unusualRatios.length) {
    findings.push({
      level: "info",
      title: "Low-bit distribution note",
      detail: `${unusualRatios.map(([channel, ratio]) => `${channel} ${(ratio * 100).toFixed(2)}% ones`).join(", ")}. This is a local distribution note, not a standalone hidden-data finding.`
    });
  }
  if (alphaTransparent > 0 || alphaNon255 > pixels * 0.02) findings.push({ level: "info", title: "Alpha channel carries data", detail: `${alphaNon255} pixels have non-opaque alpha; inspect alpha preview.` });
  const lsbCandidates = extractLsbCandidatesFromImageData(imageData);
  const lsbText = lsbCandidates[0]?.text ?? "";
  rows.push(["Readable LSB candidates", String(lsbCandidates.length)]);
  const bitPlaneScore = scoreImageBitPlanes(imageData);
  findings.push(...bitPlaneScore.findings.slice(0, 6));
  const noiseScore = scoreImageNoise(imageData);
  findings.push(...noiseScore.findings);
  if (lsbCandidates.some((candidate) => /https?:\/\/|flag\{|ctf|password|secret|key=|PK\x03\x04|MZ|%PDF/i.test(candidate.text))) {
    findings.push({ level: "warn", title: "Readable LSB candidate", detail: `${lsbCandidates[0].mode}: ${lsbCandidates[0].text.slice(0, 160)}` });
  } else if (lsbCandidates.length) {
    findings.push({ level: "warn", title: "Printable LSB text candidate", detail: `${lsbCandidates[0].mode}: ${lsbCandidates[0].text.slice(0, 160)}` });
  }
  if (!findings.length) findings.push({ level: "info", title: "No obvious hidden-data marker", detail: "No trailer, CRC error, readable LSB text, or major alpha anomaly was detected by quick checks." });
  const lsbPayloads = collectLsbPayloadsFromImageData(imageData);
  const hiddenPayloads = [...file.hiddenPayloads, ...lsbPayloads];
  if (hiddenPayloads.length) {
    const cleanIndex = findings.findIndex((finding) => finding.title === "No obvious hidden-data marker");
    if (cleanIndex >= 0) findings.splice(cleanIndex, 1);
    findings.push({
      level: "warn",
      title: "Extractable payload candidate",
      detail: hiddenPayloads.map((payload) => `${describeImagePayload(payload)} (${formatBytes(payload.size)})`).join(", ")
    });
  }
  const hiddenRows: Array<[string, string]> = [
    ["Trailing payload", file.trailerLength ? `${formatBytes(file.trailerLength)} after logical end` : "not detected"],
    ["Extractable payloads", hiddenPayloads.length ? hiddenPayloads.map(describeImagePayload).join(", ") : "not detected"],
    ["LSB binary payloads", lsbPayloads.length ? lsbPayloads.map(describeImagePayload).join(", ") : "not detected"],
    ["PNG extra chunks", pngChunks.filter((chunk) => !pngCriticalChunks.has(chunk.type) && chunk.risk.length).map((chunk) => `${chunk.type}@${chunk.offset}`).join(", ") || "not detected"],
    ["Embedded file signatures", embeddedHits.length ? embeddedHits.map((hit) => `${hit.label}@${hit.offset}`).join(", ") : "not detected"],
    ["Readable LSB candidates", lsbCandidates.length ? lsbCandidates.map((candidate) => candidate.mode).join(", ") : "not detected"],
    ["PNG text metadata", pngTextEntries.length ? pngTextEntries.map((entry) => `${entry.keyword}@${entry.offset}`).join(", ") : "not detected"],
    ["Alpha anomaly", alphaNon255 ? `${alphaNon255} non-opaque pixels` : "not detected"],
    ["Metadata fields", String(file.metadataFields)]
  ];

  return {
    rows,
    findings,
    hiddenRows,
    stegoRows: [...bitPlaneScore.rows, ...noiseScore.rows],
    lsbText,
    lsbCandidates,
    lsbPayloads
  };
}

export function analyzeTiffHiddenPixels(file: HiddenFileContext, imageData: ImagePixelData) {
  const { findings, hiddenRows, lsbCandidates, lsbPayloads } = analyzeHiddenPixels(file, imageData);
  return { findings, hiddenRows, lsbCandidates, hiddenPayloads: lsbPayloads };
}

function analyzeImagePixels(bytes: Uint8Array, fileType: string, imageData: ImagePixelData, exif: ImageMetadata) {
  const container = inspectImageContainerBytes(bytes, fileType, exif);
  const { trailer, pngTextEntries, pngChunks, formatLayer } = container;
  const filePayloads = [...collectHiddenPayloads(bytes, container), ...collectPngChunkPayloads(bytes, pngChunks)];
  const { lsbPayloads, ...pixels } = analyzeHiddenPixels(hiddenFileContext(container, filePayloads, exif), imageData);
  return {
    ...pixels,
    trailerBytes: trailer,
    trailerPreview: trailer.length ? hexPreview(trailer, 256) : "",
    trailerText: trailer.length ? previewText(trailer, 4096) : "",
    hiddenPayloads: [...filePayloads, ...lsbPayloads],
    pngTextEntries,
    pngChunks,
    formatLayer
  };
}

function analyzeImageBytes(bytes: Uint8Array, fileType: string, image: HTMLImageElement, exif: ImageMetadata) {
  return analyzeImagePixels(bytes, fileType, createImageAnalysisPixels(image), exif);
}

const pngUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodePngTextChunk(bytes: Uint8Array, chunk: PngChunkInfo): PngTextEntry | null {
  const type = chunk.type;
  if (type !== "tEXt" && type !== "zTXt" && type !== "iTXt") return null;
  const data = bytes.subarray(chunk.dataOffset, chunk.dataOffset + chunk.length);
  const separator = data.indexOf(0);
  const validKeyword = separator >= 1 && separator <= 79;
  const entry: PngTextEntry = {
    chunk: type, offset: chunk.offset, keyword: validKeyword ? strFromU8(data.subarray(0, separator), true) : "--", text: "",
    compressed: type === "zTXt" || (validKeyword && type === "iTXt" && data[separator + 1] === 1)
  };
  if (!validKeyword) return { ...entry, decodeError: "header" };
  const afterKeyword = separator + 1;
  try {
    if (type === "tEXt") return { ...entry, text: strFromU8(data.subarray(afterKeyword), true) };
    if (type === "zTXt") {
      if (afterKeyword >= data.length) return { ...entry, decodeError: "header" };
      if (data[afterKeyword] !== 0) return { ...entry, decodeError: "compression" };
      return { ...entry, text: strFromU8(unzlibSync(data.subarray(afterKeyword + 1)), true) };
    }

    const compressionFlag = data[afterKeyword];
    const languageStart = afterKeyword + 2;
    const languageEnd = data.indexOf(0, languageStart);
    const translatedEnd = languageEnd < 0 ? -1 : data.indexOf(0, languageEnd + 1);
    if (translatedEnd < 0 || (compressionFlag !== 0 && compressionFlag !== 1)) return { ...entry, decodeError: "header" };
    if (entry.compressed && data[afterKeyword + 1] !== 0) return { ...entry, decodeError: "compression" };
    const content = data.subarray(translatedEnd + 1);
    return {
      ...entry,
      languageTag: strFromU8(data.subarray(languageStart, languageEnd), true),
      translatedKeyword: pngUtf8Decoder.decode(data.subarray(languageEnd + 1, translatedEnd)),
      text: pngUtf8Decoder.decode(entry.compressed ? unzlibSync(content) : content)
    };
  } catch {
    return { ...entry, decodeError: "data" };
  }
}

export { analyzeImageBasics, analyzeImageBytes, analyzeImagePixels, analyzeUndecodedImageBytes, buildAutoRevealPreviews, buildImageRepairCandidates, bytesToDataUrl, buildFormatLayer, parseGifStructure, parseJpegStructure, parseWebpStructure, parseBmpStructure, parseTiffStructure, parseHeifStructure, carvePayloadBytes, createChannelPreviews, createImageAnalysisPixels, detectImageFormat, emptyImageChannels, getImageLogicalEnd, guessImageDimensions, imageExtensionForMime, imageMimeForFormat, imagePlaceholderDataUrl, loadBrowserImage, payloadMetaForSignature, revokeImageObjectUrls, revokeImagePreviewUrl, revokeImagePreviewUrls, tryRebuildPngContainer, decodePngTextChunk };
