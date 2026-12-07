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

import type { BmpStructure, ImageFinding } from "../../models";

const headerNames: Record<number, string> = {
  12: "BITMAPCOREHEADER",
  16: "OS/2 BITMAPINFOHEADER2 (short)",
  40: "BITMAPINFOHEADER",
  52: "BITMAPV2INFOHEADER",
  56: "BITMAPV3INFOHEADER",
  64: "OS/2 BITMAPINFOHEADER2",
  108: "BITMAPV4HEADER",
  124: "BITMAPV5HEADER"
};

const compressionNames: Record<number, string> = {
  0: "BI_RGB (none)", 1: "BI_RLE8", 2: "BI_RLE4", 3: "BI_BITFIELDS",
  4: "BI_JPEG", 5: "BI_PNG", 6: "BI_ALPHABITFIELDS"
};

function readBmpHeader(bytes: Uint8Array, offset = 0) {
  if (bytes.length - offset < 18 || bytes[offset] !== 0x42 || bytes[offset + 1] !== 0x4d) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, bytes.length - offset);
  const headerSize = view.getUint32(14, true);
  const headerEnd = 14 + headerSize;
  const declaredEnd = view.getUint32(2, true);
  const pixelOffset = view.getUint32(10, true);
  const dibHeaderType = headerNames[headerSize];
  if (!dibHeaderType || headerEnd > view.byteLength) return null;

  const core = headerSize === 12;
  const os2 = headerSize === 16 || headerSize === 64;
  const width = core ? view.getUint16(18, true) : os2 ? view.getUint32(18, true) : view.getInt32(18, true);
  const signedHeight = core ? view.getUint16(20, true) : os2 ? view.getUint32(22, true) : view.getInt32(22, true);
  const planes = view.getUint16(core ? 22 : 26, true);
  const bpp = view.getUint16(core ? 24 : 28, true);
  const compression = headerSize >= 40 ? view.getUint32(30, true) : 0;
  const imageSize = headerSize >= 40 ? view.getUint32(34, true) : 0;
  const colorsUsed = headerSize >= 40 ? view.getUint32(46, true) : 0;
  const importantColors = headerSize >= 40 ? view.getUint32(50, true) : 0;
  const topDown = signedHeight < 0;
  const bitfields = !os2 && (compression === 3 || compression === 6);
  const maskCount = bitfields ? compression === 6 ? 4 : 3 : 0;
  const externalMaskBytes = headerSize === 40 ? maskCount * 4 : 0;
  const masksEnd = headerEnd + externalMaskBytes;
  const maskLimit = Math.min(view.byteLength, declaredEnd, pixelOffset, masksEnd);
  const colorMasks = maskCount && maskLimit >= 54 + maskCount * 4 ? {
    red: view.getUint32(54, true),
    green: view.getUint32(58, true),
    blue: view.getUint32(62, true),
    alpha: maskLimit >= 70 ? view.getUint32(66, true) : 0
  } : null;
  const colorSpace = headerSize === 124 ? view.getUint32(70, true) : 0;
  const hasProfile = colorSpace === 0x4c494e4b || colorSpace === 0x4d424544;

  return {
    dibHeaderType, headerEnd, declaredEnd, pixelOffset, masksEnd, maskCount, colorMasks,
    width: Math.max(0, width), height: Math.abs(signedHeight), planes, bpp, topDown,
    compression, imageSize, importantColors, colorsUsed, core, os2, bitfields,
    available: view.byteLength,
    profile: hasProfile ? { offset: 14 + view.getUint32(126, true), size: view.getUint32(130, true),
      kind: colorSpace === 0x4c494e4b ? "linked" as const : "embedded" as const } : null
  };
}

function inspectBmpLayout(header: NonNullable<ReturnType<typeof readBmpHeader>>) {
  const { width, height, planes, bpp, compression, imageSize, topDown, bitfields } = header;
  const rgb = compression === 0 && (header.core ? [1, 4, 8, 24] : [1, 2, 4, 8, 16, 24, 32]).includes(bpp);
  const rle = (compression === 1 && bpp === 8) || (compression === 2 && bpp === 4);
  const embedded = !header.os2 && (compression === 4 || compression === 5) && bpp === 0;
  const uncompressed = rgb || (bitfields && (bpp === 16 || bpp === 32));
  const stride = uncompressed && width ? Math.ceil(width * bpp / 32) * 4 : null;
  const paletteColors = header.colorsUsed || (bpp > 0 && bpp <= 8 ? 2 ** bpp : 0);
  const paletteEnd = header.masksEnd + paletteColors * (header.core ? 3 : 4);
  const base = { stride, paletteColors, paletteEnd, pixelEnd: null as number | null };
  const invalid = (issue: string) => ({ ...base, issue, logicalEnd: -1 });

  if (!width || !height || planes !== 1 || (topDown && !uncompressed) || (!uncompressed && !rle && !embedded)) {
    return invalid("BMP dimensions, planes, or pixel encoding could not be verified.");
  }
  if (header.declaredEnd > header.available || header.pixelOffset >= header.declaredEnd) {
    return invalid("The BMP file size or pixel offset is outside the available range.");
  }
  if ((header.maskCount && !header.colorMasks) || header.pixelOffset < paletteEnd) {
    return invalid("The BMP pixel offset overlaps the header, masks, or palette.");
  }

  const pixelCapacity = header.declaredEnd - header.pixelOffset;
  // Compare by division before multiplying large declared dimensions.
  if (stride ? height > Math.floor(pixelCapacity / stride) : !imageSize || imageSize > pixelCapacity) {
    return invalid("The BMP pixel data does not fit inside the declared file size.");
  }
  const pixelEnd = header.pixelOffset + (stride ? stride * height : imageSize);
  const profile = header.profile;
  if (profile && (!profile.size || profile.offset < pixelEnd || profile.offset + profile.size > header.declaredEnd)) {
    return invalid("The BMP color profile is outside the area reserved for it.");
  }
  return { ...base, pixelEnd, issue: "", logicalEnd: header.declaredEnd };
}

function inspectBmpRanges(header: NonNullable<ReturnType<typeof readBmpHeader>>, layout: ReturnType<typeof inspectBmpLayout>):
  Pick<BmpStructure, "dib" | "masks" | "palette" | "pixels" | "scanlines" | "profile"> {
  const { headerEnd, masksEnd, colorMasks, available, declaredEnd, pixelOffset } = header;
  const dib = { offset: 14, end: headerEnd };
  const masks = colorMasks ? { offset: 54, end: Math.min(masksEnd, 70) } : null;
  const entryBytes = header.core ? 3 : 4;
  const rasterLimit = Math.min(declaredEnd, available);
  const paletteLimit = Math.min(pixelOffset, rasterLimit);
  const entries = Math.max(0, Math.min(layout.paletteColors, Math.floor((paletteLimit - masksEnd) / entryBytes)));
  const palette = layout.paletteColors ? { offset: masksEnd, end: masksEnd + entries * entryBytes, entryBytes,
    entries, declaredEntries: layout.paletteColors } as const : null;
  let pixels = layout.pixelEnd === null ? null : { offset: pixelOffset, end: layout.pixelEnd };
  let scanlines: BmpStructure["scanlines"] = null;
  if (layout.stride && header.planes === 1 && header.height > 0 && pixelOffset >= layout.paletteEnd &&
      (!header.maskCount || colorMasks)) {
    const ceiling = header.profile && header.profile.offset >= pixelOffset ? Math.min(rasterLimit, header.profile.offset) : rasterLimit;
    const storedRows = Math.min(header.height, Math.floor((ceiling - pixelOffset) / layout.stride));
    if (storedRows > 0) {
      scanlines = { storedRows, colorBytes: Math.ceil(header.width * header.bpp / 8) };
      pixels = { offset: pixelOffset, end: pixelOffset + storedRows * layout.stride };
    }
  }
  const profile = header.profile && layout.logicalEnd >= 0
    ? { offset: header.profile.offset, end: header.profile.offset + header.profile.size, kind: header.profile.kind } : null;
  return { dib, masks, palette, pixels, scanlines, profile };
}

export function guessBmpDimensions(bytes: Uint8Array) {
  const header = readBmpHeader(bytes);
  return { width: header?.width ?? 0, height: header?.height ?? 0 };
}

export function getBmpLogicalEnd(bytes: Uint8Array, offset = 0) {
  const header = readBmpHeader(bytes, offset);
  if (!header) return -1;
  const { logicalEnd } = inspectBmpLayout(header);
  return logicalEnd >= 0 ? offset + logicalEnd : -1;
}

export function parseBmpStructure(bytes: Uint8Array): { rows: Array<[string, string]>; findings: ImageFinding[]; bmp: BmpStructure } {
  const header = readBmpHeader(bytes);
  const layout = header ? inspectBmpLayout(header) : null;
  const compression = header?.compression ?? 0;
  const os2Compression = header?.os2 ? { 3: "Huffman 1D", 4: "RLE24" } as Record<number, string> : {};
  const compressionName = header ? (os2Compression[compression] ?? compressionNames[compression] ?? `code ${compression}`) : "n/a";
  const bmp: BmpStructure = {
    dibHeaderType: header?.dibHeaderType ?? "unknown",
    width: header?.width ?? 0,
    height: header?.height ?? 0,
    planes: header?.planes ?? 0,
    bpp: header?.bpp ?? 0,
    compression,
    compressionName,
    importantColors: header?.importantColors ?? 0,
    colorMasks: header?.colorMasks ?? null,
    declaredEnd: header?.declaredEnd ?? null,
    logicalEnd: layout?.logicalEnd ?? -1,
    pixelOffset: header?.pixelOffset ?? null,
    rowStride: layout?.stride ?? null,
    topDown: header?.topDown ?? null,
    ...(header && layout ? inspectBmpRanges(header, layout) : {
      dib: null, masks: null, palette: null, pixels: null, scanlines: null, profile: null
    })
  };
  const rows: Array<[string, string]> = [
    ["DIB header", bmp.dibHeaderType],
    ["Dimensions", bmp.width && bmp.height ? `${bmp.width} × ${bmp.height}` : "--"],
    ["Planes / BPP", header ? `${bmp.planes} / ${bmp.bpp}` : "--"],
    ["Compression", compressionName]
  ];
  const findings: ImageFinding[] = [];
  if (!header || layout?.issue) findings.push({
    level: "warn", title: "BMP layout unresolved",
    detail: layout?.issue || "The BMP DIB header is incomplete or unsupported."
  });
  if (header && bmp.bpp > 0 && bmp.bpp <= 8) findings.push({
    level: "info", title: "Indexed BMP", detail: `${bmp.bpp}-bit indexed palette; palette entries may carry hidden data.`
  });
  if (compression && !header?.bitfields) findings.push({
    level: "info", title: "Compressed BMP", detail: `Compression is ${compressionName}; pixel recovery depends on decoder support.`
  });
  return { rows, findings, bmp };
}
