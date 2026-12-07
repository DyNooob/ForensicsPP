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

import type { BmpRange, BmpStructure } from "../../models";

export type BmpScanline = BmpRange & { y: number; storedIndex: number; colorEnd: number };
type Color = { red: number; green: number; blue: number };

export function formatBmpColor({ red, green, blue }: Color) {
  return "#" + [red, green, blue].map(value => value.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function readBmpPaletteColor(bytes: Uint8Array, bmp: BmpStructure, index: number) {
  const palette = bmp.palette;
  if (!palette || !Number.isSafeInteger(index) || index < 0 || index >= palette.entries) return null;
  const offset = palette.offset + index * palette.entryBytes;
  return {
    offset, end: offset + palette.entryBytes, red: bytes[offset + 2], green: bytes[offset + 1], blue: bytes[offset],
    reserved: palette.entryBytes === 4 ? bytes[offset + 3] : null
  };
}

export function bmpScanlineAt(bmp: BmpStructure, y: number): BmpScanline | null {
  const { pixels, scanlines, rowStride, height, topDown } = bmp;
  if (!pixels || !scanlines || !rowStride || !Number.isSafeInteger(y) || y < 0 || y >= height) return null;
  const storedIndex = topDown ? y : height - 1 - y;
  if (storedIndex >= scanlines.storedRows) return null;
  const offset = pixels.offset + storedIndex * rowStride;
  return { y, storedIndex, offset, end: offset + rowStride, colorEnd: offset + scanlines.colorBytes };
}

function maskedComponent(value: number, mask: number) {
  const lowBit = (mask & -mask) >>> 0;
  if (!lowBit) return null;
  const maximum = mask / lowBit;
  if ((maximum & (maximum + 1)) !== 0) return null;
  return Math.round(((value & mask) >>> 0) / lowBit * 255 / maximum);
}

export function readBmpPixel(bytes: Uint8Array, bmp: BmpStructure, row: BmpScanline, x: number) {
  if (!Number.isSafeInteger(x) || x < 0 || x >= bmp.width) return null;
  const { bpp } = bmp;
  const startBit = x * bpp;
  const offset = row.offset + Math.floor(startBit / 8);
  if (bpp <= 8) {
    const shift = 8 - bpp - (startBit % 8);
    const paletteIndex = (bytes[offset] >> shift) & ((1 << bpp) - 1);
    return { offset, end: offset + 1, paletteIndex, encoded: bytes[offset], color: readBmpPaletteColor(bytes, bmp, paletteIndex) };
  }

  const end = offset + bpp / 8;
  if (bmp.colorMasks || bpp === 16) {
    const masks = bmp.colorMasks ?? { red: 0x7c00, green: 0x03e0, blue: 0x001f, alpha: 0 };
    const source = new DataView(bytes.buffer, bytes.byteOffset + offset, end - offset);
    const encoded = bpp === 16 ? source.getUint16(0, true) : source.getUint32(0, true);
    let assigned = 0;
    for (const mask of [masks.red, masks.green, masks.blue, masks.alpha]) {
      if ((assigned & mask) || mask >= 2 ** bpp) return { offset, end, encoded, color: null };
      assigned |= mask;
    }
    const red = maskedComponent(encoded, masks.red);
    const green = maskedComponent(encoded, masks.green);
    const blue = maskedComponent(encoded, masks.blue);
    const alpha = maskedComponent(encoded, masks.alpha);
    const color = red === null || green === null || blue === null ? null : { red, green, blue };
    return { offset, end, encoded, color, alpha };
  }

  const color = { red: bytes[offset + 2], green: bytes[offset + 1], blue: bytes[offset] };
  return { offset, end, color, reserved: bpp === 32 ? bytes[offset + 3] : null };
}
