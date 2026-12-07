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

import { readTiffRasterFields, type TiffRangeReader } from "./tiff";

const maxPixels = 16_777_216;
const maxEdge = 16_384;
const maxDecodedBytes = 192 * 1024 * 1024;
const maxReadBytes = 96 * 1024 * 1024;
const maxSegments = 16_384;
const maxAdjacentRead = 128 * 1024;
export type TiffPreviewIssue = "layout" | "compression" | "limit" | "corrupt";

export class TiffPreviewError extends Error {
  readonly issue: TiffPreviewIssue;
  readonly compression?: number;
  constructor(issue: TiffPreviewIssue, compression?: number) {
    super(issue);
    this.issue = issue;
    this.compression = compression;
  }
}

function unpackPackBits(source: Uint8Array, size: number) {
  const output = new Uint8Array(size);
  let written = 0;
  for (let index = 0; index < source.length;) {
    const header = source[index++];
    if (header === 128) continue;
    const count = header < 128 ? header + 1 : 257 - header;
    const consumed = header < 128 ? count : 1;
    if (index + consumed > source.length || written + count > size) throw new TiffPreviewError("corrupt");
    if (header < 128) output.set(source.subarray(index, index + count), written);
    else output.fill(source[index], written, written + count);
    written += count;
    index += consumed;
  }
  if (written !== size) throw new TiffPreviewError("corrupt");
  return output;
}

function unpackLzw(source: Uint8Array, size: number) {
  const output = new Uint8Array(size);
  const prefix = new Uint16Array(4096);
  const suffix = new Uint8Array(4096);
  const stack = new Uint8Array(4096);
  let offset = 0;
  let bits = 0;
  let bitCount = 0;
  let written = 0;
  let codeWidth = 9;
  let next = 258;
  let previous = -1;
  let started = false;
  while (true) {
    while (bitCount < codeWidth && offset < source.length) {
      bits = (bits << 8) | source[offset++];
      bitCount += 8;
    }
    if (bitCount < codeWidth) throw new TiffPreviewError("corrupt");
    bitCount -= codeWidth;
    const code = (bits >>> bitCount) & ((1 << codeWidth) - 1);
    if (code === 256) {
      previous = -1;
      next = 258;
      codeWidth = 9;
      started = true;
      continue;
    }
    if (!started) throw new TiffPreviewError("corrupt");
    if (code === 257) {
      if (written !== size) throw new TiffPreviewError("corrupt");
      return output;
    }
    const future = code === next;
    if (code > next || (previous < 0 && code > 255)) throw new TiffPreviewError("corrupt");
    let cursor = future ? previous : code;
    let length = 0;
    while (cursor >= 258) {
      stack[length++] = suffix[cursor];
      cursor = prefix[cursor];
    }
    if (written + length + 1 + Number(future) > size) throw new TiffPreviewError("corrupt");
    output[written++] = cursor;
    while (length) output[written++] = stack[--length];
    if (future) output[written++] = cursor;
    if (previous >= 0 && next < 4096) {
      prefix[next] = previous;
      suffix[next++] = cursor;
      // TIFF grows the code width one slot before regular LZW.
      if (codeWidth < 12 && next === (1 << codeWidth) - 1) codeWidth += 1;
    }
    previous = code;
  }
}

async function unpackDeflate(source: Uint8Array, size: number) {
  const output = new Uint8Array(size);
  const reader = new Blob([source]).stream().pipeThrough(new DecompressionStream("deflate")).getReader();
  let written = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value.length > size - written) throw new TiffPreviewError("corrupt");
      output.set(value, written);
      written += value.length;
    }
    if (written !== size) throw new TiffPreviewError("corrupt");
    return output;
  } catch {
    await reader.cancel().catch(() => {});
    throw new TiffPreviewError("corrupt");
  } finally {
    reader.releaseLock();
  }
}

const reversedByte = Uint8Array.from({ length: 256 }, (_, byte) => {
  let result = 0;
  for (let bit = 0; bit < 8; bit += 1) result = (result << 1) | ((byte >> bit) & 1);
  return result;
});

function restorePredictor(bytes: Uint8Array, bytesPerRow: number, step: number, bits: number, little: boolean) {
  if (bits === 8) {
    for (let row = 0; row < bytes.length; row += bytesPerRow) {
      for (let x = row + step; x < row + bytesPerRow; x += 1) bytes[x] += bytes[x - step];
    }
  } else {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const distance = step * 2;
    for (let row = 0; row < bytes.length; row += bytesPerRow) {
      for (let x = row + distance; x < row + bytesPerRow; x += 2) {
        view.setUint16(x, view.getUint16(x, little) + view.getUint16(x - distance, little), little);
      }
    }
  }
}

type RasterRead = { start: number; end: number; remaining: number; bytes?: Uint8Array };
type RasterSegment = { start: number; end: number; group?: RasterRead };

function groupRasterReads(segments: RasterSegment[]) {
  let group: RasterRead | undefined;
  for (const segment of [...segments].sort((a, b) => a.start - b.start)) {
    const { start, end } = segment;
    if (!group || start > group.end || (end > group.end && end - group.start > maxAdjacentRead)) {
      group = { start, end, remaining: 0 };
    }
    group.end = Math.max(group.end, end);
    group.remaining += 1;
    segment.group = group;
  }
}

export async function decodeTiffRaster(source: Uint8Array | Blob, offset?: number) {
  const reader: TiffRangeReader = source instanceof Uint8Array
    ? { length: source.length, read: (start, length) => source.subarray(start, start + length) }
    : { length: source.size, read: async (start, length) => new Uint8Array(await source.slice(start, start + length).arrayBuffer()) };
  const fields = await readTiffRasterFields(reader, offset, maxSegments);
  if (!fields) throw new TiffPreviewError("layout");
  const scalar = (tag: number, fallback?: number) => {
    if (!fields.has(tag) && fallback !== undefined) return fallback;
    const entry = fields.read(tag);
    if (entry?.count !== 1) throw new TiffPreviewError("layout");
    return entry.at(0);
  };
  const uniformArray = (tag: number, samples: number, fallback: number) => {
    if (!fields.has(tag)) return fallback;
    const entry = fields.read(tag);
    if (!entry || (entry.count !== 1 && entry.count !== samples)) throw new TiffPreviewError("layout");
    const value = entry.at(0);
    for (let index = 1; index < entry.count; index += 1) {
      if (entry.at(index) !== value) throw new TiffPreviewError("layout");
    }
    return value;
  };

  const width = scalar(256);
  const height = scalar(257);
  if (!width || !height) throw new TiffPreviewError("layout");
  if (width > maxEdge || height > maxEdge || width * height > maxPixels) throw new TiffPreviewError("limit");
  const compression = scalar(259, 1);
  if (![1, 5, 8, 32946, 32773].includes(compression)) throw new TiffPreviewError("compression", compression);
  const photo = scalar(262);
  const channels = photo === 2 ? 3 : 1;
  const samples = scalar(277, 1);
  if (photo > 3 || samples < channels || samples > channels + 1 || (photo === 3 && samples !== 1)) throw new TiffPreviewError("layout");
  const bits = uniformArray(258, samples, 1);
  const sampleFormat = uniformArray(339, samples, 1);
  const predictor = scalar(317, 1);
  const fill = scalar(266, 1);
  const orientation = scalar(274, 1);
  const planes = scalar(284, 1);
  const alpha = scalar(338, 0);
  if ((fields.has(338) && samples !== channels + 1) || alpha > 2 || sampleFormat !== 1
    || ![1, 2, 4, 8, 16].includes(bits) || (photo === 2 && bits < 8) || (photo === 3 && bits > 8)
    || (predictor !== 1 && (predictor !== 2 || bits < 8)) || (fill !== 1 && (fill !== 2 || compression !== 1))
    || orientation < 1 || orientation > 8 || (planes !== 1 && planes !== 2)) throw new TiffPreviewError("layout");

  const levels = (1 << bits) - 1;
  const palette = fields.read(320);
  if (photo === 3 && palette?.count !== 3 * (levels + 1)) throw new TiffPreviewError("layout");
  const tiled = fields.has(324) || fields.has(325);
  if (tiled && (fields.has(273) || fields.has(279))) throw new TiffPreviewError("layout");
  const blockWidth = tiled ? scalar(322) : width;
  const blockHeight = tiled ? scalar(323) : Math.min(height, scalar(278, height));
  if (!blockWidth || !blockHeight) throw new TiffPreviewError("layout");
  const columns = Math.ceil(width / blockWidth);
  const blockCount = columns * Math.ceil(height / blockHeight);
  const planeCount = planes === 2 ? samples : 1;
  const step = planes === 2 ? 1 : samples;
  const bytesPerRow = Math.ceil(blockWidth * step * bits / 8);
  const expectedBytes = bytesPerRow * planeCount * (tiled ? blockCount * blockHeight : height);
  if (blockCount * planeCount > maxSegments || expectedBytes > maxDecodedBytes) throw new TiffPreviewError("limit");
  const offsets = fields.read(tiled ? 324 : 273);
  const sizes = fields.read(tiled ? 325 : 279);
  if (offsets?.count !== blockCount * planeCount || sizes?.count !== offsets.count) throw new TiffPreviewError("layout");
  let remainingReadBytes = maxReadBytes;
  const segments: RasterSegment[] = [];
  for (let i = 0; i < offsets.count; i += 1) {
    const from = offsets.at(i);
    const size = sizes.at(i);
    if (from < 8 || !size || from + size > reader.length) throw new TiffPreviewError("corrupt");
    remainingReadBytes -= size;
    if (remainingReadBytes < 0) throw new TiffPreviewError("limit");
    segments.push({ start: from, end: from + size });
  }
  if (source instanceof Blob) groupRasterReads(segments);

  const outWidth = orientation >= 5 ? height : width;
  const outHeight = orientation >= 5 ? width : height;
  const pixels = new Uint8Array(outWidth * outHeight * 4);
  const little = fields.little;
  const toByte = (value: number) => Math.round(value * 255 / levels);
  const unassociate = (value: number, opacity: number) => alpha === 1
    ? opacity === 0 ? 0 : Math.min(levels, Math.round(value * levels / opacity))
    : value;
  const scalePalette = (entry: number, channel: number) => Math.round(palette!.at(entry + channel * (levels + 1)) / 257);
  const renderAt = (x: number, y: number) => {
    switch (orientation) {
      case 1: return y * width + x;
      case 2: return y * width + width - 1 - x;
      case 3: return (height - 1 - y) * width + width - 1 - x;
      case 4: return (height - 1 - y) * width + x;
      case 5: return x * height + y;
      case 6: return x * height + height - 1 - y;
      case 7: return (width - 1 - x) * height + height - 1 - y;
      default: return (width - 1 - x) * height + y;
    }
  };

  for (let block = 0; block < blockCount; block += 1) {
    const left = (block % columns) * blockWidth;
    const top = Math.floor(block / columns) * blockHeight;
    const availableHeight = Math.min(blockHeight, height - top);
    const availableWidth = Math.min(blockWidth, width - left);
    const expected = bytesPerRow * (tiled ? blockHeight : availableHeight);
    const blocks: Uint8Array[] = [];
    for (let plane = 0; plane < planeCount; plane += 1) {
      const { start, end, group } = segments[plane * blockCount + block];
      let input: Uint8Array;
      if (group) {
        group.bytes ??= await reader.read(group.start, group.end - group.start);
        input = group.bytes.subarray(start - group.start, end - group.start);
        group.remaining -= 1;
        if (!group.remaining) group.bytes = undefined;
      } else {
        const range = reader.read(start, end - start);
        input = range instanceof Uint8Array ? range : await range;
      }
      let raw: Uint8Array;
      if (compression === 1) {
        if (input.length < expected) throw new TiffPreviewError("corrupt");
        raw = input.subarray(0, expected);
        if (fill === 2) raw = raw.map(byte => reversedByte[byte]);
        else if (predictor === 2) raw = raw.slice();
      } else if (compression === 32773) raw = unpackPackBits(input, expected);
      else if (compression === 5) raw = unpackLzw(input, expected);
      else raw = await unpackDeflate(input, expected);
      if (predictor === 2) restorePredictor(raw, bytesPerRow, step, bits, little);
      blocks.push(raw);
    }

    const read = (row: number, column: number, sample: number) => {
      const data = blocks[planes === 2 ? sample : 0];
      const bit = (column * step + (planes === 2 ? 0 : sample)) * bits;
      const address = row + (bit >>> 3);
      if (bits === 16) return little ? data[address] | (data[address + 1] << 8) : (data[address] << 8) | data[address + 1];
      return (data[address] >> (8 - bits - (bit & 7))) & levels;
    };
    for (let y = 0; y < availableHeight; y += 1) {
      const row = y * bytesPerRow;
      for (let x = 0; x < availableWidth; x += 1) {
        const target = renderAt(left + x, top + y) * 4;
        const opacity = alpha ? read(row, x, channels) : levels;
        const sample = read(row, x, 0);
        if (photo === 2) {
          pixels[target] = toByte(unassociate(sample, opacity));
          pixels[target + 1] = toByte(unassociate(read(row, x, 1), opacity));
          pixels[target + 2] = toByte(unassociate(read(row, x, 2), opacity));
        } else if (photo === 3) {
          pixels[target] = scalePalette(sample, 0);
          pixels[target + 1] = scalePalette(sample, 1);
          pixels[target + 2] = scalePalette(sample, 2);
        } else {
          const gray = toByte(unassociate(sample, opacity));
          pixels[target] = pixels[target + 1] = pixels[target + 2] = photo === 0 ? 255 - gray : gray;
        }
        pixels[target + 3] = toByte(opacity);
      }
    }
  }
  return { pixels, width: outWidth, height: outHeight, bits, orientation, compression };
}
