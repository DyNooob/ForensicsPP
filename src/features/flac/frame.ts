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

type FrameIssue = "truncated" | "header" | "subframe" | "header-crc" | "frame-crc";

class InvalidFrame extends Error {
  constructor(readonly issue: FrameIssue) { super(issue); }
}

const frameCrcTable = Uint16Array.from({ length: 256 }, (_, byte) => {
  let crc = byte << 8;
  for (let bit = 0; bit < 8; bit += 1) crc = ((crc << 1) ^ (crc & 0x8000 ? 0x8005 : 0)) & 0xffff;
  return crc;
});

function headerCrc(bytes: Uint8Array, start: number, end: number) {
  let crc = 0;
  for (let index = start; index < end; index += 1) {
    crc ^= bytes[index];
    for (let bit = 0; bit < 8; bit += 1) crc = ((crc << 1) ^ (crc & 0x80 ? 7 : 0)) & 0xff;
  }
  return crc;
}

function frameCrc(bytes: Uint8Array, start: number, end: number) {
  let crc = 0;
  for (let index = start; index < end; index += 1) {
    crc = ((crc << 8) & 0xffff) ^ frameCrcTable[(crc >>> 8) ^ bytes[index]];
  }
  return crc;
}

class BitCursor {
  position: number;
  private readonly limit: number;

  constructor(private readonly bytes: Uint8Array, offset: number) {
    this.position = offset * 8;
    this.limit = bytes.length * 8;
  }

  skip(bits: number) {
    if (this.position + bits > this.limit) throw new InvalidFrame("truncated");
    this.position += bits;
  }

  read(bits: number) {
    let cursor = this.position;
    this.skip(bits);
    let value = 0;
    while (cursor < this.position) {
      const inByte = cursor % 8;
      const take = Math.min(8 - inByte, this.position - cursor);
      value = (value << take) | ((this.bytes[Math.floor(cursor / 8)] >>> (8 - inByte - take)) & ((1 << take) - 1));
      cursor += take;
    }
    return value;
  }

  unary() {
    const start = this.position;
    while (this.position < this.limit) {
      const inByte = this.position % 8;
      const value = (this.bytes[Math.floor(this.position / 8)] << inByte) & 0xff;
      if (value) {
        this.position += Math.clz32(value) - 23;
        return this.position - start - 1;
      }
      this.position += 8 - inByte;
    }
    throw new InvalidFrame("truncated");
  }
}

function frameNumber(reader: BitCursor, variable: boolean) {
  const first = reader.read(8);
  if (first < 0x80) return first;
  let length = 0;
  for (let flag = 0x80; flag && (first & flag); flag >>>= 1) length += 1;
  if (length < 2 || length > (variable ? 7 : 6)) throw new InvalidFrame("header");
  let value = first & (0x7f >>> length);
  for (let index = 1; index < length; index += 1) {
    const next = reader.read(8);
    if ((next & 0xc0) !== 0x80) throw new InvalidFrame("header");
    value = value * 64 + (next & 0x3f);
  }
  const minimum = [0, 0, 0x80, 0x800, 0x10000, 0x200000, 0x4000000, 0x80000000];
  if (value < minimum[length]) throw new InvalidFrame("header");
  return value;
}

function readHeader(bytes: Uint8Array, offset: number, defaultBits: number) {
  const reader = new BitCursor(bytes, offset);
  if (reader.read(15) !== 0x7ffc) throw new InvalidFrame("header");
  const variable = Boolean(reader.read(1));
  const blockCode = reader.read(4);
  const rateCode = reader.read(4);
  const channelCode = reader.read(4);
  const bitDepth = [defaultBits, 8, 12, 0, 16, 20, 24, 32][reader.read(3)];
  if (reader.read(1) || !blockCode || rateCode === 15 || channelCode > 10 || !bitDepth) throw new InvalidFrame("header");
  const number = frameNumber(reader, variable);
  let blockSize: number;
  if (blockCode === 1) blockSize = 192;
  else if (blockCode < 6) blockSize = 144 * (1 << blockCode);
  else if (blockCode < 8) blockSize = reader.read(blockCode === 6 ? 8 : 16) + 1;
  else blockSize = 1 << blockCode;
  if (blockSize === 65536) throw new InvalidFrame("header");
  if (rateCode >= 12) reader.skip(rateCode === 12 ? 8 : 16);
  const checksumAt = reader.position / 8;
  if (reader.read(8) !== headerCrc(bytes, offset, checksumAt)) throw new InvalidFrame("header-crc");
  return { reader, variable, number, blockSize, channelCode, bitDepth };
}

function skipResidual(reader: BitCursor, blockSize: number, order: number) {
  const method = reader.read(2);
  if (method > 1) throw new InvalidFrame("subframe");
  const partitions = 1 << reader.read(4);
  const samplesPerPartition = blockSize / partitions;
  if (!Number.isInteger(samplesPerPartition) || samplesPerPartition <= order) throw new InvalidFrame("subframe");
  const width = method + 4;
  const escape = (1 << width) - 1;
  for (let partition = 0; partition < partitions; partition += 1) {
    const count = samplesPerPartition - (partition === 0 ? order : 0);
    const parameter = reader.read(width);
    if (parameter === escape) {
      reader.skip(count * reader.read(5));
      continue;
    }
    for (let index = 0; index < count; index += 1) {
      reader.unary();
      reader.skip(parameter);
    }
  }
}

function skipSubframe(reader: BitCursor, blockSize: number, bits: number) {
  if (reader.read(1)) throw new InvalidFrame("subframe");
  const type = reader.read(6);
  if (reader.read(1)) bits -= reader.unary() + 1;
  if (bits <= 0) throw new InvalidFrame("subframe");
  if (type <= 1) {
    reader.skip(bits * (type === 0 ? 1 : blockSize));
    return;
  }
  const lpc = type >= 32;
  if (!lpc && (type < 8 || type > 12)) throw new InvalidFrame("subframe");
  const order = type - (lpc ? 31 : 8);
  if (order >= blockSize) throw new InvalidFrame("subframe");
  reader.skip(order * bits);
  if (lpc) {
    const precision = reader.read(4) + 1;
    if (precision === 16 || reader.read(5) >= 16) throw new InvalidFrame("subframe");
    reader.skip(order * precision);
  }
  skipResidual(reader, blockSize, order);
}

/** Walk the coded bits to the footer without allocating or reconstructing PCM. */
export function readFlacFrame(bytes: Uint8Array, offset: number, defaultBits: number):
  { end: number; number: number; blockSize: number; variable: boolean } | { issue: FrameIssue } {
  try {
    const { reader, variable, number, blockSize, channelCode, bitDepth } = readHeader(bytes, offset, defaultBits);
    const channels = channelCode < 8 ? channelCode + 1 : 2;
    for (let channel = 0; channel < channels; channel += 1) {
      const sideChannel = channelCode === 9 ? channel === 0 : channelCode >= 8 && channel === 1;
      skipSubframe(reader, blockSize, bitDepth + (sideChannel ? 1 : 0));
    }
    const padding = (8 - (reader.position % 8)) % 8;
    if (reader.read(padding)) throw new InvalidFrame("subframe");
    const checksumAt = reader.position / 8;
    if (reader.read(16) !== frameCrc(bytes, offset, checksumAt)) throw new InvalidFrame("frame-crc");
    return { end: reader.position / 8, number, blockSize, variable };
  } catch (error) {
    if (error instanceof InvalidFrame) return { issue: error.issue };
    throw error;
  }
}
