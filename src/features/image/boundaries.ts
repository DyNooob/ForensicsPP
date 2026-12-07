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

type ImageBoundary = { end: number; canAppendEnd: boolean };
type JpegMarkerVisitor = (marker: number, offset: number, dataStart: number, dataEnd: number) => void;
type GifBlockVisitor = (kind: "extension" | "image", offset: number, subBlocks: number, end: number) => void;

const invalidBoundary: ImageBoundary = { end: -1, canAppendEnd: false };
const missingEnd: ImageBoundary = { end: -1, canAppendEnd: true };

/** Walk JPEG marker segments and entropy data without decoding pixels (ITU-T T.81 Annex B). */
export function walkJpeg(bytes: Uint8Array, start = 0, visit?: JpegMarkerVisitor): ImageBoundary {
  if (start < 0 || bytes[start] !== 0xff || bytes[start + 1] !== 0xd8) return invalidBoundary;
  let cursor = start + 2;
  let inScan = false;
  while (cursor < bytes.length) {
    if (inScan) {
      cursor = bytes.indexOf(0xff, cursor);
      if (cursor < 0) return missingEnd;
    } else if (bytes[cursor] !== 0xff) {
      return invalidBoundary;
    }

    while (bytes[cursor] === 0xff) cursor += 1;
    if (cursor === bytes.length) return missingEnd;
    const offset = cursor - 1;
    const marker = bytes[cursor++];
    if (marker === 0x00 && inScan) continue; // Stuffed data byte.
    if (marker === 0xd9) {
      visit?.(marker, offset, cursor, cursor);
      return { end: cursor, canAppendEnd: false };
    }
    if (marker === 0x01 || (inScan && marker >= 0xd0 && marker <= 0xd7)) {
      visit?.(marker, offset, cursor, cursor);
      continue;
    }
    if (marker <= 0x01 || (marker >= 0xd0 && marker <= 0xd8) || cursor + 2 > bytes.length) return invalidBoundary;

    const length = (bytes[cursor] << 8) | bytes[cursor + 1];
    const end = cursor + length;
    if (length < 2 || end > bytes.length) return invalidBoundary;
    visit?.(marker, offset, cursor + 2, end);
    cursor = end;
    inScan = marker === 0xda;
  }
  return missingEnd;
}

export function gifColorTableBytes(packed: number) {
  return (packed & 0x80) ? (2 << (packed & 7)) * 3 : 0;
}

function gifSubBlocksEnd(bytes: Uint8Array, start: number) {
  for (let cursor = start; cursor < bytes.length;) {
    const length = bytes[cursor++];
    if (length === 0) return cursor;
    cursor += length;
  }
  return -1;
}

/** Follow the GIF89a data stream grammar. The trailer must be at a block boundary. */
export function walkGif(bytes: Uint8Array, start = 0, visit?: GifBlockVisitor): ImageBoundary {
  if (start < 0 || bytes.length - start < 13 ||
      bytes[start] !== 0x47 || bytes[start + 1] !== 0x49 || bytes[start + 2] !== 0x46 ||
      bytes[start + 3] !== 0x38 || (bytes[start + 4] !== 0x37 && bytes[start + 4] !== 0x39) || bytes[start + 5] !== 0x61) return invalidBoundary;

  let cursor = start + 13 + gifColorTableBytes(bytes[start + 10]);
  if (cursor > bytes.length) return invalidBoundary;
  while (cursor < bytes.length) {
    const introducer = bytes[cursor];
    if (introducer === 0x3b) return { end: cursor + 1, canAppendEnd: false };

    if (introducer === 0x21) {
      const label = bytes[cursor + 1];
      const blocks = cursor + 2;
      if (blocks >= bytes.length) return invalidBoundary;
      if (label === 0xf9) {
        if (bytes[blocks] !== 4 || bytes[blocks + 5] !== 0) return invalidBoundary;
      } else if ((label === 0xff && bytes[blocks] !== 11) || (label === 0x01 && bytes[blocks] !== 12)) {
        return invalidBoundary;
      }
      const end = gifSubBlocksEnd(bytes, blocks);
      if (end < 0) return invalidBoundary;
      visit?.("extension", cursor, blocks, end);
      cursor = end;
    } else if (introducer === 0x2c) {
      if (cursor + 10 >= bytes.length) return invalidBoundary;
      const codeSizeOffset = cursor + 10 + gifColorTableBytes(bytes[cursor + 9]);
      const blocks = codeSizeOffset + 1;
      const end = gifSubBlocksEnd(bytes, blocks);
      if (end < 0) return invalidBoundary;
      visit?.("image", cursor, blocks, end);
      cursor = end;
    } else {
      return invalidBoundary;
    }
  }
  return missingEnd;
}

type RiffChunkVisitor = (fourcc: string, offset: number, dataStart: number, dataEnd: number) => void;

function isRiffFourCC(bytes: Uint8Array, offset: number) {
  for (let index = 0; index < 4; index += 1) {
    const byte = bytes[offset + index];
    if (byte < 0x20 || byte > 0x7e) return false;
  }
  return true;
}

export function isWebp(bytes: Uint8Array, start = 0) {
  return start >= 0 && bytes.length - start >= 12 &&
    bytes[start] === 0x52 && bytes[start + 1] === 0x49 && bytes[start + 2] === 0x46 && bytes[start + 3] === 0x46 &&
    bytes[start + 8] === 0x57 && bytes[start + 9] === 0x45 && bytes[start + 10] === 0x42 && bytes[start + 11] === 0x50;
}

/** Visit complete RIFF chunks. Each payload is followed by one pad byte when its length is odd. */
export function walkRiffChunks(bytes: Uint8Array, start: number, end: number, visit?: RiffChunkVisitor) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let nonZeroPadding = 0;
  let offset = start;
  while (offset + 8 <= end) {
    if (!isRiffFourCC(bytes, offset)) break;
    const length = view.getUint32(offset + 4, true);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const next = dataEnd + (length & 1);
    if (next > end) break;
    if (next !== dataEnd && bytes[dataEnd] !== 0) nonZeroPadding += 1;
    visit?.(String.fromCharCode(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]), offset, dataStart, dataEnd);
    offset = next;
  }
  return { complete: offset === end, nonZeroPadding };
}

export function walkWebp(bytes: Uint8Array, start = 0, visit?: RiffChunkVisitor) {
  if (!isWebp(bytes, start)) return { end: -1, declaredEnd: null, status: "invalid-header", nonZeroPadding: 0 } as const;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const length = view.getUint32(start + 4, true);
  const declaredEnd = start + 8 + length;
  if (length < 4 || (length & 1) !== 0 || length > 0xfffffff6) {
    return { end: -1, declaredEnd, status: "invalid-size", nonZeroPadding: 0 } as const;
  }
  const { complete, nonZeroPadding } = walkRiffChunks(bytes, start + 12, Math.min(declaredEnd, bytes.length), visit);
  if (declaredEnd > bytes.length) return { end: -1, declaredEnd, status: "truncated", nonZeroPadding } as const;
  if (!complete) return { end: -1, declaredEnd, status: "invalid-chunk", nonZeroPadding } as const;
  return { end: declaredEnd, declaredEnd, status: "complete", nonZeroPadding } as const;
}
