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

import { describe, it, expect } from "vitest";
import { deflateSync } from "node:zlib";
import {
  analyzeImageBasics,
  analyzeImagePixels,
  analyzeTiffHiddenPixels,
  analyzeUndecodedImageBytes,
  buildImageRepairCandidates,
  buildFormatLayer,
  carvePayloadBytes,
  decodePngTextChunk,
  getImageLogicalEnd,
  guessImageDimensions,
  parseBmpStructure,
  parseGifStructure,
  parseHeifStructure,
  parseJpegStructure,
  parseTiffStructure,
  parseWebpStructure
} from "../src/features/image/analyzer";
import { parsePngFile } from "../src/features/png/parser";
import { buildGifFramePatch } from "../src/features/image/gifFramePreview";
import { bmpScanlineAt, formatBmpColor, readBmpPaletteColor, readBmpPixel } from "../src/features/image/bmpInspection";
import { renderJpegThumbnailPixels } from "../src/features/image/jpeg";
import { openTiffDirectory } from "../src/features/image/tiff";
import { scanCarvableObjects } from "../src/features/file/carver";
import { buildWebpFramePatch, getWebpExifPayload } from "../src/features/image/webp";
import { findEmbeddedFileSignatures } from "../src/utils/binary";

describe("PNG textual metadata", () => {
  const decode = (type: string, payload: Buffer) => {
    const signature = Buffer.from("89504e470d0a1a0a", "hex");
    const block = Buffer.alloc(payload.length + 12);
    block.writeUInt32BE(payload.length);
    block.write(type, 4, "ascii");
    payload.copy(block, 8);
    const bytes = Buffer.concat([signature, block]);
    return decodePngTextChunk(bytes, parsePngFile(bytes).chunks[0]);
  };

  it("preserves Latin-1 keywords and strings in both tEXt and zTXt", () => {
    const header = Buffer.from("Créateur\0", "latin1");
    const text = Buffer.from("René · façade", "latin1");
    expect(decode("tEXt", Buffer.concat([header, text]))).toMatchObject({ keyword: "Créateur", text: "René · façade", offset: 8 });
    expect(decode("zTXt", Buffer.concat([header, Buffer.from([0]), deflateSync(text)])))
      .toMatchObject({ keyword: "Créateur", text: "René · façade", compressed: true });
  });

  it("retains iTXt language and translated keywords for plain and compressed UTF-8", () => {
    const header = Buffer.from("Description\0");
    const metadata = Buffer.from("zh-Hans\0说明\0");
    const text = Buffer.from("第一行\n第二行😀");
    // The method byte can be ignored when the flag declares an uncompressed string.
    const plain = Buffer.concat([header, Buffer.from([0, 99]), metadata, text]);
    const compressed = Buffer.concat([header, Buffer.from([1, 0]), metadata, deflateSync(text)]);
    expect(decode("iTXt", plain)).toMatchObject({ languageTag: "zh-Hans", translatedKeyword: "说明", text: text.toString(), compressed: false });
    expect(decode("iTXt", compressed)).toMatchObject({ languageTag: "zh-Hans", translatedKeyword: "说明", text: text.toString(), compressed: true });
  });

  it("keeps decoding issues separate from result text and skips binary chunk types", () => {
    const empty = decode("tEXt", Buffer.from("Comment\0"));
    expect(empty?.text).toBe("");
    expect(empty?.decodeError).toBeUndefined();
    expect(decode("iTXt", Buffer.from("Title\0\0\0lang"))).toMatchObject({ text: "", decodeError: "header" });
    expect(decode("iTXt", Buffer.concat([Buffer.from("Title\0\0\0\0\0"), Buffer.from([0xff])]))).toMatchObject({ text: "", decodeError: "data" });
    expect(decode("zTXt", Buffer.from("Title\0\x05text"))).toMatchObject({ text: "", decodeError: "compression" });
    expect(decode("IDAT", Buffer.from("Binary\0Data"))).toBeNull();
  });
});

function u16le(arr: number[], n: number) {
  arr.push(n & 0xff, (n >> 8) & 0xff);
}
function u32le(arr: number[], n: number) {
  arr.push(n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >> 24) & 0xff);
}
function u32be(arr: number[], n: number) {
  arr.push((n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
}
function str(arr: number[], s: string) {
  for (const c of s) arr.push(c.charCodeAt(0));
}

const minimalGif = Uint8Array.from(Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==", "base64"));

function webpChunk(fourcc: string, payload: Uint8Array) {
  const chunk = Buffer.alloc(8 + payload.length + (payload.length & 1));
  chunk.write(fourcc, 0, 4);
  chunk.writeUInt32LE(payload.length, 4);
  chunk.set(payload, 8);
  return chunk;
}

function webpFile(...chunks: Uint8Array[]) {
  const data = Buffer.concat([Buffer.from("WEBP"), ...chunks]);
  const header = Buffer.alloc(8);
  header.write("RIFF");
  header.writeUInt32LE(data.length, 4);
  return Buffer.concat([header, data]);
}

function losslessHeader(width: number, height: number, alpha = false) {
  const bytes = Buffer.alloc(5);
  bytes[0] = 0x2f;
  bytes.writeUInt32LE((width - 1) | ((height - 1) << 14) | (alpha ? 1 << 28 : 0), 1);
  return bytes;
}

function assertImageBoundary(format: "JPEG" | "GIF" | "WEBP", mime: string, image: Uint8Array, appended: Uint8Array) {
  const bytes = Uint8Array.from([...image, ...appended]);
  expect(getImageLogicalEnd(bytes, format)).toBe(image.length);
  const inspection = analyzeUndecodedImageBytes(bytes, mime, {}, []);
  expect(inspection.trailerBytes).toEqual(Uint8Array.from(appended));
  expect(inspection.rows).toContainEqual(["Logical end", String(image.length)]);
  expect(carvePayloadBytes(format, bytes)).toEqual(Uint8Array.from(image));
  expect(buildImageRepairCandidates(bytes, format)[0]).toMatchObject({ label: "Trimmed at logical image end", bytes: Uint8Array.from(image) });
  const embedded = Uint8Array.from([0x63, 0x61, 0x73, 0x65, ...bytes]);
  expect(scanCarvableObjects(embedded).find((hit) => hit.label === format && hit.offset === 4)).toMatchObject({ size: image.length, extent: format === "WEBP" ? "exact" : "structural" });
}

describe("image format-layer parsers", () => {
  it("parses a GIF89a with two frames, NETSCAPE loop, and a comment", () => {
    const b: number[] = [];
    str(b, "GIF89a");
    u16le(b, 2); u16le(b, 2); // logical screen 2x2
    b.push(0xf7); // GCT present, size 256
    b.push(0, 0); // background index, aspect ratio
    for (let i = 0; i < 256 * 3; i += 1) b.push((i * 7) & 0xff); // global color table
    // NETSCAPE loop extension
    b.push(0x21, 0xff, 0x0b);
    str(b, "NETSCAPE2.0");
    b.push(0x03, 0x01);
    u16le(b, 0); // loop count 0 = infinite
    b.push(0x00);
    // Frame 1 graphic control + image
    b.push(0x21, 0xf9, 0x04, 0x04);
    b.push(0x0a, 0x00); // delay 10 cs
    b.push(0x00, 0x00);
    b.push(0x2c);
    u16le(b, 0); u16le(b, 0); u16le(b, 2); u16le(b, 2);
    b.push(0x00);
    b.push(0x02, 0x01, 0x00, 0x00); // LZW min code size + 1 sub-block + terminator
    // Frame 2 graphic control + image (transparent)
    b.push(0x21, 0xf9, 0x04, 0x05);
    b.push(0x14, 0x00); // delay 20 cs
    b.push(0x00, 0x00);
    b.push(0x2c);
    u16le(b, 0); u16le(b, 0); u16le(b, 2); u16le(b, 2);
    b.push(0x00);
    b.push(0x02, 0x01, 0x00, 0x00);
    // Comment extension
    b.push(0x21, 0xfe, 0x05);
    str(b, "hello");
    b.push(0x00);
    b.push(0x3b); // trailer

    const { gif, findings } = parseGifStructure(new Uint8Array(b));
    expect(gif.version).toBe("GIF89a");
    expect(gif.screenWidth).toBe(2);
    expect(gif.screenHeight).toBe(2);
    expect(gif.globalColorTable).toBe(true);
    expect(gif.frameCount).toBe(2);
    expect(gif.loopCount).toBe(0);
    expect(gif.commentCount).toBe(1);
    expect(gif.comments).toContain("hello");
    expect(gif.applicationExtensions.some((a) => /NETSCAPE/i.test(a))).toBe(true);
    expect(gif.frames[0].delayCentiseconds).toBe(10);
    expect(gif.frames[0].disposalMethod).toBe("leave-in-place");
    expect(gif.frames[1].transparentFlag).toBe(true);
    expect(gif.trailingBytes).toBe(0);
    expect(findings.some((f) => f.title === "GIF comment extension")).toBe(true);
  });

  it("flags data after the GIF trailer", () => {
    const b: number[] = [];
    str(b, "GIF89a");
    u16le(b, 1); u16le(b, 1);
    b.push(0xf7); b.push(0, 0);
    for (let i = 0; i < 256 * 3; i += 1) b.push(0);
    b.push(0x3b);
    b.push(0x41, 0x42, 0x43); // trailing "ABC"
    const { gif, findings } = parseGifStructure(new Uint8Array(b));
    expect(gif.trailingBytes).toBe(3);
    expect(findings.some((f) => f.title === "Data after GIF trailer")).toBe(true);
  });

  it("keeps the GIF trailer outside the palette, comments, image data and appended bytes", () => {
    const image = Uint8Array.from([
      ...minimalGif.subarray(0, 19), // Header and global palette.
      0x21, 0xfe, 3, 0x41, 0x3b, 0x42, 0, // Comment A;B.
      ...minimalGif.subarray(19)
    ]);
    const appended = Uint8Array.of(0x58, 0x3b, 0x59);
    assertImageBoundary("GIF", "image/gif", image, appended);
    const { gif } = parseGifStructure(Uint8Array.from([...image, ...appended]));
    expect(gif.comments).toEqual(["A;B"]);
    expect(gif.logicalEnd).toBe(image.length);
    expect(gif.trailingBytes).toBe(appended.length);
  });

  it("indexes GIF frames beyond 512 and reports complete totals at the index limit", () => {
    const descriptor = minimalGif.indexOf(0x2c);
    const frame = minimalGif.subarray(descriptor, -1);
    const total = 10_005;
    const gif = new Uint8Array(19 + frame.length * total + 1);
    gif.set(minimalGif.subarray(0, 19));
    for (let index = 0; index < total; index += 1) gif.set(frame, 19 + frame.length * index);
    gif[gif.length - 1] = 0x3b;
    const structure = parseGifStructure(gif);
    expect(structure.gif).toMatchObject({ frameCount: total, logicalEnd: gif.length });
    expect(structure.gif.frames).toHaveLength(10_000);
    expect(structure.gif.frames[699]).toMatchObject({ index: 699, offset: 19 + frame.length * 699, controlOffset: null });
    expect(structure.findings.some((finding) => finding.title === "GIF detail list limited")).toBe(true);
  });

  it("tracks separate image and control blocks and reconstructs an exact single-frame patch", async () => {
    const image = minimalGif.subarray(minimalGif.indexOf(0x2c), -1).slice();
    image[1] = 1;
    const firstControl = Uint8Array.of(0x21, 0xf9, 4, 4, 13, 0, 0, 0);
    const secondControl = Uint8Array.of(0x21, 0xf9, 4, 5, 25, 0, 0, 0);
    const comment = Uint8Array.of(0x21, 0xfe, 1, 0x41, 0);
    const header = minimalGif.subarray(0, 19).slice();
    header[6] = 2;
    const bytes = Uint8Array.from([...header, ...firstControl, ...image, ...secondControl, ...comment, ...image, 0x3b]);
    const { gif } = parseGifStructure(bytes);
    const secondOffset = header.length + firstControl.length + image.length;
    expect(gif.durationCentiseconds).toBe(38);
    expect(gif.frames[1]).toMatchObject({ controlOffset: secondOffset, offset: secondOffset + secondControl.length + comment.length,
      endOffset: bytes.length - 1, startCentiseconds: 13, delayCentiseconds: 25, left: 1 });
    const patch = buildGifFramePatch(new Blob([bytes]), bytes, gif.frames[1]);
    expect(patch).not.toBeNull();
    const patchBytes = new Uint8Array(await patch!.arrayBuffer());
    const { gif: cropped } = parseGifStructure(patchBytes);
    expect(cropped).toMatchObject({ screenWidth: 1, screenHeight: 1, frameCount: 1, commentCount: 0 });
    expect(cropped.frames[0]).toMatchObject({ left: 0, top: 0, transparentFlag: true, delayCentiseconds: 25 });
    expect(patchBytes.subarray(19, 27)).toEqual(secondControl);
    expect(patchBytes.subarray(cropped.frames[0].dataOffset, -1)).toEqual(image.subarray(10));
  });

  it("parses a BMP BITMAPINFOHEADER", () => {
    const b: number[] = [];
    b.push(0x42, 0x4d); // "BM"
    u32le(b, 54); // file size
    u32le(b, 0); // reserved
    u32le(b, 54); // pixel offset
    u32le(b, 40); // DIB header size
    u32le(b, 4); // width
    u32le(b, 4); // height
    b.push(0x01, 0x00); // planes
    b.push(0x18, 0x00); // bpp 24
    u32le(b, 0); // compression
    u32le(b, 0); u32le(b, 0); u32le(b, 0); u32le(b, 0); u32le(b, 0);
    const { bmp } = parseBmpStructure(new Uint8Array(b));
    expect(bmp.dibHeaderType).toBe("BITMAPINFOHEADER");
    expect(bmp.width).toBe(4);
    expect(bmp.height).toBe(4);
    expect(bmp.planes).toBe(1);
    expect(bmp.bpp).toBe(24);
    expect(bmp.compression).toBe(0);
    expect(bmp.compressionName).toContain("BI_RGB");
    expect(bmp.logicalEnd).toBe(-1); // This header-only sample has no pixel rows.
  });

  it("uses the same BMP core-header dimensions and padded pixel boundary for preview, repair and carving", () => {
    const core = Buffer.alloc(50);
    core.write("BM");
    core.writeUInt32LE(core.length, 2);
    core.writeUInt32LE(26, 10);
    core.writeUInt32LE(12, 14);
    core.writeUInt16LE(2, 18);
    core.writeUInt16LE(3, 20);
    core.writeUInt16LE(1, 22);
    core.writeUInt16LE(24, 24);
    const trailer = Buffer.from("after-BMP");
    const bytes = Buffer.concat([core, trailer]);
    expect(guessImageDimensions(bytes, "BMP")).toEqual({ width: 2, height: 3 });
    expect(parseBmpStructure(bytes).bmp).toMatchObject({ pixelOffset: 26, rowStride: 8, topDown: false, logicalEnd: 50 });
    expect(analyzeUndecodedImageBytes(bytes, "image/bmp", 0, []).trailerBytes).toEqual(trailer);
    expect(buildImageRepairCandidates(bytes, "BMP")[0].bytes).toEqual(core);
    const prefixed = Buffer.concat([Buffer.from([0xff, 0]), bytes]);
    expect(scanCarvableObjects(prefixed).find(({ label }) => label === "BMP")).toMatchObject({
      offset: 2, size: 50, extent: "exact"
    });

    // The six bytes of color values per row are insufficient without two padding bytes.
    bytes.writeUInt32LE(44, 2);
    expect(getImageLogicalEnd(bytes, "BMP")).toBe(-1);
    expect(buildImageRepairCandidates(bytes, "BMP")).toEqual([]);
    expect(parseBmpStructure(bytes).findings[0].detail).toContain("does not fit");
    const partial = parseBmpStructure(bytes).bmp;
    expect(partial.pixels).toEqual({ offset: 26, end: 42 });
    expect(partial.scanlines).toEqual({ storedRows: 2, colorBytes: 6 });
    expect(bmpScanlineAt(partial, 0)).toBeNull();
    expect(bmpScanlineAt(partial, 1)).toEqual({ y: 1, storedIndex: 1, offset: 34, colorEnd: 40, end: 42 });
    expect(scanCarvableObjects(bytes).some(({ label, extent }) => label === "BMP" && extent === "exact")).toBe(false);
    expect(findEmbeddedFileSignatures(Buffer.concat([bytes, core]), 0)).toEqual([{ label: "BMP", offset: bytes.length }]);
  });

  it("keeps the Windows row order and bounds the color masks and the DIB header", () => {
    const bytes = Buffer.alloc(74);
    bytes.write("BM");
    bytes.writeUInt32LE(bytes.length, 2);
    bytes.writeUInt32LE(66, 10);
    bytes.writeUInt32LE(40, 14);
    bytes.writeInt32LE(2, 18);
    bytes.writeInt32LE(-2, 22);
    bytes.writeUInt16LE(1, 26);
    bytes.writeUInt16LE(16, 28);
    bytes.writeUInt32LE(3, 30);
    bytes.writeUInt32LE(0xf800, 54);
    bytes.writeUInt32LE(0x07e0, 58);
    bytes.writeUInt32LE(0x001f, 62);
    bytes.set([0, 0xf8, 0xe0, 0x07], 66);
    expect(guessImageDimensions(bytes, "BMP")).toEqual({ width: 2, height: 2 });
    expect(parseBmpStructure(bytes).bmp).toMatchObject({
      topDown: true, rowStride: 4, logicalEnd: 74, colorMasks: { red: 0xf800, green: 0x07e0, blue: 0x001f, alpha: 0 }
    });
    const { bmp } = parseBmpStructure(bytes);
    const row = bmpScanlineAt(bmp, 0)!;
    expect(bmp.masks).toEqual({ offset: 54, end: 66 });
    expect(readBmpPixel(bytes, bmp, row, 0)).toMatchObject({ color: { red: 255, green: 0, blue: 0 }, offset: 66, end: 68, alpha: null });
    expect(readBmpPixel(bytes, bmp, row, 1)).toMatchObject({ color: { red: 0, green: 255, blue: 0 }, offset: 68, end: 70 });
    bytes.writeUInt32LE(0xf800, 58);
    const overlapping = parseBmpStructure(bytes).bmp;
    expect(readBmpPixel(bytes, overlapping, row, 0)).toMatchObject({ color: null, encoded: 0xf800 });
    bytes.writeUInt32LE(58, 10);
    expect(parseBmpStructure(bytes).bmp).toMatchObject({ colorMasks: null, logicalEnd: -1 });
    expect(parseBmpStructure(bytes.subarray(0, 26)).bmp).toMatchObject({ width: 0, logicalEnd: -1 });
    expect(guessImageDimensions(bytes.subarray(0, 26), "BMP")).toEqual({ width: 0, height: 0 });
  });

  it("identifies OS/2 headers without reading their compression as Windows masks", () => {
    const bytes = Buffer.alloc(86);
    bytes.write("BM");
    bytes.writeUInt32LE(bytes.length, 2);
    bytes.writeUInt32LE(78, 10);
    bytes.writeUInt32LE(64, 14);
    bytes.writeUInt32LE(2, 18);
    bytes.writeUInt32LE(1, 22);
    bytes.writeUInt16LE(1, 26);
    bytes.writeUInt16LE(24, 28);
    expect(parseBmpStructure(bytes).bmp).toMatchObject({
      dibHeaderType: "OS/2 BITMAPINFOHEADER2", width: 2, height: 1, rowStride: 8, logicalEnd: 86
    });
    bytes.writeUInt32LE(4, 30);
    expect(parseBmpStructure(bytes).bmp).toMatchObject({ compressionName: "RLE24", colorMasks: null, logicalEnd: -1 });
  });

  it("preserves a V5 profile after the padded pixel data and rejects a declared size that cuts into it", () => {
    const bytes = Buffer.alloc(150);
    bytes.write("BM");
    bytes.writeUInt32LE(bytes.length, 2);
    bytes.writeUInt32LE(138, 10);
    bytes.writeUInt32LE(124, 14);
    bytes.writeInt32LE(1, 18);
    bytes.writeInt32LE(1, 22);
    bytes.writeUInt16LE(1, 26);
    bytes.writeUInt16LE(24, 28);
    bytes.writeUInt32LE(0x4d424544, 70);
    bytes.writeUInt32LE(128, 126);
    bytes.writeUInt32LE(8, 130);
    expect(getImageLogicalEnd(bytes, "BMP")).toBe(150);
    expect(parseBmpStructure(bytes).bmp).toMatchObject({ profile: { offset: 142, end: 150, kind: "embedded" },
      pixels: { offset: 138, end: 142 } });
    bytes.writeUInt32LE(146, 2);
    expect(getImageLogicalEnd(bytes, "BMP")).toBe(-1);
    expect(parseBmpStructure(bytes).findings[0].detail).toContain("color profile");
    expect(parseBmpStructure(bytes).bmp.profile).toBeNull();
  });

  it("validates palette and compressed-data ranges within the BMP file size", () => {
    const bytes = Buffer.alloc(66);
    bytes.write("BM");
    bytes.writeUInt32LE(bytes.length, 2);
    bytes.writeUInt32LE(62, 10);
    bytes.writeUInt32LE(40, 14);
    bytes.writeInt32LE(2, 18);
    bytes.writeInt32LE(1, 22);
    bytes.writeUInt16LE(1, 26);
    bytes.writeUInt16LE(8, 28);
    bytes.writeUInt32LE(1, 30);
    bytes.writeUInt32LE(4, 34);
    bytes.writeUInt32LE(2, 46);
    bytes.set([2, 1, 0, 1], 62); // Two pixels of palette index 1, followed by end of bitmap.
    bytes.set([0x33, 0x22, 0x11, 0x99], 58);
    const { bmp } = parseBmpStructure(bytes);
    expect(bmp).toMatchObject({ compressionName: "BI_RLE8", rowStride: null, logicalEnd: 66, scanlines: null,
      pixels: { offset: 62, end: 66 }, palette: { offset: 54, end: 62, entryBytes: 4, entries: 2, declaredEntries: 2 } });
    expect(readBmpPaletteColor(bytes, bmp, 1)).toEqual({ offset: 58, end: 62, red: 0x11, green: 0x22, blue: 0x33, reserved: 0x99 });
    bytes.writeUInt32LE(3, 46);
    expect(getImageLogicalEnd(bytes, "BMP")).toBe(-1);
    expect(parseBmpStructure(bytes).bmp.palette).toMatchObject({ entries: 2, declaredEntries: 3 });
    bytes.writeUInt32LE(2, 46);
    bytes.writeUInt32LE(5, 34);
    expect(getImageLogicalEnd(bytes, "BMP")).toBe(-1);
  });

  it("reads RGBTRIPLE entries and maps packed 4-bit pixels to the display row", () => {
    const offset = 26 + 16 * 3;
    const bytes = Buffer.alloc(offset + 8);
    bytes.write("BM");
    bytes.writeUInt32LE(bytes.length, 2);
    bytes.writeUInt32LE(offset, 10);
    bytes.writeUInt32LE(12, 14);
    bytes.writeUInt16LE(3, 18);
    bytes.writeUInt16LE(2, 20);
    bytes.writeUInt16LE(1, 22);
    bytes.writeUInt16LE(4, 24);
    bytes.set([0x56, 0x34, 0x12], 26 + 3);
    bytes.set([0x12, 0xf0, 0xba, 0xad], offset + 4);
    const { bmp } = parseBmpStructure(bytes);
    expect(bmp.palette).toEqual({ offset: 26, end: offset, entryBytes: 3, entries: 16, declaredEntries: 16 });
    const row = bmpScanlineAt(bmp, 0)!;
    expect(row).toEqual({ y: 0, storedIndex: 1, offset: offset + 4, colorEnd: offset + 6, end: offset + 8 });
    const pixel = readBmpPixel(bytes, bmp, row, 0)!;
    expect(pixel).toMatchObject({ paletteIndex: 1, offset: offset + 4, end: offset + 5 });
    expect(pixel.color && formatBmpColor(pixel.color)).toBe("#123456");
    expect(readBmpPaletteColor(bytes, bmp, 1)?.reserved).toBeNull();
    expect(readBmpPixel(bytes, bmp, row, 1)).toMatchObject({ paletteIndex: 2, offset: offset + 4 });
    expect(readBmpPixel(bytes, bmp, row, 2)).toMatchObject({ paletteIndex: 15, offset: offset + 5 });
    expect(readBmpPixel(bytes, bmp, row, 3)).toBeNull();
  });

  it("parses a little-endian TIFF IFD0 with ImageWidth", () => {
    const b: number[] = [];
    str(b, "II");
    u16le(b, 42); // magic
    u32le(b, 8); // IFD0 offset
    b.push(0x01, 0x00); // entry count = 1
    u16le(b, 256); // tag 256 ImageWidth
    u16le(b, 4); // type LONG
    u32le(b, 1); // count
    u32le(b, 4); // value 4
    u32le(b, 0); // next IFD = 0
    const { tiff } = parseTiffStructure(new Uint8Array(b));
    expect(tiff.endian).toBe("little");
    expect(tiff.magic).toBe(42);
    expect(tiff.entryCount).toBe(1);
    expect(tiff.entries[0].tag).toBe(256);
    expect(tiff.entries[0].value).toBe("4");
    expect(tiff.width).toBe(4);
    expect(tiff.height).toBe(null);
  });

  it("retains complete TIFF fields when another field points beyond the file or a directory link is missing", () => {
    const bytes = Buffer.alloc(46);
    bytes.write("II");
    bytes.writeUInt16LE(42, 2);
    bytes.writeUInt32LE(8, 4);
    bytes.writeUInt16LE(3, 8);
    const fields = [
      [256, 4, 2, 0xffffffff], // Malformed width array points outside the file.
      [257, 3, 1, 37],
      [271, 2, 2, 0x585941] // "A", "Y", with nonzero bytes beyond the declared count.
    ];
    fields.forEach(([tag, type, count, value], index) => {
      const offset = 10 + index * 12;
      bytes.writeUInt16LE(tag, offset);
      bytes.writeUInt16LE(type, offset + 2);
      bytes.writeUInt32LE(count, offset + 4);
      bytes.writeUInt32LE(value, offset + 8);
    });
    const result = analyzeUndecodedImageBytes(bytes, "image/tiff", 0, []);
    expect(guessImageDimensions(bytes, "TIFF")).toEqual({ width: 0, height: 37 });
    expect(result.formatLayer).toMatchObject({
      format: "TIFF", tiff: { width: null, height: 37, entryCount: 3, declaredEntryCount: 3, nextIfdOffset: null }
    });
    const { findings, tiff } = parseTiffStructure(bytes);
    expect(tiff.entries).toMatchObject([{ issue: "out-of-range", value: null }, { value: "37" }, { value: "AY" }]);
    expect(findings.map(({ title }) => title)).toEqual(["TIFF directory truncated", "TIFF value offset out of range"]);
    expect(parseTiffStructure(bytes.subarray(0, 39)).tiff).toMatchObject({ entryCount: 2, declaredEntryCount: 3 });
  });

  it("formats inline big-endian arrays and bounds the size of external TIFF value previews", () => {
    const bytes = Buffer.alloc(256, 0);
    bytes.write("MM");
    bytes.writeUInt16BE(42, 2);
    bytes.writeUInt32BE(8, 4);
    bytes.writeUInt16BE(4, 8);
    const entries = [[258, 3, 2], [270, 2, 180], [282, 5, 1], [65000, 8, 2]];
    entries.forEach(([tag, type, count], index) => {
      const offset = 10 + index * 12;
      bytes.writeUInt16BE(tag, offset);
      bytes.writeUInt16BE(type, offset + 2);
      bytes.writeUInt32BE(count, offset + 4);
    });
    bytes.set([0, 8, 0, 16], 18);
    bytes.writeUInt32BE(66, 30);
    bytes.writeUInt32BE(246, 42);
    bytes.writeInt16BE(-15, 54);
    bytes.writeInt16BE(7, 56);
    bytes.fill(0x41, 66, 246);
    bytes.writeUInt32BE(300, 246);
    bytes.writeUInt32BE(2, 250);
    const { tiff, findings } = parseTiffStructure(bytes);
    expect(tiff.endian).toBe("big");
    expect(tiff.entries).toMatchObject([
      { value: "8, 16", previewLimited: false },
      { value: "A".repeat(160), previewLimited: true },
      { value: "300/2", previewLimited: false },
      { type: "SSHORT", value: "-15, 7" }
    ]);
    expect(findings).toEqual([]);
  });

  it("indexes linked TIFF directories once and locates exact field and external value ranges", () => {
    const bytes = Buffer.alloc(352).subarray(7);
    bytes.write("II");
    bytes.writeUInt16LE(42, 2);
    bytes.writeUInt32LE(8, 4);
    const writeDirectory = (offset: number, fields: number[][], next = 0) => {
      bytes.writeUInt16LE(fields.length, offset);
      for (const [index, [tag, type, count, value]] of fields.entries()) {
        const position = offset + 2 + 12 * index;
        bytes.writeUInt16LE(tag, position);
        bytes.writeUInt16LE(type, position + 2);
        bytes.writeUInt32LE(count, position + 4);
        bytes.writeUInt32LE(value, position + 8);
      }
      bytes.writeUInt32LE(next, offset + 2 + 12 * fields.length);
    };
    writeDirectory(8, [[256, 4, 1, 640], [330, 13, 2, 180], [34665, 4, 1, 96], [34853, 4, 1, 128]], 64);
    writeDirectory(64, [[256, 4, 1, 80]], 8);
    writeDirectory(96, [[36867, 2, 20, 280], [40965, 4, 1, 152]]);
    writeDirectory(128, [[1, 2, 2, 0x4e]]);
    writeDirectory(152, [[1, 2, 4, 0x00383952]]);
    bytes.writeUInt32LE(210, 180);
    bytes.writeUInt32LE(232, 184);
    writeDirectory(210, [[34665, 4, 1, 96]]);
    writeDirectory(232, [[34665, 4, 1, 0xffff]]);
    bytes.write("2026:12:05 15:22:34\0", 280);

    const { tiff, findings } = parseTiffStructure(bytes);
    expect(tiff.directories.map(record => record.offset)).toEqual([8, 64, 210, 232, 96, 128, 152]);
    expect(tiff.directories[0].links).toEqual([{ kind: "next", target: 64 },
      { kind: "subifd", target: 210, fieldOffset: 22 }, { kind: "subifd", target: 232, fieldOffset: 22 },
      { kind: "exif", target: 96, fieldOffset: 34 }, { kind: "gps", target: 128, fieldOffset: 46 }]);
    expect(findings.map(({ title }) => title)).toEqual(["TIFF linked directory out of range", "TIFF directory cycle"]);
    const exif = openTiffDirectory(bytes, tiff.directories[4])!;
    const gps = openTiffDirectory(bytes, tiff.directories[5])!;
    const interop = openTiffDirectory(bytes, tiff.directories[6])!;
    expect(exif.find("DATETIME")).toEqual([0]);
    expect(exif.find("0X9003")).toEqual([0]);
    expect(exif.find("@299")).toEqual([0]);
    expect(exif.find("@0X69")).toEqual([0]);
    expect(exif.find("@300")).toEqual([]);
    expect(exif.read(0)).toMatchObject({ offset: 98, tagName: "DateTimeOriginal", value: "2026:12:05 15:22:34", valueRange: { offset: 280, end: 300 } });
    expect(gps.read(0)).toMatchObject({ tagName: "GPSLatitudeRef", value: "N" });
    expect(interop.read(0)).toMatchObject({ tagName: "InteroperabilityIndex", value: "R98" });
  });

  it("keeps report previews bounded while allowing all readable fields in an indexed directory", () => {
    const count = 650;
    const bytes = Buffer.alloc(14 + 12 * count);
    bytes.write("MM");
    bytes.writeUInt16BE(42, 2);
    bytes.writeUInt32BE(8, 4);
    bytes.writeUInt16BE(count, 8);
    for (let index = 0; index < count; index += 1) {
      const offset = 10 + 12 * index;
      bytes.writeUInt16BE(53200 + index, offset);
      bytes.writeUInt16BE(4, offset + 2);
      bytes.writeUInt32BE(1, offset + 4);
      bytes.writeUInt32BE(index, offset + 8);
    }
    const { tiff } = parseTiffStructure(bytes);
    expect(tiff.entries).toHaveLength(512);
    expect(tiff.directories[0].entryCount).toBe(650);
    const directory = openTiffDirectory(bytes, tiff.directories[0])!;
    expect(directory.find("#650")).toEqual([649]);
    expect(directory.read(649)).toMatchObject({ tag: 53849, value: "649", offset: 7798, valueRange: { offset: 7806, end: 7810 } });
    expect(directory.read(650)).toBeNull();
  });

  it("reports a partial TIFF directory index when a long chain reaches the scan limit", () => {
    const bytes = Buffer.alloc(8 + 18 * 260);
    bytes.write("II");
    bytes.writeUInt16LE(42, 2);
    bytes.writeUInt32LE(8, 4);
    for (let index = 0; index < 260; index += 1) {
      const offset = 8 + 18 * index;
      bytes.writeUInt16LE(1, offset);
      bytes.writeUInt16LE(256, offset + 2);
      bytes.writeUInt16LE(4, offset + 4);
      bytes.writeUInt32LE(1, offset + 6);
      bytes.writeUInt32LE(index + 1, offset + 10);
      if (index < 259) bytes.writeUInt32LE(offset + 18, offset + 14);
    }
    const { tiff } = parseTiffStructure(bytes);
    expect(tiff.directoryLimitReached).toBe(true);
    expect(tiff.directories).toHaveLength(256);
    expect(tiff.referencedExtent).toEqual({ status: "unresolved", reason: "limit" });
    const last = tiff.directories.at(-1)!;
    expect(last.nextIfdOffset).toBe(8 + 18 * 256);
    expect(openTiffDirectory(bytes, last)?.read(0)).toMatchObject({ value: "256" });
  });

  function tiffWithReferencedRanges() {
    const text = Buffer.from("plain TIFF tail\n末端文本");
    const bytes = Buffer.alloc(304 + text.length);
    bytes.write("II");
    bytes.writeUInt16LE(42, 2);
    bytes.writeUInt32LE(8, 4);
    const write = (offset: number, fields: number[][]) => {
      bytes.writeUInt16LE(fields.length, offset);
      fields.forEach(([tag, type, count, value], index) => {
        const field = offset + 2 + 12 * index;
        bytes.writeUInt16LE(tag, field);
        bytes.writeUInt16LE(type, field + 2);
        bytes.writeUInt32LE(count, field + 4);
        bytes.writeUInt32LE(value, field + 8);
      });
    };
    write(8, [[270, 2, 7, 252], [273, 4, 1, 200], [279, 4, 1, 10], [288, 4, 1, 296],
      [289, 4, 1, 8], [34665, 4, 1, 120], [64000, 13, 1, 120]]);
    write(120, [[513, 4, 1, 240], [514, 4, 1, 8]]);
    bytes.write("office\0", 252);
    text.copy(bytes, 304);
    return { bytes, text };
  }

  it("bounds a TIFF candidate after the last known reference, including shared IFDs and free space", () => {
    const { bytes, text } = tiffWithReferencedRanges();
    const checked = analyzeUndecodedImageBytes(bytes, "image/tiff", {}, []);
    expect(checked.formatLayer).toMatchObject({
      format: "TIFF", tiff: { referencedExtent: { status: "resolved", end: 304, trailingBytes: text.length } }
    });
    expect(checked.trailerBytes).toHaveLength(0);
    expect(getImageLogicalEnd(bytes, "TIFF")).toBe(-1);
    expect(parseTiffStructure(bytes.subarray(0, 304)).tiff.referencedExtent)
      .toEqual({ status: "resolved", end: 304, trailingBytes: 0 });
  });

  it("reuses TIFF file evidence for page analysis while keeping original payload ranges", () => {
    const { bytes: tiff } = tiffWithReferencedRanges();
    const bitmap = Buffer.from("424d32000000000000001a0000000c0000000200030001001800" + "00".repeat(24), "hex");
    const bytes = Buffer.concat([tiff, bitmap]);
    const pixels = { data: new Uint8ClampedArray(32 * 32 * 4).fill(255), width: 32, height: 32 };
    const exif = { Make: "Fixture" };
    const ready = analyzeImageBasics(bytes, "image/tiff", exif).tiffHidden!;
    expect(ready.file.hiddenPayloads).toContainEqual(expect.objectContaining({ label: "BMP", offset: tiff.length, size: bitmap.length }));
    expect(ready.file.hiddenPayloads.every(payload => !("bytes" in payload))).toBe(true);
    const full = analyzeImagePixels(bytes, "image/tiff", pixels, exif);
    const page = analyzeTiffHiddenPixels(ready.file, pixels);
    expect(page).toEqual({
      findings: full.findings, hiddenRows: full.hiddenRows, lsbCandidates: full.lsbCandidates,
      hiddenPayloads: full.hiddenPayloads.filter(payload => payload.offsetBasis === "lsb-stream")
    });
    const fileOnly = analyzeUndecodedImageBytes(bytes, "image/tiff", exif, [["Original container", "failed"]]);
    expect(ready.noPixels).toEqual({ findings: fileOnly.findings, hiddenRows: fileOnly.hiddenRows });
    expect(fileOnly.hiddenPayloads.find(payload => payload.offset === tiff.length)?.bytes).toEqual(bitmap);
  });

  it.each([
    ["cycle", (bytes: Buffer) => bytes.writeUInt32LE(8, 90)],
    ["directory", (bytes: Buffer) => bytes.writeUInt32LE(0xffff, 146)],
    ["range", (bytes: Buffer) => bytes.writeUInt32LE(999, 66)],
    ["field", (bytes: Buffer) => bytes.writeUInt32LE(0xffffff, 18)],
    ["unsupported-offsets", (bytes: Buffer) => bytes.writeUInt16LE(519, 10)],
  ] as const)("withholds TIFF candidates when references fail (%s)", (reason, change) => {
    const { bytes } = tiffWithReferencedRanges();
    change(bytes);
    expect(parseTiffStructure(bytes).tiff.referencedExtent).toEqual({ status: "unresolved", reason });
  });

  it("preserves the raw image trailer even when it contains a complete file", () => {
    const original = Buffer.from("424d32000000000000001a0000000c0000000200030001001800" + "00".repeat(24), "hex");
    const remainder = Buffer.from("retained raw bytes");
    for (const prefix of [Buffer.alloc(0), Buffer.from("padding before image")]) {
      const trailer = Buffer.concat([prefix, original, remainder]);
      const result = analyzeUndecodedImageBytes(Buffer.concat([original, trailer]), "image/bmp", 0, []);
      expect(result.trailerBytes).toEqual(trailer);
      expect(result.hiddenPayloads).toMatchObject([
        { source: "Container trailer", label: "Trailer Binary", offset: original.length, bytes: trailer, size: trailer.length },
        { source: "Embedded in trailer", label: "BMP", offset: original.length + prefix.length, bytes: original, size: original.length }
      ]);
    }
    const result = analyzeUndecodedImageBytes(Buffer.concat([original, original]), "image/bmp", 0, []);
    expect(result.hiddenPayloads).toMatchObject([{ label: "Trailer BMP", bytes: original, size: original.length }]);
    expect(result.hiddenPayloads).toHaveLength(1);
  });

  it("parses a minimal HEIF/AVIF ftyp with meta/mdia/ispe", () => {
    // ISO-BMFF (HEIF/AVIF) box sizes, version/flags, and ispe dimensions are
    // big-endian.
    const b: number[] = [];
    u32be(b, 20); // ftyp box size
    str(b, "ftyp");
    str(b, "avif"); // major brand
    u32be(b, 0); // minor version
    str(b, "avif"); // compatible brand
    u32be(b, 8); str(b, "meta"); // meta box (8 bytes)
    u32be(b, 8); str(b, "mdia"); // mdia box (8 bytes)
    u32be(b, 20); str(b, "ispe"); // ispe box: 8 header + 12 payload
    b.push(0, 0, 0, 0); // version/flags
    u32be(b, 8); // image_width
    u32be(b, 6); // image_height
    const { heif } = parseHeifStructure(new Uint8Array(b));
    expect(heif.majorBrand).toBe("avif");
    expect(heif.minorVersion).toBe(0);
    expect(heif.compatibleBrands).toContain("avif");
    expect(heif.hasMeta).toBe(true);
    expect(heif.hasMdia).toBe(true);
    expect(heif.width).toBe(8);
    expect(heif.height).toBe(6);
  });

  it("parses a baseline JPEG marker stream with JFIF and SOF", () => {
    const b: number[] = [];
    b.push(0xff, 0xd8); // SOI
    b.push(0xff, 0xe0); // APP0
    b.push(0x00, 0x10); // length 16
    str(b, "JFIF\0");
    b.push(0x01, 0x01); // version 1.1
    b.push(0x01); // units
    b.push(0x00, 0x48, 0x00, 0x48); // 72x72
    b.push(0x00, 0x00); // thumbnail
    b.push(0xff, 0xc0); // SOF0
    b.push(0x00, 0x11); // length 17
    b.push(0x08); // precision
    b.push(0x00, 0x04); // height 4
    b.push(0x00, 0x04); // width 4
    b.push(0x03); // components
    b.push(0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01);
    b.push(0xff, 0xda); // SOS
    b.push(0x00, 0x08);
    b.push(0x01, 0x01, 0x00, 0x00, 0x3f, 0x00);
    b.push(0xff, 0xd9); // EOI
    const { jpeg } = parseJpegStructure(new Uint8Array(b));
    expect(jpeg.app0?.version).toBe("1.1");
    expect(jpeg.app0?.density).toBe("72×72 DPI");
    expect(jpeg.hasThumbnail).toBe(false);
    expect(jpeg.sof?.width).toBe(4);
    expect(jpeg.sof?.height).toBe(4);
    expect(jpeg.sof?.components).toBe(3);
    expect(jpeg.markers.some((m) => m.label === "APP0")).toBe(true);
    expect(jpeg.markers.some((m) => m.label === "SOF")).toBe(true);
    expect(jpeg.hasExif).toBe(false);
    expect(jpeg.hasAdobe).toBe(null);
  });

  it("locates the main JPEG EOI through APP data, byte stuffing and progressive scans", () => {
    const scanHeader = [0xff, 0xda, 0, 8, 1, 1, 0, 0, 0x3f, 0];
    const image = Uint8Array.from([
      0xff, 0xd8, 0xff, 0xe1, 0, 6, 0xff, 0xd8, 0xff, 0xd9, // Bytes inside a length-delimited APP1 payload.
      ...scanHeader, 0x12, 0xff, 0x00, 0xd9, 0xff, 0xd0, 0x20,
      ...scanHeader, 0x30, 0xff, 0xff, 0xd9
    ]);
    const appended = Uint8Array.of(0x58, 0xff, 0xd9, 0x59);
    assertImageBoundary("JPEG", "image/jpeg", image, appended);
    const { jpeg } = parseJpegStructure(Uint8Array.from([...image, ...appended]));
    expect(jpeg.logicalEnd).toBe(image.length);
    expect(jpeg.markers.map((marker) => marker.label)).toEqual(["SOI", "APP1", "SOS", "RST0", "SOS", "EOI"]);
    expect(jpeg.markers[0]).toMatchObject({ offset: 0, dataOffset: 2, endOffset: 2 });
    expect(jpeg.markers[2]).toMatchObject({ offset: 10, dataOffset: 14, endOffset: 20 });
    expect(jpeg.markers.at(-1)?.offset).toBe(image.length - 2);
  });

  describe("JPEG embedded thumbnails and markers", () => {
    const segment = (marker: number, payload: Buffer) => {
      const header = Buffer.from([0xff, marker, 0, 0]);
      header.writeUInt16BE(payload.length + 2, 2);
      return Buffer.concat([header, payload]);
    };
    const image = (...markers: Buffer[]) => Buffer.concat([Buffer.from([0xff, 0xd8]), ...markers, Buffer.from([0xff, 0xd9])]);
    const miniature = image(segment(0xc0, Buffer.from([8, 0, 2, 0, 3, 1, 1, 0x11, 0])));

    const exif = (littleEndian: boolean, length: number) => {
      const tiff = Buffer.alloc(56);
      tiff.write(littleEndian ? "II" : "MM");
      const view = new DataView(tiff.buffer, tiff.byteOffset, tiff.byteLength);
      view.setUint16(2, 42, littleEndian);
      view.setUint32(4, 8, littleEndian);
      view.setUint32(10, 14, littleEndian);
      view.setUint16(14, 3, littleEndian);
      for (const [index, tag, type, value] of [[16, 259, 3, 6], [28, 513, 4, 56], [40, 514, 4, length]]) {
        view.setUint16(index, tag, littleEndian);
        view.setUint16(index + 2, type, littleEndian);
        view.setUint32(index + 4, 1, littleEndian);
        if (type === 3) view.setUint16(index + 8, value, littleEndian);
        else view.setUint32(index + 8, value, littleEndian);
      }
      return segment(0xe1, Buffer.concat([Buffer.from("Exif\0\0"), tiff, miniature]));
    };

    it("keeps RGB and indexed bytes within their JFIF and JFXX markers", () => {
      const jfif = segment(0xe0, Buffer.concat([Buffer.from("JFIF\0"), Buffer.from([1, 2, 0, 0, 1, 0, 1, 1, 1, 255, 0, 0])]));
      const palette = Buffer.alloc(768);
      palette.set([0, 255, 0], 9);
      palette.set([0, 0, 255], 21);
      const jfxx = segment(0xe0, Buffer.concat([Buffer.from("JFXX\0"), Buffer.of(0x11, 2, 1), palette, Buffer.of(3, 7)]));
      const jfxxRgb = segment(0xe0, Buffer.concat([Buffer.from("JFXX\0"), Buffer.of(0x13, 1, 1, 32, 64, 128)]));
      const bytes = image(jfif, jfxx, jfxxRgb);
      const { jpeg } = parseJpegStructure(bytes);
      expect(jpeg.thumbnailCount).toBe(3);
      const first = jpeg.markers[1].thumbnail!;
      const second = jpeg.markers[2].thumbnail!;
      expect(first).toEqual({ encoding: "rgb", width: 1, height: 1, offset: 20, dataOffset: 20, endOffset: 23 });
      const paletteOffset = 2 + jfif.length + 12;
      expect(second).toEqual({ encoding: "indexed", width: 2, height: 1, offset: paletteOffset,
        dataOffset: paletteOffset + 768, endOffset: paletteOffset + 770 });
      expect(bytes.subarray(second.offset, second.endOffset)).toEqual(Buffer.concat([palette, Buffer.of(3, 7)]));
      expect(Array.from(renderJpegThumbnailPixels(bytes, first)!)).toEqual([255, 0, 0, 255]);
      expect(Array.from(renderJpegThumbnailPixels(bytes, second)!)).toEqual([0, 255, 0, 255, 0, 0, 255, 255]);
      expect(Array.from(renderJpegThumbnailPixels(bytes, jpeg.markers[3].thumbnail!)!)).toEqual([32, 64, 128, 255]);
    });

    it.each([true, false])("reads the Exif IFD1 range with little-endian = %s", littleEndian => {
      const bytes = image(exif(littleEndian, miniature.length));
      const { jpeg } = parseJpegStructure(bytes);
      const thumbnail = jpeg.markers[1].thumbnail!;
      expect(thumbnail).toMatchObject({ encoding: "jpeg", offset: 68, dataOffset: 68, width: 3, height: 2 });
      expect(bytes.subarray(thumbnail.offset, thumbnail.endOffset)).toEqual(miniature);
    });

    it("requires JPEG thumbnails to end within the declaration and ignores unrelated APP1 text", () => {
      const jfxx = (payload: Buffer) => segment(0xe0, Buffer.concat([Buffer.from("JFXX\0"), Buffer.of(0x10), payload]));
      const { jpeg } = parseJpegStructure(image(exif(true, miniature.length + 2), jfxx(miniature),
        jfxx(miniature.subarray(0, -2)), segment(0xe1, Buffer.from("http example"))));
      expect(jpeg.markers[1]).toMatchObject({ detail: "EXIF", invalidThumbnail: true });
      expect(jpeg.markers[2].thumbnail).toMatchObject({ encoding: "jpeg", width: 3, height: 2 });
      expect(jpeg.markers[3]).toMatchObject({ detail: "JFXX", invalidThumbnail: true });
      expect(jpeg.thumbnailCount).toBe(1);
      expect(jpeg.hasXmp).toBe(false);
      const xmp = parseJpegStructure(image(segment(0xe1, Buffer.from("http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>"))));
      expect(xmp.jpeg).toMatchObject({ hasXmp: true });
      expect(xmp.jpeg.markers[1]).toMatchObject({ detail: "XMP" });
    });

    it("keeps full counts when the marker directory reaches its display limit", () => {
      const com = segment(0xfe, Buffer.from("comment"));
      const { jpeg, findings } = parseJpegStructure(image(...Array<Buffer>(10_100).fill(com)));
      expect(jpeg.markers).toHaveLength(10_000);
      expect(jpeg.markerCount).toBe(10_102);
      expect(jpeg.commentCount).toBe(10_100);
      expect(findings).toContainEqual(expect.objectContaining({ title: "JPEG marker list limited" }));
    });
  });

  it("separates a missing final marker from a truncated segment or data sub-block", () => {
    const jpeg = Uint8Array.of(0xff, 0xd8, 0xff, 0xe0, 0, 8, 0x41, 0xff, 0xd9);
    const gif = Uint8Array.from([...minimalGif.subarray(0, 19), 0x21, 0xfe, 12, 0x41, 0x3b]);
    for (const [format, bytes, mime] of [["JPEG", jpeg, "image/jpeg"], ["GIF", gif, "image/gif"]] as const) {
      expect(getImageLogicalEnd(bytes, format)).toBe(-1);
      expect(buildImageRepairCandidates(bytes, format).some(({ label }) => label.startsWith("Appended"))).toBe(false);
      expect(analyzeUndecodedImageBytes(bytes, mime, {}, []).rows).toContainEqual(["Trailing bytes", "--"]);
    }
    expect(buildImageRepairCandidates(minimalGif.subarray(0, -1), "GIF")[0].bytes).toEqual(minimalGif);
    const jpegWithoutEoi = Uint8Array.of(0xff, 0xd8, 0xff, 0xfe, 0, 3, 0x41);
    expect(buildImageRepairCandidates(jpegWithoutEoi, "JPEG")[0].bytes).toEqual(Uint8Array.of(...jpegWithoutEoi, 0xff, 0xd9));
  });

  it("reads lossy and lossless WebP dimensions within their bitstream chunks", () => {
    const lossy = webpFile(webpChunk("VP8 ", Uint8Array.of(0, 0, 0, 0x9d, 1, 0x2a, 0xf0, 0x80, 0xc0, 0xc0)));
    const lossless = webpFile(webpChunk("VP8L", losslessHeader(240, 192, true)));
    for (const bytes of [lossy, lossless]) {
      expect(guessImageDimensions(bytes, "WEBP")).toEqual({ width: 240, height: 192 });
      expect(parseWebpStructure(bytes).webp).toMatchObject({ canvasWidth: 240, canvasHeight: 192, logicalEnd: bytes.length });
    }
    expect(parseWebpStructure(lossless).webp.hasAlpha).toBe(true);
    const short = webpFile(webpChunk("VP8L", losslessHeader(240, 192).subarray(0, 4)));
    const withTrailer = Buffer.concat([short, Buffer.from([0x80, 0, 0, 0])]);
    expect(guessImageDimensions(withTrailer, "WEBP")).toEqual({ width: 0, height: 0 });
  });

  it("separates WebP declared features from observed chunks and keeps a fake EXIF block in the trailer", () => {
    const flags = Uint8Array.of(0x2e, 0, 0, 0, 3, 0, 0, 3, 0, 0);
    const image = webpFile(webpChunk("VP8X", flags), webpChunk("VP8L", losslessHeader(4, 4)));
    const tiff = Uint8Array.of(0x49, 0x49, 0x2a, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    const trailer = webpChunk("EXIF", tiff);
    assertImageBoundary("WEBP", "image/webp", image, trailer);
    const combined = Buffer.concat([image, trailer]);
    const parsed = parseWebpStructure(combined);
    expect(parsed.webp).toMatchObject({ chunkCount: 2, hasExif: false, hasIcc: false, hasXmp: false, isAnimation: false, declaredFeatures: ["ICC", "EXIF", "XMP", "Animation"] });
    expect(parsed.findings.some((item) => item.title === "WEBP feature flags differ from data")).toBe(true);
    expect(getWebpExifPayload(combined)).toBeUndefined();

    const withExif = webpFile(webpChunk("VP8L", losslessHeader(4, 4)), webpChunk("EXIF", Buffer.concat([Buffer.from("Exif\0\0"), tiff])));
    expect(parseWebpStructure(withExif).webp.hasExif).toBe(true);
    expect(Array.from(getWebpExifPayload(withExif) ?? [])).toEqual(Array.from(tiff));
  });

  it("requires an even RIFF range enclosing complete chunks and their pad bytes", () => {
    const image = webpFile(webpChunk("VP8L", losslessHeader(4, 4)));
    for (const size of [0, 5, 12, image.length - 6]) {
      const damaged = Buffer.from(image);
      damaged.writeUInt32LE(size, 4);
      expect(getImageLogicalEnd(damaged, "WEBP")).toBe(-1);
      expect(buildImageRepairCandidates(damaged, "WEBP").some(({ label }) => label === "Trimmed at logical image end")).toBe(false);
      expect(scanCarvableObjects(damaged).find(({ label }) => label === "WEBP")?.extent).not.toBe("exact");
    }
    const nonzeroPad = Buffer.from(image);
    nonzeroPad[nonzeroPad.length - 1] = 0x22;
    expect(parseWebpStructure(nonzeroPad).findings.some(({ title }) => title === "WEBP nonzero padding")).toBe(true);
    expect(getImageLogicalEnd(nonzeroPad, "WEBP")).toBe(image.length);
  });

  it("reads in-range animation timing and excludes frames with malformed image subchunks", () => {
    const canvas = webpChunk("VP8X", Uint8Array.of(0x12, 0, 0, 0, 7, 0, 0, 7, 0, 0));
    const animation = webpChunk("ANIM", Uint8Array.of(0x23, 0x45, 0x67, 0x89, 2, 0));
    const frameHeader = Uint8Array.of(1, 0, 0, 2, 0, 0, 2, 0, 0, 1, 0, 0, 42, 0, 0, 3);
    const payload = webpChunk("VP8L", losslessHeader(3, 2, true));
    const valid = webpChunk("ANMF", Buffer.concat([frameHeader, payload]));
    const invalid = webpChunk("ANMF", Buffer.concat([frameHeader, payload.subarray(0, -2)]));
    const bytes = webpFile(canvas, animation, valid, invalid, valid);
    const { webp } = parseWebpStructure(bytes);
    expect(webp).toMatchObject({ logicalEnd: bytes.length, isAnimation: true, loopCount: 2, frameCount: 2, invalidFrameCount: 1,
      durationMs: 84, hasAlpha: true, backgroundRgba: "#67452389" });
    expect(webp.frames[0]).toMatchObject({ index: 0, startTimeMs: 0, left: 2, top: 4, width: 3, height: 2, durationMs: 42,
      blend: false, disposeToBackground: true });
    expect(webp.frames[1]).toMatchObject({ index: 2, startTimeMs: null, offset: bytes.length - valid.length, endOffset: bytes.length });
    expect(webp.chunks[3]).toMatchObject({ fourcc: "ANMF", size: invalid.length - 8,
      dataOffset: webp.chunks[3].offset + 8, endOffset: webp.frames[1].offset });
  });

  it("separates odd RIFF padding and rebuilds a standalone frame with its alpha and color profile", async () => {
    const canvas = webpChunk("VP8X", Uint8Array.of(0x32, 0, 0, 0, 1, 0, 0, 1, 0, 0));
    const profile = webpChunk("ICCP", Uint8Array.of(1, 2, 3));
    const animation = webpChunk("ANIM", new Uint8Array(6));
    const frameHeader = Uint8Array.of(0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 42, 0, 0, 0);
    const alpha = webpChunk("ALPH", Uint8Array.of(0, 0, 0, 0, 0));
    const bitstream = webpChunk("VP8 ", Uint8Array.of(0, 0, 0, 0x9d, 1, 0x2a, 2, 0, 2, 0));
    const ancillary = webpChunk("TEST", Uint8Array.of(0x73));
    const frame = webpChunk("ANMF", Buffer.concat([frameHeader, alpha, bitstream, ancillary]));
    const bytes = webpFile(canvas, profile, animation, frame);
    const { webp } = parseWebpStructure(bytes);
    const color = webp.chunks[1];
    expect(color.endOffset - color.dataEnd).toBe(1);
    expect(bytes.subarray(color.dataOffset, color.dataEnd)).toEqual(Buffer.of(1, 2, 3));
    expect(bytes.subarray(webp.frames[0].alpha!.offset, webp.frames[0].alpha!.endOffset)).toEqual(alpha);
    const patch = buildWebpFramePatch(new Blob([new Uint8Array(bytes)]), webp.frames[0], color)!;
    expect(Buffer.from(await patch.arrayBuffer())).toEqual(webpFile(
      webpChunk("VP8X", Uint8Array.of(0x30, 0, 0, 0, 1, 0, 0, 1, 0, 0)), profile, alpha, bitstream
    ));
    expect(parseWebpStructure(webpFile(canvas, animation,
      webpChunk("ANMF", Buffer.concat([frameHeader, bitstream, alpha])))).webp.invalidFrameCount).toBe(1);
  });

  it("keeps the parsed counts and timings when the WebP directories reach their index limits", () => {
    const canvas = webpChunk("VP8X", Uint8Array.of(2, 0, 0, 0, 1, 0, 0, 1, 0, 0));
    const animation = webpChunk("ANIM", new Uint8Array(6));
    const frameHeader = Uint8Array.of(0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 6, 0, 0, 0);
    const frame = webpChunk("ANMF", Buffer.concat([frameHeader, webpChunk("VP8L", losslessHeader(2, 2))]));
    const bytes = webpFile(canvas, animation, ...Array<Buffer>(10_005).fill(frame));
    const { webp } = parseWebpStructure(bytes);
    expect(webp).toMatchObject({ frameCount: 10_005, chunkCount: 10_007, durationMs: 60_030 });
    expect(webp.frames).toHaveLength(10_000);
    expect(webp.chunks).toHaveLength(10_000);
    expect(webp.frames.at(-1)?.startTimeMs).toBe(59_994);
  });

  it("buildFormatLayer dispatches to the correct variant and returns null for unknown formats", () => {
    const gifBytes = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0xf7, 0, 0]);
    const gifLayer = buildFormatLayer(gifBytes, "GIF");
    expect(gifLayer).not.toBeNull();
    expect(gifLayer?.format).toBe("GIF");
    if (gifLayer?.format === "GIF") expect(gifLayer.gif.frameCount).toBe(0);

    const unknown = buildFormatLayer(gifBytes, "ICO");
    expect(unknown).toBeNull();
  });
});
