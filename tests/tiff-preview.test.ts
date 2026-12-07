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

import { deflateSync } from "node:zlib";
import { unzlibSync } from "fflate";
import { describe, expect, it } from "vitest";
import { decodeTiffRaster } from "../src/features/image/tiffPreview";
import { encodeRgbaPng } from "../src/features/png/encode";
import { parsePngFile } from "../src/features/png/parser";

type Field = [tag: number, size: 2 | 4, values: number[]];

function tiff(block: Uint8Array, overrides: Field[] = [], little = true) {
  const defaults: Field[] = [
    [256, 4, [3]], [257, 4, [1]], [258, 2, [8]], [259, 2, [1]], [262, 2, [1]],
    [273, 4, [0]], [277, 2, [1]], [278, 4, [1]], [279, 4, [block.length]]
  ];
  const fields = new Map(defaults.map(field => [field[0], field]));
  for (const field of overrides) fields.set(field[0], field);
  let storage = 14 + fields.size * 12;
  const raster = storage + [...fields.values()].reduce((total, [, size, values]) => total + (size * values.length > 4 ? size * values.length : 0), 0);
  fields.set(273, [273, 4, [raster]]);
  const bytes = new Uint8Array(raster + block.length);
  const view = new DataView(bytes.buffer);
  bytes.set(little ? [73, 73] : [77, 77]);
  view.setUint16(2, 42, little);
  view.setUint32(4, 8, little);
  view.setUint16(8, fields.size, little);
  for (const [index, [tag, size, values]] of [...fields.values()].sort((a, b) => a[0] - b[0]).entries()) {
    const field = 10 + index * 12;
    view.setUint16(field, tag, little);
    view.setUint16(field + 2, size === 2 ? 3 : 4, little);
    view.setUint32(field + 4, values.length, little);
    let position = field + 8;
    if (size * values.length > 4) {
      view.setUint32(position, storage, little);
      position = storage;
      storage += size * values.length;
    }
    values.forEach((value, component) => {
      if (size === 2) view.setUint16(position + component * size, value, little);
      else view.setUint32(position + component * size, value, little);
    });
  }
  bytes.set(block, raster);
  return bytes;
}

const gray = (...values: number[]) => values.flatMap(value => [value, value, value, 255]);
const lzw = (...codes: number[]) => Uint8Array.from(codes.map(code => code.toString(2).padStart(9, "0")).join("").match(/.{1,8}/g)!, part => parseInt(part.padEnd(8, "0"), 2));

describe("TIFF local preview", () => {
  it("decodes and rotates 8-bit RGB to the declared display orientation", async () => {
    const bytes = tiff(Uint8Array.of(255, 0, 0, 0, 255, 0, 0, 0, 255), [
      [258, 2, [8, 8, 8]], [262, 2, [2]], [274, 2, [6]], [277, 2, [3]]
    ]);
    const result = await decodeTiffRaster(bytes);
    expect([result.width, result.height]).toEqual([1, 3]);
    expect(Array.from(result.pixels)).toEqual([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255]);
  });

  it("honors packed palette samples, bilevel fill order and 16-bit associated alpha", async () => {
    const palette = Array(48).fill(0);
    palette[1] = 65535;
    palette[16 + 2] = 65535;
    palette[32 + 3] = 65535;
    const indexed = await decodeTiffRaster(tiff(Uint8Array.of(0x12, 0x30), [[258, 2, [4]], [262, 2, [3]], [320, 2, palette]]));
    expect(Array.from(indexed.pixels)).toEqual([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255]);
    const line = await decodeTiffRaster(tiff(Uint8Array.of(0b101), [[258, 2, [1]], [262, 2, [0]], [266, 2, [2]]]));
    expect(Array.from(line.pixels)).toEqual(gray(0, 255, 0));
    const wide = await decodeTiffRaster(tiff(Uint8Array.of(0x20, 0, 0x80, 0), [
      [256, 4, [1]], [258, 2, [16, 16]], [277, 2, [2]], [338, 2, [1]]
    ], false));
    expect(Array.from(wide.pixels)).toEqual([64, 64, 64, 128]);
  });

  it("decodes PackBits, TIFF LZW and Deflate with the horizontal predictor", async () => {
    const packbits = await decodeTiffRaster(tiff(Uint8Array.of(254, 0x7b), [[259, 2, [32773]]]));
    expect(Array.from(packbits.pixels)).toEqual(gray(0x7b, 0x7b, 0x7b));
    const packed = await decodeTiffRaster(tiff(lzw(256, 13, 258, 257), [[259, 2, [5]]]));
    expect(Array.from(packed.pixels)).toEqual(gray(13, 13, 13));
    const predicted = await decodeTiffRaster(tiff(deflateSync(Uint8Array.of(245, 11, 2)), [[259, 2, [8]], [317, 2, [2]]]));
    expect(Array.from(predicted.pixels)).toEqual(gray(245, 0, 2));
  });

  it("reads the selected IFD, external arrays and adjacent physical strips from a sparse Blob", async () => {
    const template = tiff(Uint8Array.of(1, 2, 3), [[257, 4, [3]], [279, 4, [3, 3, 3]]], false);
    const source = new Uint8Array(2 * 1024 * 1024);
    const directory = 65_536;
    const stripOffsets = 131_072;
    const stripSizes = 262_144;
    const raster = 1_048_576;
    const directoryEntries = new DataView(template.buffer).getUint16(8);
    source.set(template.subarray(0, 8));
    source.set(template.subarray(8, 14 + 12 * directoryEntries), directory);
    const view = new DataView(source.buffer);
    for (let index = 0; index < directoryEntries; index += 1) {
      const at = directory + 2 + index * 12;
      const tag = view.getUint16(at);
      if (tag === 273) {
        view.setUint32(at + 4, 3);
        view.setUint32(at + 8, stripOffsets);
      } else if (tag === 279) view.setUint32(at + 8, stripSizes);
    }
    [raster + 3, raster, raster + 6].forEach((start, i) => {
      view.setUint32(stripOffsets + 4 * i, start);
      view.setUint32(stripSizes + 4 * i, 3);
    });
    source.set([1, 2, 3, 4, 5, 6, 7, 8, 9], raster);
    const reads: Array<[number, number]> = [];
    class ObservedBlob extends Blob {
      override slice(start = 0, end = this.size, type?: string) {
        reads.push([start, end]);
        return super.slice(start, end, type);
      }
      override arrayBuffer(): Promise<ArrayBuffer> {
        return Promise.reject(new Error("The complete TIFF must stay unread"));
      }
    }
    const file = new ObservedBlob([source]);
    const result = await decodeTiffRaster(file, directory);
    expect(result).toEqual(await decodeTiffRaster(source, directory));
    expect(Array.from(result.pixels)).toEqual(gray(4, 5, 6, 1, 2, 3, 7, 8, 9));
    expect(reads).toEqual([
      [0, 8], [directory, directory + 2], [directory + 2, directory + 2 + directoryEntries * 12],
      [stripOffsets, stripOffsets + 12], [stripSizes, stripSizes + 12], [raster, raster + 9]
    ]);
  });

  it("rejects ambiguous, truncated and over-budget pages without rendering partial pixels", async () => {
    await expect(decodeTiffRaster(tiff(Uint8Array.of(0), [[259, 2, [4]]]))).rejects.toMatchObject({ issue: "compression", compression: 4 });
    await expect(decodeTiffRaster(tiff(Uint8Array.of(1), [[256, 4, [16384]], [257, 4, [1025]]]))).rejects.toMatchObject({ issue: "limit" });
    await expect(decodeTiffRaster(tiff(Uint8Array.of(0, 1), [[259, 2, [32773]]]))).rejects.toMatchObject({ issue: "corrupt" });
    await expect(decodeTiffRaster(tiff(lzw(256, 126, 259, 257), [[259, 2, [5]]]))).rejects.toMatchObject({ issue: "corrupt" });
    await expect(decodeTiffRaster(tiff(deflateSync(new Uint8Array(512)), [[259, 2, [8]]]))).rejects.toMatchObject({ issue: "corrupt" });
    const duplicate = tiff(Uint8Array.of(1, 2, 3));
    new DataView(duplicate.buffer).setUint16(22, 256, true);
    await expect(decodeTiffRaster(duplicate)).rejects.toMatchObject({ issue: "layout" });
  });

  it("keeps unassociated color data in a checksummed PNG representation", async () => {
    const blob = encodeRgbaPng(Uint8Array.of(200, 90, 11, 0, 20, 50, 60, 128), 2, 1);
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const parsed = parsePngFile(bytes);
    expect(parsed.chunks.map(chunk => [chunk.type, chunk.ok])).toEqual([["IHDR", true], ["IDAT", true], ["IEND", true]]);
    const data = parsed.chunks[1];
    expect(Array.from(unzlibSync(bytes.subarray(data.dataOffset, data.dataOffset + data.length)))).toEqual([1, 200, 90, 11, 0, 76, 216, 49, 128]);
  });
});
