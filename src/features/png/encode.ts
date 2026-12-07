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

import { Zlib } from "fflate";
import { crc32 } from "../../utils/binary";

export function buildPngChunk(type: string, data: Uint8Array) {
  const output = new Uint8Array(12 + data.length);
  const view = new DataView(output.buffer);
  view.setUint32(0, data.length);
  for (let index = 0; index < 4; index += 1) output[4 + index] = type.charCodeAt(index);
  output.set(data, 8);
  view.setUint32(8 + data.length, crc32(output.subarray(4, 8 + data.length)));
  return output;
}

/** Encode unassociated 8-bit RGBA without canvas premultiplication or relabeling the source file. */
export function encodeRgbaPng(pixels: Uint8Array, width: number, height: number) {
  const header = new Uint8Array(13);
  const view = new DataView(header.buffer);
  view.setUint32(0, width);
  view.setUint32(4, height);
  header[8] = 8;
  header[9] = 6;
  const chunks: BlobPart[] = [
    Uint8Array.of(137, 80, 78, 71, 13, 10, 26, 10), buildPngChunk("IHDR", header)
  ];
  const stream = new Zlib({ level: 3 }, data => {
    if (data.length) chunks.push(buildPngChunk("IDAT", data));
  });
  const stride = width * 4;
  const rowsPerBatch = Math.max(1, Math.floor((256 * 1024) / (stride + 1)));
  for (let y = 0; y < height; y += rowsPerBatch) {
    const rows = Math.min(rowsPerBatch, height - y);
    const batch = new Uint8Array((stride + 1) * rows);
    for (let row = 0; row < rows; row += 1) {
      const source = (row + y) * stride;
      const target = row * (stride + 1);
      batch[target] = 1; // PNG Sub: subtract the preceding pixel's channel.
      batch.set(pixels.subarray(source, source + 4), target + 1);
      for (let x = 4; x < stride; x += 1) batch[target + 1 + x] = pixels[source + x] - pixels[source + x - 4];
    }
    stream.push(batch, y + rows === height);
  }
  chunks.push(buildPngChunk("IEND", new Uint8Array()));
  return new Blob(chunks, { type: "image/png" });
}
