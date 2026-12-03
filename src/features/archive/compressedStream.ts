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

import { Gunzip, Unzlib } from "fflate";

const INPUT_CHUNK_BYTES = 16 * 1024;

/** Returns null when the stream exceeds the caller's decoded-byte budget. */
export function inflateCompressedStream(bytes: Uint8Array, kind: "gzip" | "zlib", maxBytes: number): Uint8Array | null {
  const chunks: Uint8Array[] = [];
  let length = 0;
  const onData = (chunk: Uint8Array) => {
    length += chunk.length;
    if (length <= maxBytes && chunk.length) chunks.push(chunk);
  };
  const inflater = kind === "gzip" ? new Gunzip(onData) : new Unzlib(onData);
  for (let offset = 0; offset < bytes.length; offset += INPUT_CHUNK_BYTES) {
    const end = Math.min(offset + INPUT_CHUNK_BYTES, bytes.length);
    inflater.push(bytes.subarray(offset, end), end === bytes.length);
    if (length > maxBytes) return null;
  }
  if (chunks.length === 1) return chunks[0];
  const expanded = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    expanded.set(chunk, offset);
    offset += chunk.length;
  }
  return expanded;
}
