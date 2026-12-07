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

const MAX_DECODED_BYTES = 32 * 1024 * 1024;
const COMPRESSED_CHUNK_BYTES = 16 * 1024;

function compressionFormat(coding: string) {
  if (coding === "gzip" || coding === "x-gzip") return "gzip";
  if (coding === "deflate") return "deflate";
  return null;
}

export function httpContentDecodingAvailable(codings: readonly string[]) {
  return typeof DecompressionStream !== "undefined" && codings.length > 0
    && codings.every(coding => compressionFormat(coding) !== null);
}

export class HttpDecodedSizeError extends Error {}

async function decompress(bytes: Uint8Array, format: "gzip" | "deflate", signal: AbortSignal) {
  signal.throwIfAborted();
  let offset = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      const chunk = bytes.subarray(offset, offset + COMPRESSED_CHUNK_BYTES);
      offset += chunk.length;
      controller.enqueue(chunk);
    }
  });
  const reader = stream.pipeThrough(new DecompressionStream(format), { signal }).getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_DECODED_BYTES) throw new HttpDecodedSizeError();
      parts.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  signal.throwIfAborted();
  const result = new Uint8Array(size);
  let written = 0;
  for (const part of parts) {
    result.set(part, written);
    written += part.length;
  }
  return result;
}

export async function decodeHttpContent(bytes: Uint8Array, codings: readonly string[], signal: AbortSignal) {
  if (!httpContentDecodingAvailable(codings)) throw new Error("Unsupported HTTP content encoding");
  // Content-Encoding lists transformations in the order applied by the sender.
  for (const coding of [...codings].reverse()) {
    const format = compressionFormat(coding);
    if (format) bytes = await decompress(bytes, format, signal);
  }
  return bytes;
}
