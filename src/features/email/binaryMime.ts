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

const ascii = new TextDecoder("latin1");
const encoder = new TextEncoder();
const transferHeader = encoder.encode("content-transfer-encoding");
const binaryHeader = /^(content-transfer-encoding):[ \t]*(?:\r?\n[ \t]+)?(binary)[ \t]*(?=\r?$)/im;
const multipartHeader = /^content-type:[ \t]*multipart\/[^;\s]+([^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)/im;
const boundaryValue = /;[ \t\r\n]*boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i;
const MAX_HEADERS = 256 * 1024;
const MAX_DEPTH = 25;

type BinaryPart = { encodingStart: number; encodingEnd: number; bodyStart: number; bodyEnd: number; headerName: string };

function maybeBinary(bytes: Uint8Array) {
  for (let start = 0; start >= 0 && start < bytes.length; ) {
    if ((bytes[start] | 32) === 99 && transferHeader.every((byte, index) => byte === (bytes[start + index] | 32))) {
      const end = Math.min(start + 1024, bytes.length);
      if (binaryHeader.test(ascii.decode(bytes.subarray(start, end)))) return true;
    }
    const lf = bytes.indexOf(10, start);
    start = lf < 0 ? -1 : lf + 1;
  }
  return false;
}

function firstBodyByte(bytes: Uint8Array, start: number, end: number) {
  for (let line = start; line < Math.min(end, start + MAX_HEADERS); ) {
    const lf = bytes.indexOf(10, line);
    if (lf < 0 || lf >= end) break;
    if (lf === line || lf === line + 1 && bytes[line] === 13) return lf + 1;
    line = lf + 1;
  }
  return -1;
}

function findBinaryParts(bytes: Uint8Array) {
  const parts: BinaryPart[] = [];
  let rootTransferEncoding: string | undefined;
  const visit = (start: number, end: number, depth: number) => {
    if (depth > MAX_DEPTH) return;
    const bodyStart = firstBodyByte(bytes, start, end);
    if (bodyStart < 0) return;
    const headers = ascii.decode(bytes.subarray(start, bodyStart));
    const multipart = multipartHeader.exec(headers);
    if (!multipart) {
      const binary = binaryHeader.exec(headers);
      if (binary) {
        parts.push({ encodingStart: start + binary.index, encodingEnd: start + binary.index + binary[0].length,
          bodyStart, bodyEnd: end, headerName: binary[1] });
        if (depth === 0) rootTransferEncoding = binary[2];
      }
      return;
    }
    const parameter = boundaryValue.exec(multipart[1]);
    const boundary = parameter?.[1] ?? parameter?.[2];
    if (!boundary || boundary.length > 70) return;
    const marker = encoder.encode("--" + boundary);
    let previous = -1;
    for (let line = bodyStart; line < end; ) {
      const lf = bytes.indexOf(10, line);
      const next = lf >= 0 && lf < end ? lf + 1 : end;
      const eol = next > line && bytes[next - 1] === 10 ? next - 1 : next;
      if (bytes[line] === 45 && bytes[line + 1] === 45 && eol - line >= marker.length &&
        marker.every((byte, index) => byte === bytes[line + index])) {
        let suffix = line + marker.length;
        const closing = bytes[suffix] === 45 && bytes[suffix + 1] === 45;
        if (closing) suffix += 2;
        while (suffix < eol && (bytes[suffix] === 32 || bytes[suffix] === 9)) suffix++;
        if (suffix === eol || suffix + 1 === eol && bytes[suffix] === 13) {
          if (previous >= 0) {
            // The line break immediately before a MIME delimiter belongs to the delimiter.
            let bodyEnd = line;
            if (bytes[bodyEnd - 1] === 10) bodyEnd--;
            if (bytes[bodyEnd - 1] === 13) bodyEnd--;
            visit(previous, bodyEnd, depth + 1);
          }
          if (closing) return;
          previous = next;
        }
      }
      line = next;
    }
    if (previous >= 0) visit(previous, end, depth + 1);
  };
  visit(0, bytes.length, 0);
  return { parts, rootTransferEncoding };
}

/** PostalMime normalizes pass-through line ends. Encode binary MIME payloads before that step. */
export function preserveBinaryMime(bytes: Uint8Array): { bytes: Uint8Array; rootTransferEncoding?: string } {
  if (!maybeBinary(bytes)) return { bytes };
  const { parts, rootTransferEncoding } = findBinaryParts(bytes);
  if (!parts.length) return { bytes };
  const pieces: Uint8Array[] = [];
  const blockSize = 57 * 128;
  let offset = 0;
  for (const part of parts) {
    pieces.push(bytes.subarray(offset, part.encodingStart), encoder.encode(part.headerName + ": base64"),
      bytes.subarray(part.encodingEnd, part.bodyStart));
    for (let start = part.bodyStart; start < part.bodyEnd; start += blockSize) {
      const block = bytes.subarray(start, Math.min(start + blockSize, part.bodyEnd));
      const encoded = btoa(String.fromCharCode(...block));
      pieces.push(encoder.encode(encoded.replace(/.{76}(?=.)/g, "$&\r\n") + "\r\n"));
    }
    offset = part.bodyEnd;
  }
  pieces.push(bytes.subarray(offset));
  const result = new Uint8Array(pieces.reduce((sum, piece) => sum + piece.byteLength, 0));
  let cursor = 0;
  for (const piece of pieces) {
    result.set(piece, cursor);
    cursor += piece.byteLength;
  }
  return { bytes: result, rootTransferEncoding };
}
