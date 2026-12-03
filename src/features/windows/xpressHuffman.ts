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

const TABLE_BYTES = 256;
const CHUNK_BYTES = 64 * 1024;
const LOOKUP_BITS = 15;
const SYMBOL_MASK = 511;

class WordStream {
  private value = 0;
  private extraBits = 0;

  constructor(private readonly input: Uint8Array, public position: number) {}

  readByte() {
    if (this.position >= this.input.length) throw new Error("Truncated XPRESS Huffman stream.");
    return this.input[this.position++];
  }

  readWord() {
    const low = this.readByte();
    return low | (this.readByte() << 8);
  }

  startChunk() {
    const high = this.readWord();
    this.value = (high << 16) | this.readWord();
    this.extraBits = 16;
  }

  peek(width: number) {
    return width ? this.value >>> (32 - width) : 0;
  }

  consume(width: number) {
    this.value <<= width;
    this.extraBits -= width;
    if (this.extraBits < 0) {
      this.value |= this.readWord() << -this.extraBits;
      this.extraBits += 16;
    }
  }
}

function readTable(input: Uint8Array, stream: WordStream, codes: Uint16Array) {
  if (stream.position + TABLE_BYTES > input.length) throw new Error("Truncated XPRESS Huffman table.");
  const lengths = input.subarray(stream.position, stream.position + TABLE_BYTES);
  let index = 0;
  for (let width = 1; width <= LOOKUP_BITS; width++) {
    const span = 1 << (LOOKUP_BITS - width);
    for (let symbol = 0; symbol <= SYMBOL_MASK; symbol++) {
      const length = (lengths[symbol >>> 1] >>> ((symbol & 1) * 4)) & 0x0f;
      if (length !== width) continue;
      if (index + span > codes.length) throw new Error("Oversubscribed XPRESS Huffman table.");
      codes.fill((width << 9) | symbol, index, index + span);
      index += span;
    }
  }
  if (index !== codes.length) throw new Error("Incomplete XPRESS Huffman table.");
  stream.position += TABLE_BYTES;
}

function matchLength(stream: WordStream, code: number) {
  const encoded = code & 15;
  if (encoded < 15) return encoded + 3;
  const extra = stream.readByte();
  if (extra < 255) return extra + 18;
  const extended = stream.readWord();
  if (extended < 15) throw new Error("Invalid XPRESS Huffman match length.");
  return extended + 3;
}

// The caller supplies a validated, bounded output size from the outer container.
export function expandXpressHuffman(input: Uint8Array, size: number) {
  const output = new Uint8Array(size);
  const stream = new WordStream(input, 0);
  const table = new Uint16Array(1 << LOOKUP_BITS);
  let cursor = 0;
  while (cursor < size) {
    readTable(input, stream, table);
    stream.startChunk();
    const chunkEnd = Math.min(cursor + CHUNK_BYTES, size);
    while (cursor < chunkEnd) {
      const decoded = table[stream.peek(LOOKUP_BITS)];
      stream.consume(decoded >>> 9);
      const symbol = decoded & SYMBOL_MASK;
      if (symbol < 256) {
        output[cursor++] = symbol;
        continue;
      }
      const code = symbol - 256;
      const distanceBits = code >>> 4;
      const length = matchLength(stream, code);
      const distance = (1 << distanceBits) + stream.peek(distanceBits);
      stream.consume(distanceBits);
      if (distance > cursor || cursor + length > size) throw new Error("XPRESS Huffman match exceeds the output bounds.");
      for (let index = 0; index < length; index++) {
        output[cursor] = output[cursor - distance];
        cursor++;
      }
    }
  }
  return output;
}
