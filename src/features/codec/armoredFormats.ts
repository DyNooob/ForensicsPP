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

import { CodecInputError } from "./constants";

const base91Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"';
const xxAlphabet = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const uuAlphabet = "`" + Array.from({ length: 63 }, (_, offset) => String.fromCharCode(33 + offset)).join("");

export function encodeBase91(bytes: Uint8Array) {
  let buffer = 0;
  let length = 0;
  let output = "";
  for (const byte of bytes) {
    buffer |= byte << length;
    length += 8;
    if (length <= 13) continue;
    const short = (buffer & 8191) > 88;
    const value = buffer & (short ? 8191 : 16383);
    const bits = short ? 13 : 14;
    buffer >>>= bits;
    length -= bits;
    output += base91Alphabet[value % 91] + base91Alphabet[Math.floor(value / 91)];
  }
  if (length > 0) {
    output += base91Alphabet[buffer % 91];
    if (length > 7 || buffer > 90) output += base91Alphabet[Math.floor(buffer / 91)];
  }
  return output;
}

export function readBase91(input: string) {
  const text = input.replace(/\s+/g, "");
  const bytes = new Uint8Array(Math.ceil(text.length * 7 / 8));
  let pending = -1;
  let buffer = 0;
  let bits = 0;
  let offset = 0;
  for (const character of text) {
    const digit = base91Alphabet.indexOf(character);
    if (digit < 0) throw new CodecInputError("codecInvalidBase91");
    if (pending < 0) {
      pending = digit;
      continue;
    }
    const value = pending + digit * 91;
    buffer |= value << bits;
    bits += (value & 8191) > 88 ? 13 : 14;
    while (bits >= 8) {
      bytes[offset++] = buffer & 255;
      buffer >>>= 8;
      bits -= 8;
    }
    pending = -1;
  }
  if (pending >= 0) bytes[offset++] = (buffer | (pending << bits)) & 255;
  const result = bytes.subarray(0, offset);
  if (encodeBase91(result) !== text) throw new CodecInputError("codecInvalidBase91");
  return result;
}

export function encodeLineArmor(bytes: Uint8Array, variant: "uu" | "xx") {
  const alphabet = variant === "uu" ? uuAlphabet : xxAlphabet;
  const output = ["begin 644 data.bin"];
  for (let start = 0; start < bytes.length; start += 45) {
    const length = Math.min(45, bytes.length - start);
    let line = alphabet[length];
    for (let offset = 0; offset < length; offset += 3) {
      const first = bytes[start + offset];
      const second = offset + 1 < length ? bytes[start + offset + 1] : 0;
      const third = offset + 2 < length ? bytes[start + offset + 2] : 0;
      line += alphabet[first >>> 2] + alphabet[((first & 3) << 4) | (second >>> 4)] +
        alphabet[((second & 15) << 2) | (third >>> 6)] + alphabet[third & 63];
    }
    output.push(line);
  }
  output.push(alphabet[0], "end");
  return output.join("\n");
}

export function readLineArmor(input: string, variant: "uu" | "xx") {
  const alphabet = variant === "uu" ? uuAlphabet : xxAlphabet;
  const digit = (character: string) => variant === "uu" && character === " " ? 0 : alphabet.indexOf(character);
  const lines = input.split(/\r?\n/).filter((line) => line !== "");
  const framed = /^begin [0-7]{3,4} .+$/.test(lines[0] ?? "");
  if (framed) {
    if (lines.at(-1) !== "end") throw new CodecInputError("codecInvalidLineArmor");
    lines.shift();
    lines.pop();
  }
  if (lines.at(-1)?.length === 1 && digit(lines.at(-1)!) === 0) lines.pop();
  const bytes = new Uint8Array(input.length);
  let cursor = 0;
  for (const line of lines) {
    const length = digit(line[0]);
    if (length <= 0 || length > 45 || line.length !== 1 + 4 * Math.ceil(length / 3)) {
      throw new CodecInputError("codecInvalidLineArmor");
    }
    const end = cursor + length;
    for (let offset = 1; offset < line.length; offset += 4) {
      const a = digit(line[offset]);
      const b = digit(line[offset + 1]);
      const c = digit(line[offset + 2]);
      const d = digit(line[offset + 3]);
      if ((a | b | c | d) < 0) throw new CodecInputError("codecInvalidLineArmor");
      bytes[cursor++] = (a << 2) | (b >>> 4);
      if (cursor < end) bytes[cursor++] = (b << 4) | (c >>> 2);
      if (cursor < end) bytes[cursor++] = (c << 6) | d;
    }
  }
  return bytes.subarray(0, cursor);
}

export function encodeEmojiBytes(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => String.fromCodePoint(0x1f3f7 + byte)).join("");
}

export function readEmojiBytes(input: string) {
  return Uint8Array.from(Array.from(input.replace(/\s+/g, ""), (character) => {
    const byte = character.codePointAt(0)! - 0x1f3f7;
    if (byte < 0 || byte > 255) throw new CodecInputError("codecInvalidEmojiBytes");
    return byte;
  }));
}
