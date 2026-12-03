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

const base45Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
const ascii85Alphabet = Array.from({ length: 85 }, (_, index) => String.fromCharCode(33 + index)).join("");
const z85Alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

export function encodeCodecBase32(bytes: Uint8Array, extendedHex: boolean) {
  const alphabet = extendedHex ? base32HexAlphabet : base32Alphabet;
  let buffer = 0;
  let bits = 0;
  let output = "";
  for (const byte of bytes) {
    buffer = buffer << 8 | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += alphabet[(buffer >>> bits) & 31];
    }
  }
  if (bits) output += alphabet[(buffer << (5 - bits)) & 31];
  return output.padEnd(Math.ceil(output.length / 8) * 8, "=");
}

export function readCodecBase32(input: string, extendedHex: boolean) {
  const alphabet = extendedHex ? base32HexAlphabet : base32Alphabet;
  const text = input.toUpperCase().replace(/\s+/g, "");
  const digits = text.replace(/=+$/, "");
  const remainder = digits.length % 8;
  if (![0, 2, 4, 5, 7].includes(remainder) || (digits.length !== text.length && text.length !== Math.ceil(digits.length / 8) * 8)) {
    throw new CodecInputError("codecInvalidBase32");
  }
  const bytes = new Uint8Array(Math.floor(digits.length * 5 / 8));
  let bits = 0;
  let buffer = 0;
  let offset = 0;
  for (const character of digits) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) throw new CodecInputError("codecInvalidBase32");
    buffer = buffer << 5 | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[offset++] = (buffer >>> bits) & 255;
    }
  }
  if (buffer & ((1 << bits) - 1)) throw new CodecInputError("codecInvalidBase32");
  return bytes;
}

export function encodeRadixBytes(bytes: Uint8Array, radix: 8 | 10) {
  return Array.from(bytes, (byte) => byte.toString(radix).padStart(radix === 8 ? 3 : 1, "0")).join(" ");
}

export function readRadixBytes(input: string, radix: 8 | 10) {
  const chunks = input.trim().split(/[\s,;:]+/).filter(Boolean);
  const valid = radix === 8 ? /^(?:0o)?[0-7]{1,3}$/i : /^\d{1,3}$/;
  return Uint8Array.from(chunks, (token) => {
    const parsed = Number.parseInt(token.replace(/^0o/i, ""), radix);
    if (!valid.test(token) || parsed > 255) {
      throw new CodecInputError(radix === 8 ? "codecInvalidOctal" : "codecInvalidDecimal");
    }
    return parsed;
  });
}

export function encodeBase45(bytes: Uint8Array) {
  let output = "";
  for (let index = 0; index < bytes.length; index += 2) {
    const pair = index + 1 < bytes.length;
    const number = pair ? bytes[index] * 256 + bytes[index + 1] : bytes[index];
    output += base45Alphabet[number % 45] + base45Alphabet[Math.floor(number / 45) % 45];
    if (pair) output += base45Alphabet[Math.floor(number / (45 * 45))];
  }
  return output;
}

export function readBase45(input: string) {
  // A space is part of the Base45 alphabet, including at either end.
  const text = input.replace(/[\r\n]/g, "");
  if (text.length % 3 === 1) throw new CodecInputError("codecInvalidBase45");
  const bytes = new Uint8Array(Math.floor(text.length * 2 / 3));
  for (let index = 0, offset = 0; index < text.length; index += 3) {
    const pair = index + 2 < text.length;
    const first = base45Alphabet.indexOf(text[index]);
    const second = base45Alphabet.indexOf(text[index + 1]);
    const third = pair ? base45Alphabet.indexOf(text[index + 2]) : 0;
    const number = first + second * 45 + third * 45 * 45;
    if (first < 0 || second < 0 || third < 0 || number > (pair ? 65535 : 255)) {
      throw new CodecInputError("codecInvalidBase45");
    }
    if (pair) bytes[offset++] = number >>> 8;
    bytes[offset++] = number & 255;
  }
  return bytes;
}

export function encodeBase85(bytes: Uint8Array, variant: "ascii85" | "z85") {
  const ascii = variant === "ascii85";
  if (!ascii && bytes.length % 4) throw new CodecInputError("codecInvalidZ85Bytes");
  const alphabet = ascii ? ascii85Alphabet : z85Alphabet;
  let output = "";
  for (let index = 0; index < bytes.length; index += 4) {
    const count = Math.min(4, bytes.length - index);
    let value = 0;
    for (let offset = 0; offset < 4; offset++) value = value * 256 + (bytes[index + offset] ?? 0);
    if (ascii && count === 4 && value === 0) {
      output += "z";
      continue;
    }
    let block = "";
    for (let digit = 0; digit < 5; digit++) {
      block = alphabet[value % 85] + block;
      value = Math.floor(value / 85);
    }
    output += block.slice(0, count + 1);
  }
  return ascii ? "<~" + output + "~>" : output;
}

export function readBase85(input: string, variant: "ascii85" | "z85") {
  const ascii = variant === "ascii85";
  const alphabet = ascii ? ascii85Alphabet : z85Alphabet;
  const error = ascii ? "codecInvalidAscii85" : "codecInvalidZ85";
  let text = input.replace(/[\t\n\f\r ]/g, "");
  if (ascii && text.startsWith("<~")) {
    if (!text.endsWith("~>")) throw new CodecInputError(error);
    text = text.slice(2, -2);
  } else if (ascii && text.endsWith("~>")) {
    text = text.slice(0, -2);
  }
  if (!ascii && text.length % 5) throw new CodecInputError(error);
  const bytes = new Uint8Array(ascii ? Math.floor(text.length * 0.8) + (text.match(/z/g)?.length ?? 0) * 4 : text.length / 5 * 4);
  let outputOffset = 0;
  for (let index = 0; index < text.length;) {
    if (ascii && text[index] === "z") {
      outputOffset += 4;
      index += 1;
      continue;
    }
    const count = Math.min(text.length - index, 5);
    if (count === 1) throw new CodecInputError(error);
    let value = 0;
    for (let offset = 0; offset < 5; offset++) {
      const digit = offset < count ? alphabet.indexOf(text[index + offset]) : 84;
      if (digit < 0) throw new CodecInputError(error);
      value = value * 85 + digit;
    }
    if (value > 0xffffffff) throw new CodecInputError(error);
    for (let offset = 0; offset < count - 1; offset++) {
      bytes[outputOffset++] = (value >>> ((3 - offset) * 8)) & 255;
    }
    index += count;
  }
  return bytes.subarray(0, outputOffset);
}
