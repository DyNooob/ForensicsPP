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

import { readBase58Bytes, readQuotedPrintableBytes } from "../email/workbench";
import { CodecInputError } from "./constants";
import { readBase45, readBase85, readCodecBase32, readRadixBytes } from "./radixFormats";
import { readBase91, readEmojiBytes, readLineArmor } from "./armoredFormats";

export const codecCharsetLabels = {
  "utf-8": "UTF-8",
  "utf-16le": "UTF-16LE",
  "utf-16be": "UTF-16BE",
  gb18030: "GB18030",
  big5: "Big5",
  shift_jis: "Shift_JIS",
  "euc-kr": "EUC-KR",
  "windows-1252": "Windows-1252"
} as const;

export type CodecCharset = keyof typeof codecCharsetLabels;
const hasEntry = (table: object, key: string) => Object.prototype.hasOwnProperty.call(table, key);

export function isCodecCharset(value: unknown): value is CodecCharset {
  return typeof value === "string" && hasEntry(codecCharsetLabels, value);
}

export function base64ToBytes(input: string) {
  const clean = input.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  const padded = clean.padEnd(Math.ceil(clean.length / 4) * 4, "=");
  try {
    return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
  } catch {
    throw new CodecInputError("codecInvalidBase64");
  }
}

export function encodeBytesAsBase64(bytes: Uint8Array) {
  const chunks: string[] = [];
  // Each full chunk contains a multiple of three bytes, so only the last needs padding.
  const chunkSize = 24 * 1024;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(btoa(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize))));
  }
  return chunks.join("");
}

function readByteDigits(input: string, radix: 2 | 16) {
  const prefix = radix === 16 ? /(?:^|[\s,:;-])0x(?=[0-9a-f])|\\x(?=[0-9a-f])/gi : /(?:^|[\s,:;-])0b(?=[01])/gi;
  const compact = input.replace(prefix, "").replace(/[\s,:;-]+/g, "");
  const digitsPerByte = radix === 16 ? 2 : 8;
  const invalidDigit = radix === 16 ? /[^0-9a-f]/i : /[^01]/;
  if (compact.length % digitsPerByte || invalidDigit.test(compact)) {
    throw new CodecInputError(radix === 16 ? "codecInvalidHex" : "codecInvalidBinary");
  }
  const bytes = new Uint8Array(compact.length / digitsPerByte);
  for (let index = 0; index < bytes.length; index++) {
    const offset = index * digitsPerByte;
    bytes[index] = parseInt(compact.slice(offset, offset + digitsPerByte), radix);
  }
  return bytes;
}

const byteReaders = {
  b64d: base64ToBytes,
  b64ud: base64ToBytes,
  base32d: (input: string) => readCodecBase32(input, false),
  base32hexd: (input: string) => readCodecBase32(input, true),
  base45d: readBase45,
  ascii85d: (input: string) => readBase85(input, "ascii85"),
  z85d: (input: string) => readBase85(input, "z85"),
  base91d: readBase91,
  emoji100d: readEmojiBytes,
  uud: (input: string) => readLineArmor(input, "uu"),
  xxd: (input: string) => readLineArmor(input, "xx"),
  base58d: (input: string) => {
    if (input.length > 32 * 1024) throw new CodecInputError("codecBase58Limit");
    return readBase58Bytes(input);
  },
  qpd: readQuotedPrintableBytes,
  unhex: (input: string) => readByteDigits(input, 16),
  unbin: (input: string) => readByteDigits(input, 2),
  unoct: (input: string) => readRadixBytes(input, 8),
  undec: (input: string) => readRadixBytes(input, 10)
};

export function isCodecByteFormat(operation: string): operation is keyof typeof byteReaders {
  return hasEntry(byteReaders, operation);
}

export function readCodecBytes(operation: keyof typeof byteReaders, input: string) {
  return byteReaders[operation](input);
}

export function decodeCodecCharset(bytes: Uint8Array, charset: CodecCharset) {
  try {
    return new TextDecoder(charset, { fatal: true }).decode(bytes);
  } catch {
    throw new CodecInputError("codecInvalidByteCharset");
  }
}

export type CharsetEvidence = "bom" | "utf16Pattern" | "charsetGuess";
type ByteText = { value: string; charset?: CodecCharset; evidence?: CharsetEvidence; bonus?: number };

function tryCharset(bytes: Uint8Array, charset: CodecCharset): string | undefined {
  try {
    return decodeCodecCharset(bytes, charset);
  } catch {
    return undefined;
  }
}

function utf16Pattern(bytes: Uint8Array): CodecCharset | undefined {
  if (bytes.length < 4 || bytes.length % 2) return undefined;
  let evenZeros = 0;
  let oddZeros = 0;
  for (let index = 0; index < bytes.length; index += 2) {
    if (bytes[index] === 0) evenZeros++;
    if (bytes[index + 1] === 0) oddZeros++;
  }
  const units = bytes.length / 2;
  if (oddZeros >= units * 0.6 && evenZeros === 0) return "utf-16le";
  if (evenZeros >= units * 0.6 && oddZeros === 0) return "utf-16be";
  return undefined;
}

const legacyCharsets = ["gb18030", "big5", "shift_jis", "euc-kr", "windows-1252"] as const;
const commonHanWords = /中文|你好|世界|数据|資料|资料|编码|編碼|解码|解碼|文件|系统|系統|测试|測試|密码|密碼|取证|取證|消息|請問|请问|時間|时间|中國|中国|欢迎|歡迎/g;

function charsetGuessBonus(value: string, charset: (typeof legacyCharsets)[number]) {
  const length = value.replace(/\s/gu, "").length;
  if (length < 2) return undefined;
  const count = (pattern: RegExp) => value.match(pattern)?.length ?? 0;
  if (charset === "gb18030" || charset === "big5") {
    const han = count(/\p{Script=Han}/gu);
    if (han >= 2 && han >= length * 0.4) return Math.min(22, 2 + 7 * count(commonHanWords));
  } else if (charset === "shift_jis") {
    const kana = count(/[\u3041-\u3096\u30a1-\u30fa]/gu);
    if (kana >= 2 && kana >= length * 0.24) return Math.round(28 * kana / length);
  } else if (charset === "euc-kr") {
    const hangul = count(/[\uac00-\ud7a3]/gu);
    if (hangul >= 2 && hangul >= length * 0.4) return Math.round(27 * hangul / length);
  } else if (count(/[a-z]/gi) >= length * 0.5 && /[\u00a0-\u00ff\u2013-\u2026]/u.test(value)) {
    return 8;
  }
  return undefined;
}

export function interpretCodecBytes(bytes: Uint8Array): ByteText[] {
  if (!bytes.length) return [];
  let bom: CodecCharset | undefined;
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) bom = "utf-8";
  else if (bytes[0] === 0xff && bytes[1] === 0xfe) bom = "utf-16le";
  else if (bytes[0] === 0xfe && bytes[1] === 0xff) bom = "utf-16be";
  if (bom) {
    const value = tryCharset(bytes, bom);
    return value ? [{ value, charset: bom, evidence: "bom", bonus: 22 }] : [];
  }
  const utf16 = utf16Pattern(bytes);
  if (utf16) {
    const value = tryCharset(bytes, utf16);
    if (value) return [{ value, charset: utf16, evidence: "utf16Pattern", bonus: 14 }];
  }
  const utf8 = tryCharset(bytes, "utf-8");
  if (utf8 !== undefined) return [{ value: utf8 }];

  const guesses: ByteText[] = [];
  for (const charset of legacyCharsets) {
    const value = tryCharset(bytes, charset);
    if (!value) continue;
    const bonus = charsetGuessBonus(value, charset);
    if (bonus !== undefined) guesses.push({ value, charset, evidence: "charsetGuess", bonus });
  }
  return guesses;
}
