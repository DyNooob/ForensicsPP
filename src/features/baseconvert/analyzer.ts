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

const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
const prefixes = { b: 2, o: 8, x: 16 } as const;
const grouped = /^[0-9a-z]+(?:(?:\s+|_)[0-9a-z]+)*$/i;
const hexPairs = /^[0-9a-f]{2}(?:(?:\s+|\s*[:-]\s*)[0-9a-f]{2})+$/i;
const binaryOctets = /^[01]{8}(?:\s+[01]{8})+$/;
const byteHex = Array.from({ length: 256 }, (_, byte) => byte.toString(16).toUpperCase().padStart(2, "0"));

export const BASE_CONVERT_WIDTHS = [8, 16, 32, 64, 128] as const;
export const MAX_BASE_CONVERT_DIGITS = 4096;
export const MAX_BASE_CONVERT_INPUT_CHARS = 1_000_000;
export const MAX_BASE_CONVERT_ROWS = 10_000;

type Width = typeof BASE_CONVERT_WIDTHS[number];
export type BaseConvertOptions = { mode: "auto" | number; fallbackBase: number; width: 0 | Width };
type InputMethod = "prefix" | "hex-bytes" | "binary-bytes" | "fallback" | "manual";

export type BaseConvertRow =
  | { input: string; error: "empty" | "invalid" | "digits"; radix: number }
  | {
      input: string;
      radix: number;
      method: InputMethod;
      decimal: string;
      hex: string;
      binary: string;
      octal: string;
      bytesBE: string;
      bytesLE: string;
      ascii: string;
      signed8: string;
      signed16: string;
      signed32: string;
      signed64: string;
      representation: "bytes" | "magnitude" | "twos-complement";
      width?: Width;
      widthError?: true;
      signedWidth?: string;
      unsignedWidth?: string;
      error?: never;
    };

export function isInputRadix(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 2 && value <= 36;
}

export function isBaseConvertWidth(value: unknown): value is 0 | Width {
  return value === 0 || BASE_CONVERT_WIDTHS.some((width) => value === width);
}

function cleanGroups(text: string) {
  return grouped.test(text) ? text.replace(/[\s_]/g, "") : null;
}

function hasOnlyDigits(text: string, radix: number) {
  const alphabet = digits.slice(0, radix);
  for (const char of text.toLowerCase()) if (!alphabet.includes(char)) return false;
  return true;
}

function readInteger(text: string, radix: number) {
  if (radix === 2) return BigInt("0b" + text);
  if (radix === 8) return BigInt("0o" + text);
  if (radix === 10) return BigInt(text);
  if (radix === 16) return BigInt("0x" + text);

  // Chunked accumulation keeps arbitrary radices exact while reducing BigInt multiplications.
  const chunkLength = Math.floor(52 / Math.log2(radix));
  const factor = BigInt(radix) ** BigInt(chunkLength);
  const firstLength = text.length % chunkLength || chunkLength;
  let value = BigInt(Number.parseInt(text.slice(0, firstLength), radix));
  for (let offset = firstLength; offset < text.length; offset += chunkLength) {
    value = value * factor + BigInt(Number.parseInt(text.slice(offset, offset + chunkLength), radix));
  }
  return value;
}

function resolveInput(text: string, mode: BaseConvertOptions["mode"], fallbackBase: number): {
  clean: string | null; radix: number; method: InputMethod;
} {
  const prefix = /^0([box])/i.exec(text);
  const prefixRadix = prefix ? prefixes[prefix[1].toLowerCase() as keyof typeof prefixes] : undefined;
  if (mode !== "auto") {
    if (prefixRadix === mode) return { clean: cleanGroups(text.slice(2)), radix: mode, method: "prefix" };
    const clean = mode === 16 && hexPairs.test(text) ? text.replace(/[\s:-]/g, "") : cleanGroups(text);
    return { clean, radix: mode, method: "manual" };
  }
  if (prefixRadix) {
    const clean = cleanGroups(text.slice(2));
    if (clean && hasOnlyDigits(clean, prefixRadix)) {
      return { clean, radix: prefixRadix, method: "prefix" };
    }
    const literal = cleanGroups(text);
    if (!clean || !literal || !hasOnlyDigits(literal, fallbackBase)) return { clean, radix: prefixRadix, method: "prefix" };
  }
  if (binaryOctets.test(text)) return { clean: text.replace(/\s+/g, ""), radix: 2, method: "binary-bytes" };
  if (hexPairs.test(text) && (fallbackBase === 16 || /[a-f:-]/i.test(text))) {
    return { clean: text.replace(/[\s:-]/g, ""), radix: 16, method: "hex-bytes" };
  }
  return { clean: cleanGroups(text), radix: fallbackBase, method: "fallback" };
}

export function analyzeValue(input: string, fallbackBase: number, mode: BaseConvertOptions["mode"] = "auto", width: BaseConvertOptions["width"] = 0): BaseConvertRow {
  const text = input.trim();
  const unsignedText = text.replace(/^[+-]/, "");
  const fallback = isInputRadix(fallbackBase) ? fallbackBase : 16;
  const source = resolveInput(unsignedText, isInputRadix(mode) ? mode : "auto", fallback);
  const { clean, radix, method } = source;
  if (!unsignedText) return { input, radix, error: "empty" };
  if (!clean) return { input, radix, error: "invalid" };
  if (clean.length > MAX_BASE_CONVERT_DIGITS) return { input, radix, error: "digits" };
  if (!hasOnlyDigits(clean, radix)) return { input, radix, error: "invalid" };

  const magnitude = readInteger(clean, radix);
  const negative = text.startsWith("-") && magnitude !== 0n;
  const integer = negative ? -magnitude : magnitude;
  const sign = negative ? "-" : "";
  const hex = magnitude.toString(16).toUpperCase();
  const byteCount = radix === 16 ? Math.ceil(clean.length / 2) : radix === 2 ? Math.ceil(clean.length / 8) : 0;
  const widthError = !!width && !(negative ? BigInt.asIntN(width, integer) === integer : BigInt.asUintN(width, integer) === integer);
  const bitPattern = width && !widthError ? BigInt.asUintN(width, integer) : null;
  const byteString = widthError ? "" : bitPattern == null
    ? hex.padStart(Math.max(byteCount, Math.ceil(hex.length / 2)) * 2, "0")
    : bitPattern.toString(16).padStart(width / 4, "0");
  const pairs = byteString.match(/../g) ?? [];
  const bytes = pairs.map((pair) => Number.parseInt(pair, 16));
  const be = bytes.map((byte) => byteHex[byte]);
  return {
    input, radix, method,
    decimal: integer.toString(),
    hex: sign + "0x" + hex,
    binary: sign + "0b" + magnitude.toString(2),
    octal: sign + "0o" + magnitude.toString(8),
    bytesBE: be.join(" "),
    bytesLE: be.reverse().join(" "),
    ascii: bytes.map((byte) => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".").join(""),
    signed8: BigInt.asIntN(8, integer).toString(),
    signed16: BigInt.asIntN(16, integer).toString(),
    signed32: BigInt.asIntN(32, integer).toString(),
    signed64: BigInt.asIntN(64, integer).toString(),
    representation: width ? "twos-complement" : negative ? "magnitude" : "bytes",
    ...(width ? { width } : {}),
    ...(widthError ? { widthError: true } : {}),
    ...(width && bitPattern != null ? { signedWidth: BigInt.asIntN(width, bitPattern).toString(), unsignedWidth: bitPattern.toString() } : {})
  };
}

export type BaseConvertBatchResult =
  | { error: "input-limit" | "row-limit"; rows?: never }
  | { rows: BaseConvertRow[]; converted: number; widthWarnings: number; error?: never };

export function convertBaseBatch(input: string, options: BaseConvertOptions): BaseConvertBatchResult {
  if (input.length > MAX_BASE_CONVERT_INPUT_CHARS) return { error: "input-limit" };
  const values: string[] = [];
  for (const match of input.matchAll(/[^\r\n,]+/g)) {
    const value = match[0].trim();
    if (!value) continue;
    if (values.length === MAX_BASE_CONVERT_ROWS) return { error: "row-limit" };
    values.push(value);
  }
  const rows = values.map((value) => analyzeValue(value, options.fallbackBase, options.mode, options.width));
  let converted = 0;
  let widthWarnings = 0;
  for (const row of rows) {
    if (row.error) continue;
    converted += 1;
    if (row.widthError) widthWarnings += 1;
  }
  return { rows, converted, widthWarnings };
}

export type IndexedBaseRow = { index: number; row: BaseConvertRow };

export function baseRowsToCsv(items: IndexedBaseRow[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  };
  const spreadsheetText = (text: string) => /^\s*[=+@-]/.test(text) && !/^[+-]?\d+$/.test(text) ? "'" + text : text;
  const header = [
    "input", "detected_base", "decimal", "hex", "binary", "octal", "bytes_be", "bytes_le", "ascii", "signed8", "signed16",
    "signed32", "error", "signed64", "width_bits", "byte_representation", "signed_at_width", "unsigned_at_width", "width_error", "row"
  ];
  return [
    header.join(","),
    ...items.map(({ row, index }) => {
      const fields = row.error
        ? [spreadsheetText(row.input), row.radix, "", "", "", "", "", "", "", "", "", "", row.error, "", "", "", "", "", "", index + 1]
        : [spreadsheetText(row.input), row.radix, row.decimal, row.hex, row.binary, row.octal, row.bytesBE, row.bytesLE,
            spreadsheetText(row.ascii), row.signed8, row.signed16, row.signed32, "", row.signed64, row.width ?? "",
            row.representation, row.signedWidth ?? "", row.unsignedWidth ?? "", row.widthError ? "out-of-range" : "", index + 1];
      return fields.map(escape).join(",");
    })
  ].join("\n");
}
