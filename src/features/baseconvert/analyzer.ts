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
export type BaseInputMode = "auto" | "hex-bytes" | "binary-bytes" | number;
export type BaseInputByteOrder = "big" | "little";
type RepresentationOptions = { byteOrder?: BaseInputByteOrder; signedBytes?: boolean; outputRadix?: number };
export type BaseConvertOptions = { mode: BaseInputMode; fallbackBase: number; width: 0 | Width } & RepresentationOptions;
type InputMethod = "prefix" | "hex-bytes" | "binary-bytes" | "fallback" | "manual";
type ByteMethod = "hex-bytes" | "binary-bytes";

export type BaseConvertRow =
  | { input: string; error: "empty" | "invalid" | "digits" | "byte-length"; radix: number }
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
      width?: number;
      widthError?: true;
      signedWidth?: string;
      unsignedWidth?: string;
      inputBytes?: { order: BaseInputByteOrder; bits: number; signed: boolean; hex: string; ascii: string };
      customOutput?: { radix: number; value: string };
      error?: never;
    };

export function isInputRadix(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 2 && value <= 36;
}

export function isBaseConvertWidth(value: unknown): value is 0 | Width {
  return value === 0 || BASE_CONVERT_WIDTHS.some((width) => value === width);
}

export function isBaseInputMode(value: unknown): value is BaseInputMode {
  return value === "auto" || value === "hex-bytes" || value === "binary-bytes" || isInputRadix(value);
}

function isByteMethod(method: InputMethod): method is ByteMethod {
  return method === "hex-bytes" || method === "binary-bytes";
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
  if (mode === "hex-bytes" || mode === "binary-bytes") {
    const radix = mode === "hex-bytes" ? 16 : 2;
    const body = prefixRadix === radix ? text.slice(2).trimStart() : text;
    const clean = radix === 16 && hexPairs.test(body) ? body.replace(/[\s:-]/g, "") : cleanGroups(body);
    return { clean, radix, method: mode };
  }
  if (mode !== "auto") {
    if (prefixRadix === mode) return { clean: cleanGroups(text.slice(2)), radix: mode, method: "prefix" };
    const clean = mode === 16 && hexPairs.test(text) ? text.replace(/[\s:-]/g, "") : cleanGroups(text);
    return { clean, radix: mode, method: "manual" };
  }
  if (binaryOctets.test(text)) return { clean: text.replace(/\s+/g, ""), radix: 2, method: "binary-bytes" };
  if (hexPairs.test(text) && (fallbackBase === 16 || /[a-f:-]/i.test(text))) {
    return { clean: text.replace(/[\s:-]/g, ""), radix: 16, method: "hex-bytes" };
  }
  if (prefixRadix) {
    const clean = cleanGroups(text.slice(2));
    if (clean && hasOnlyDigits(clean, prefixRadix)) {
      return { clean, radix: prefixRadix, method: "prefix" };
    }
    const literal = cleanGroups(text);
    if (!clean || !literal || !hasOnlyDigits(literal, fallbackBase)) return { clean, radix: prefixRadix, method: "prefix" };
  }
  return { clean: cleanGroups(text), radix: fallbackBase, method: "fallback" };
}

const asciiPreview = (bytes: number[]) => bytes.map((byte) => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".").join("");

export function analyzeValue(input: string, fallbackBase: number, mode: BaseInputMode = "auto", width: BaseConvertOptions["width"] = 0,
  options: RepresentationOptions = {}): BaseConvertRow {
  const text = input.trim();
  const unsignedText = text.replace(/^[+-]/, "");
  const fallback = isInputRadix(fallbackBase) ? fallbackBase : 16;
  const source = resolveInput(unsignedText, isBaseInputMode(mode) ? mode : "auto", fallback);
  const { clean, radix, method } = source;
  if (!unsignedText) return { input, radix, error: "empty" };
  if (!clean) return { input, radix, error: "invalid" };
  if (clean.length > MAX_BASE_CONVERT_DIGITS) return { input, radix, error: "digits" };
  if (!hasOnlyDigits(clean, radix)) return { input, radix, error: "invalid" };

  const byteInput = isByteMethod(method);
  const digitsPerByte = radix === 2 ? 8 : 2;
  if (byteInput && clean.length % digitsPerByte !== 0) return { input, radix, error: "byte-length" };
  const order = options.byteOrder === "little" ? "little" : "big";
  const sourceBytes: number[] = [];
  let numericDigits = clean;
  if (byteInput) {
    const groups = [];
    for (let offset = 0; offset < clean.length; offset += digitsPerByte) {
      const group = clean.slice(offset, offset + digitsPerByte);
      groups.push(group);
      sourceBytes.push(Number.parseInt(group, radix));
    }
    if (order === "little") numericDigits = groups.reverse().join("");
  }

  const unsigned = readInteger(numericDigits, radix);
  const inputBits = sourceBytes.length * 8;
  const signedBytes = byteInput && options.signedBytes === true && !/^[+-]/.test(text);
  const integer = signedBytes ? BigInt.asIntN(inputBits, unsigned) : text.startsWith("-") ? -unsigned : unsigned;
  const negative = integer < 0n;
  const magnitude = negative ? -integer : integer;
  const sign = negative ? "-" : "";
  const hex = magnitude.toString(16).toUpperCase();
  const byteCount = radix === 16 ? Math.ceil(clean.length / 2) : radix === 2 ? Math.ceil(clean.length / 8) : 0;
  const outputBits = width || (signedBytes ? inputBits : 0);
  const widthError = !!width && !(negative ? BigInt.asIntN(width, integer) === integer : BigInt.asUintN(width, integer) === integer);
  const bitPattern = outputBits && !widthError ? BigInt.asUintN(outputBits, integer) : null;
  const byteString = widthError ? "" : bitPattern == null
    ? hex.padStart(Math.max(byteCount, Math.ceil(hex.length / 2)) * 2, "0")
    : bitPattern.toString(16).padStart(outputBits / 4, "0");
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
    ascii: asciiPreview(bytes),
    signed8: BigInt.asIntN(8, integer).toString(),
    signed16: BigInt.asIntN(16, integer).toString(),
    signed32: BigInt.asIntN(32, integer).toString(),
    signed64: BigInt.asIntN(64, integer).toString(),
    representation: outputBits ? "twos-complement" : negative ? "magnitude" : "bytes",
    ...(outputBits ? { width: outputBits } : {}),
    ...(widthError ? { widthError: true } : {}),
    ...(outputBits && bitPattern != null ? { signedWidth: BigInt.asIntN(outputBits, bitPattern).toString(), unsignedWidth: bitPattern.toString() } : {}),
    ...(byteInput ? { inputBytes: { order, bits: inputBits, signed: signedBytes,
      hex: sourceBytes.map((byte) => byteHex[byte]).join(" "), ascii: asciiPreview(sourceBytes) } } : {}),
    ...(isInputRadix(options.outputRadix) ? { customOutput: { radix: options.outputRadix,
      value: integer.toString(options.outputRadix).toUpperCase() } } : {}),
  };
}

export type BaseConvertBatchResult =
  | { error: "input-limit" | "row-limit"; rows?: never }
  | { rows: BaseConvertRow[]; inputRanges: BaseInputRange[]; converted: number; widthWarnings: number; error?: never };

export type BaseInputRange = { start: number; end: number };

export function convertBaseBatch(input: string, options: BaseConvertOptions): BaseConvertBatchResult {
  if (input.length > MAX_BASE_CONVERT_INPUT_CHARS) return { error: "input-limit" };
  const values: string[] = [];
  const inputRanges: BaseInputRange[] = [];
  for (const match of input.matchAll(/[^\r\n,]+/g)) {
    const value = match[0].trim();
    if (!value) continue;
    if (values.length === MAX_BASE_CONVERT_ROWS) return { error: "row-limit" };
    values.push(value);
    const start = match.index + match[0].indexOf(value);
    inputRanges.push({ start, end: start + value.length });
  }
  const rows = values.map((value) => analyzeValue(value, options.fallbackBase, options.mode, options.width, options));
  let converted = 0;
  let widthWarnings = 0;
  for (const row of rows) {
    if (row.error) continue;
    converted += 1;
    if (row.widthError) widthWarnings += 1;
  }
  return { rows, inputRanges, converted, widthWarnings };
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
  const includeInputBytes = items.some(({ row }) => !row.error && row.inputBytes);
  const includeCustomOutput = items.some(({ row }) => !row.error && row.customOutput);
  if (includeInputBytes) header.push("input_byte_order", "input_bits", "signed_input_bytes", "input_bytes", "input_ascii");
  if (includeCustomOutput) header.push("output_radix", "custom_output");
  return [
    header.join(","),
    ...items.map(({ row, index }) => {
      const fields = row.error
        ? [spreadsheetText(row.input), row.radix, "", "", "", "", "", "", "", "", "", "", row.error, "", "", "", "", "", "", index + 1]
        : [spreadsheetText(row.input), row.radix, row.decimal, row.hex, row.binary, row.octal, row.bytesBE, row.bytesLE,
            spreadsheetText(row.ascii), row.signed8, row.signed16, row.signed32, "", row.signed64, row.width ?? "",
            row.representation, row.signedWidth ?? "", row.unsignedWidth ?? "", row.widthError ? "out-of-range" : "", index + 1];
      if (includeInputBytes) {
        const bytes = row.error ? undefined : row.inputBytes;
        fields.push(bytes?.order ?? "", bytes?.bits ?? "", bytes ? String(bytes.signed) : "", bytes?.hex ?? "", spreadsheetText(bytes?.ascii ?? ""));
      }
      if (includeCustomOutput) {
        const output = row.error ? undefined : row.customOutput;
        fields.push(output?.radix ?? "", spreadsheetText(output?.value ?? ""));
      }
      return fields.map(escape).join(",");
    })
  ].join("\n");
}
