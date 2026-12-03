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

import type { ExtractedStringRow, StringsAnalysis } from "../../models";

function classifyStringEvidence(value: string) {
  let detectedType = "Text";
  const trimmed = value.trim();
  if (/^https?:\/\/\S+$/i.test(trimmed)) detectedType = "URL";
  else if (/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(trimmed)) detectedType = "Email";
  else if (/^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(trimmed)) detectedType = "IPv4";
  else if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i.test(trimmed)) detectedType = "Hash-like";
  else if (/^(?:[A-Za-z]:\\|\\\\|\/(?:etc|usr|var|tmp|home|opt|bin|sbin)\/)/.test(trimmed)) detectedType = "Path";
  return { detectedType, risk: [] };
}

function makeStringRow(offset: number, encoding: ExtractedStringRow["encoding"], value: string): ExtractedStringRow {
  const classification = classifyStringEvidence(value);
  return {
    id: `${encoding.toLowerCase()}-${offset}-${value.length}`,
    offset,
    encoding,
    length: value.length,
    value,
    detectedType: classification.detectedType,
    risk: classification.risk
  };
}

function stringsToCsv(items: ExtractedStringRow[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["offset_dec", "offset_hex", "encoding", "length", "detected_type", "value"].join(","),
    ...items.map((item) => {
      // Spreadsheet apps can interpret arbitrary extracted strings as formulas.
      const value = /^\s*[=+@-]/.test(item.value) ? `'${item.value}` : item.value;
      return [item.offset, `0x${item.offset.toString(16).toUpperCase()}`, item.encoding, item.length, item.detectedType, value].map(escape).join(",");
    })
  ].join("\n");
}

function stringRowKey(item: ExtractedStringRow) {
  return `${item.encoding}:${item.offset}:${item.length}`;
}

const MAX_STRING_CHARS = 16 * 1024;
const MAX_LEGACY_SCAN_BYTES = 64 * 1024 * 1024;
export const MAX_STRING_ROWS = 5000;

type StringSpan = Pick<ExtractedStringRow, "offset" | "encoding" | "length">;

const asciiDecoder = new TextDecoder();
const utf16Decoder = new TextDecoder("utf-16le");

function scanSpans(bytes: Uint8Array, minLength: number, encoding: StringSpan["encoding"], alignment: number, rowLimit: number, countAll: boolean) {
  const spans: StringSpan[] = [];
  const stride = encoding === "ASCII" ? 1 : 2;
  let total = 0;
  let start = alignment;
  let length = 0;

  const finish = () => {
    if (length >= minLength) {
      total += 1;
      if (spans.length < rowLimit) spans.push({ offset: start, encoding, length });
    }
    length = 0;
  };

  for (let index = alignment; index + stride <= bytes.length && (countAll || spans.length < rowLimit); index += stride) {
    const byte = bytes[index];
    if (byte >= 32 && byte <= 126 && (stride === 1 || bytes[index + 1] === 0)) {
      if (length === 0) start = index;
      length += 1;
      if (length === MAX_STRING_CHARS) finish();
    } else if (length > 0) {
      finish();
    }
  }
  if (length) finish();
  return { spans, total };
}

function decodeSpan(bytes: Uint8Array, span: StringSpan) {
  const ascii = span.encoding === "ASCII";
  const decoder = ascii ? asciiDecoder : utf16Decoder;
  const end = span.offset + span.length * (ascii ? 1 : 2);
  return makeStringRow(span.offset, span.encoding, decoder.decode(bytes.subarray(span.offset, end)));
}

const compareSpans = (left: StringSpan, right: StringSpan) =>
  left.offset - right.offset || left.encoding.localeCompare(right.encoding);

export function scanBinaryStringRows(bytes: Uint8Array, minLength: number, maxRetainedCharacters: number) {
  const ascii = scanSpans(bytes, minLength, "ASCII", 0, MAX_STRING_ROWS, true);
  const even = scanSpans(bytes, minLength, "UTF-16LE", 0, MAX_STRING_ROWS, true);
  const odd = scanSpans(bytes, minLength, "UTF-16LE", 1, MAX_STRING_ROWS, true);
  const spans = ascii.spans.concat(even.spans, odd.spans).sort(compareSpans).slice(0, MAX_STRING_ROWS);
  const items = [];
  let retainedCharacters = 0;
  for (const span of spans) {
    if (retainedCharacters + span.length > maxRetainedCharacters) break;
    retainedCharacters += span.length;
    items.push(decodeSpan(bytes, span));
  }
  return { items, stringsFound: ascii.total + even.total + odd.total, retainedCharacters };
}

function extractPrintableStrings(bytes: Uint8Array, minLength: number): StringsAnalysis {
  const source = bytes.subarray(0, MAX_LEGACY_SCAN_BYTES);
  const scanTruncated = source.length < bytes.length;
  const ascii = scanSpans(source, minLength, "ASCII", 0, MAX_STRING_ROWS, false);
  const utf16 = scanSpans(source, minLength, "UTF-16LE", 0, MAX_STRING_ROWS - ascii.spans.length, false);
  const sorted = ascii.spans.concat(utf16.spans).sort(compareSpans).map(span => decodeSpan(source, span));
  const asciiItems = sorted.filter((item) => item.encoding === "ASCII");
  const utf16Items = sorted.filter((item) => item.encoding === "UTF-16LE");
  const iocs: StringsAnalysis["iocs"] = [];
  const timeline: StringsAnalysis["timeline"] = [];
  const typeRows = Array.from(sorted.reduce((map, item) => {
    map.set(item.detectedType, (map.get(item.detectedType) ?? 0) + 1);
    return map;
  }, new Map<string, number>()).entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([type, count]) => [type, String(count)] as [string, string]);
  const findings: StringsAnalysis["findings"] = [
    sorted.length >= 5000 || scanTruncated ? { level: "warn", title: "String view truncated", detail: scanTruncated ? "The browser scan is limited to the first 64 MiB and 5000 extracted strings." : "Only the first 5000 extracted strings are kept in this browser view." } : null,
    null
  ].filter(Boolean) as StringsAnalysis["findings"];
  return {
    rows: [
      ["Total strings", String(sorted.length)],
      ["ASCII", String(asciiItems.length)],
      ["UTF-16LE", String(utf16Items.length)],
      ["Detected types", String(typeRows.length)]
    ],
    typeRows,
    items: sorted,
    iocs,
    timeline,
    findings,
    asciiText: asciiItems.map((item) => `0x${item.offset.toString(16).toUpperCase()}\t${item.value}`).join("\n"),
    utf16Text: utf16Items.map((item) => `0x${item.offset.toString(16).toUpperCase()}\t${item.value}`).join("\n")
  };
}

export { extractPrintableStrings, stringRowKey, stringsToCsv };
