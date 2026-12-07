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

import { canonicalUuid, parseUuidFields, readUuidTime, uuidTimeIso, UUID_TEXT_PATTERN } from "./fields";
import { spreadsheetCsvCell } from "../../utils/csv";

export const MAX_UUID_INPUT_CHARS = 2 * 1024 * 1024;
export const MAX_UUID_VALUES = 10_000;
export const UUID_INPUT_MODES = ["auto", "list", "extract", "rfc-bytes", "guid-bytes"] as const;
export type UuidInputMode = typeof UUID_INPUT_MODES[number];
type UuidEncoding = "text" | "rfc-bytes" | "guid-bytes";
type UuidSource = { start: number; end: number; line: number; column: number; encoding: UuidEncoding };
const versions = [
  "Reserved (0)", "v1 time/node", "v2 DCE security", "v3 MD5 namespace", "v4 random",
  "v5 SHA-1 namespace", "v6 reordered time", "v7 Unix epoch time", "v8 custom"
];

export type UuidAnalysis = {
  input: string;
  valid: boolean;
  normalized: string;
  bytes: string;
  guidBytes: string;
  version: string;
  variant: string;
  timestamp: string;
  epochMs?: number;
  remainder100ns?: number;
  timestampValue?: string;
  timestampUnit?: "gregorian-100ns" | "unix-ms";
  node: string;
  nodeKind?: "multicast" | "unicast";
  clockSequence?: number;
  randA?: string;
  randB?: string;
  source?: UuidSource;
  occurrences?: number;
};

function swapGuidFields(octets: string[]) {
  return [...octets.slice(0, 4).reverse(), ...octets.slice(4, 6).reverse(),
    ...octets.slice(6, 8).reverse(), ...octets.slice(8)];
}

function parseByteInput(input: string, encoding: Exclude<UuidEncoding, "text">) {
  const text = input.trim();
  const octets = /^[a-f0-9]{32}$/i.test(text) ? text.match(/../g)
    : /^[a-f0-9]{2}(?:(?:\s+|\s*[:-]\s*)[a-f0-9]{2}){15}$/i.test(text) ? text.match(/[a-f0-9]{2}/gi) : null;
  if (!octets) return null;
  return parseUuidFields((encoding === "guid-bytes" ? swapGuidFields(octets) : octets).join(""));
}

export function analyzeUuid(input: string, encoding: UuidEncoding = "text"): UuidAnalysis {
  const fields = encoding === "text" ? parseUuidFields(input) : parseByteInput(input, encoding);
  if (!fields) {
    return {
      input, valid: false, normalized: "--", bytes: "--", guidBytes: "--",
      version: "--", variant: "--", timestamp: "--", node: "--"
    };
  }

  const { hex, normalized, versionCode, variant } = fields;
  const nil = hex === "00000000000000000000000000000000";
  const max = hex === "ffffffffffffffffffffffffffffffff";
  const version = nil ? "Nil" : max ? "Max" : variant === "RFC 9562"
    ? versions[versionCode] ?? `Reserved (${versionCode.toString(16).toUpperCase()})` : "--";
  const octets = hex.toUpperCase().match(/../g)!;
  const bytes = octets.join(" ");
  const guidBytes = swapGuidFields(octets).join(" ");
  const time = readUuidTime(fields);
  const timestamp = time ? uuidTimeIso(time.epochMs, time.remainder100ns) : "--";
  const result: UuidAnalysis = { input, valid: true, normalized, bytes, guidBytes, version, variant, timestamp, node: "--" };
  if (!time) return result;
  result.epochMs = time.epochMs;
  result.remainder100ns = time.remainder100ns;
  result.timestampValue = time.raw;
  result.timestampUnit = time.version === 7 ? "unix-ms" : "gregorian-100ns";
  if (time.version === 7) {
    const randB = BigInt("0x" + hex.slice(16)) & 0x3fff_ffff_ffff_ffffn;
    result.randA = "0x" + hex.slice(13, 16).toUpperCase();
    result.randB = "0x" + randB.toString(16).toUpperCase().padStart(16, "0");
  } else {
    result.clockSequence = Number.parseInt(hex.slice(16, 20), 16) & 0x3fff;
    result.node = octets.slice(10).join(":").toLowerCase();
    result.nodeKind = Number.parseInt(octets[10], 16) & 1 ? "multicast" : "unicast";
  }
  return result;
}

export function randomUuid(version: 4 | 7) {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  if (version === 7) {
    let ms = BigInt(Date.now());
    for (let index = 5; index >= 0; index -= 1) {
      bytes[index] = Number(ms & 0xffn);
      ms >>= 8n;
    }
  }
  bytes[6] = (bytes[6] & 0x0f) | (version << 4);
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  return canonicalUuid(Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(""));
}

export type UuidBatchResult =
  | { error: "input-limit" | "row-limit"; items?: never }
  | { items: UuidAnalysis[]; duplicateGroups: number; error?: never };

export function analyzeUuidBatch(input: string, mode: UuidInputMode = "auto"): UuidBatchResult {
  if (input.length > MAX_UUID_INPUT_CHARS) return { error: "input-limit" };
  const items: UuidAnalysis[] = [];
  const counts = new Map<string, number>();
  const encoding = mode === "guid-bytes" || mode === "rfc-bytes" ? mode : "text";
  const scan = mode === "auto" || mode === "extract";
  let lineNumber = 0;
  let lineStart = 0;
  const addItem = (item: UuidAnalysis, column: number) => {
    if (items.length === MAX_UUID_VALUES) return false;
    const start = lineStart + column;
    item.source = { start, end: start + item.input.length, line: lineNumber, column: column + 1, encoding };
    items.push(item);
    if (item.valid) counts.set(item.normalized, (counts.get(item.normalized) ?? 0) + 1);
    return true;
  };
  for (const boundary of input.matchAll(/\r\n|[\r\n]|$/g)) {
    lineNumber += 1;
    const line = input.slice(lineStart, boundary.index);
    for (const entry of line.matchAll(/[^,;]+/g)) {
      const text = entry[0].trim();
      if (!text) continue;
      const column = entry.index + entry[0].indexOf(text);
      let found = false;
      if (scan) {
        for (const token of text.matchAll(UUID_TEXT_PATTERN)) {
          const item = analyzeUuid(token[0]);
          if (mode === "extract" && !item.valid) continue;
          found = true;
          if (!addItem(item, column + token.index)) return { error: "row-limit" };
        }
      }
      if (!found && mode !== "extract" && !addItem(analyzeUuid(text, encoding), column)) return { error: "row-limit" };
    }
    lineStart = boundary.index + boundary[0].length;
  }
  let duplicateGroups = 0;
  for (const count of counts.values()) if (count > 1) duplicateGroups += 1;
  for (const item of items) {
    const count = item.valid ? counts.get(item.normalized) : undefined;
    if (count && count > 1) item.occurrences = count;
  }
  return { items, duplicateGroups };
}

export type IndexedUuid = { item: UuidAnalysis; index: number };

export function compareUuidTime(a: IndexedUuid, b: IndexedUuid) {
  const first = a.item.epochMs;
  const second = b.item.epochMs;
  if (first == null) return second == null ? a.index - b.index : 1;
  if (second == null) return -1;
  return first - second || (a.item.remainder100ns ?? 0) - (b.item.remainder100ns ?? 0) || a.index - b.index;
}

export function uuidAnalysesToCsv(items: IndexedUuid[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  };
  const columns = ["input", "valid", "normalized", "version", "variant", "timestamp", "node", "bytes", "guid_bytes",
    "position", "timestamp_value", "timestamp_unit", "node_flag"];
  const includeSource = items.some(({ item }) => item.source);
  const includeFields = items.some(({ item }) => item.clockSequence != null || item.randA != null);
  const includeDuplicates = items.some(({ item }) => item.occurrences);
  if (includeFields) columns.push("clock_sequence", "rand_a", "rand_b");
  if (includeSource) columns.push("source_encoding", "line", "column", "start_utf16", "end_utf16");
  if (includeDuplicates) columns.push("occurrences_in_input");
  return [
    columns.join(","),
    ...items.map(({ item, index }) => {
      const cells = [String(item.valid), item.normalized, item.version, item.variant, item.timestamp, item.node,
        item.bytes, item.guidBytes, index + 1, item.timestampValue ?? "", item.timestampUnit ?? "", item.nodeKind ?? ""];
      if (includeFields) cells.push(item.clockSequence ?? "", item.randA ?? "", item.randB ?? "");
      if (includeSource) cells.push(item.source?.encoding ?? "", item.source?.line ?? "", item.source?.column ?? "",
        item.source?.start ?? "", item.source?.end ?? "");
      if (includeDuplicates) cells.push(item.valid ? item.occurrences ?? 1 : "");
      return [spreadsheetCsvCell(item.input), ...cells.map(escape)].join(",");
    }),
  ].join("\n");
}
