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

export const MAX_UUID_INPUT_CHARS = 2 * 1024 * 1024;
export const MAX_UUID_VALUES = 10_000;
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
};

export function analyzeUuid(input: string): UuidAnalysis {
  const fields = parseUuidFields(input);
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
  const guidBytes = [...octets.slice(0, 4).reverse(), ...octets.slice(4, 6).reverse(),
    ...octets.slice(6, 8).reverse(), ...octets.slice(8)].join(" ");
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
  | { items: UuidAnalysis[]; error?: never };

export function analyzeUuidBatch(input: string): UuidBatchResult {
  if (input.length > MAX_UUID_INPUT_CHARS) return { error: "input-limit" };
  const values: string[] = [];
  for (const match of input.matchAll(/[^\r\n,;]+/g)) {
    const text = match[0].trim();
    if (!text) continue;
    let hasToken = false;
    for (const token of text.matchAll(UUID_TEXT_PATTERN)) {
      hasToken = true;
      if (values.length === MAX_UUID_VALUES) return { error: "row-limit" };
      values.push(token[0]);
    }
    if (!hasToken) {
      if (values.length === MAX_UUID_VALUES) return { error: "row-limit" };
      values.push(text);
    }
  }
  return { items: values.map(analyzeUuid) };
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
  const inputCell = (input: string) => /^\s*[=+@-]/.test(input) ? "'" + input : input;
  return [
    "input,valid,normalized,version,variant,timestamp,node,bytes,guid_bytes,position,timestamp_value,timestamp_unit,node_flag",
    ...items.map(({ item, index }) => [
      inputCell(item.input), String(item.valid), item.normalized, item.version, item.variant, item.timestamp, item.node,
      item.bytes, item.guidBytes, index + 1, item.timestampValue ?? "", item.timestampUnit ?? "", item.nodeKind ?? ""
    ].map(escape).join(","))
  ].join("\n");
}
