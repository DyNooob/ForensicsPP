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

import { readLosslessJson, type JsonPathRow } from "./lossless";

export type JsonBasicPath = JsonPathRow;
export const MAX_JSON_BYTES = 16 * 1024 * 1024;

export type JsonBasicResult = ReturnType<typeof analyzeBasicJson>;

export function analyzeBasicJson(input: string) {
  const result = readLosslessJson(input);
  if ("error" in result) {
    return { parsed: { ok: false as const, value: null, kind: "", error: result.error ?? "", normalized: "", minified: "", jsonl: "" },
      paths: [] as JsonBasicPath[], pathsTruncated: false, totalPaths: 0, duplicateCount: 0, prettyTruncated: false };
  }
  const { paths, totalPaths, duplicateCount, prettyTruncated, ...parsed } = result;
  return { parsed: { ok: true as const, ...parsed }, paths, pathsTruncated: paths.length < totalPaths, totalPaths, duplicateCount, prettyTruncated };
}

export function parseBasicJson(input: string) {
  return analyzeBasicJson(input).parsed;
}

export function jsonPathValue(input: string, row: JsonBasicPath, jsonlArray?: string) {
  if (row.synthetic && jsonlArray !== undefined) return jsonlArray;
  const raw = input.slice(row.start, row.end);
  return row.type === "string" ? JSON.parse(raw) as string : raw;
}
