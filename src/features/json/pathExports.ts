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

import { spreadsheetCsvCell } from "../../utils/csv";
import { jsonPathValue } from "./basic";
import { visitJsonPaths, type JsonPathMatchMode, type JsonPathRow, type JsonValueType } from "./lossless";

export type JsonPathExportFormat = "csv" | "json";
export type JsonPathExport = { kind: "size-limit" } | { kind: "file"; blob: Blob; count: number };
const csvHeader = "path,type,length,value,occurrence,start,end";
const maxExportChars = 16 * 1024 * 1024;
const quote = (value: string) => /[",\r\n]/.test(value) ? '"' + value.replace(/"/g, '""') + '"' : value;

export function exportJsonPaths(input: string, kind: "JSON" | "JSONL", query: string, type: JsonValueType | "", format: JsonPathExportFormat, {
  offset = 0, limit = Infinity, outputLimit = maxExportChars, matchMode = "text",
}: { offset?: number; limit?: number; outputLimit?: number; matchMode?: JsonPathMatchMode } = {}): JsonPathExport {
  const rows: string[] = [];
  const slots = new WeakMap<JsonPathRow, number>();
  const csv = format === "csv";
  const tooLarge = new RangeError("JSON path export exceeds its size limit");
  let size = csv ? csvHeader.length : 2;
  const write = (row: JsonPathRow) => {
    const slot = slots.get(row);
    const value = row.type === "array" || row.type === "object" ? row.value : jsonPathValue(input, row);
    const text = csv
      ? [spreadsheetCsvCell(row.path), row.type, row.length, row.type === "string" ? spreadsheetCsvCell(value) : quote(value),
        row.occurrence ?? "", row.start, row.end].join(",")
      : JSON.stringify({ ...row, value });
    if (slot === undefined) {
      const separator = csv || rows.length > 0 ? 1 : 0;
      size += separator + text.length;
    } else size += text.length - rows[slot].length;
    if (size > outputLimit) throw tooLarge;
    if (slot === undefined) {
      slots.set(row, rows.length);
      rows.push(text);
    } else rows[slot] = text;
  };
  try {
    if (size > outputLimit) return { kind: "size-limit" };
    visitJsonPaths(input, kind, query, type, { offset, limit, matchMode }, { add: write, change: write });
  } catch (error) {
    if (error === tooLarge) return { kind: "size-limit" };
    throw error;
  }
  const content = csv ? [csvHeader, ...rows].join("\n") : "[" + rows.join(",") + "]";
  return { kind: "file", blob: new Blob([content], { type: csv ? "text/csv;charset=utf-8" : "application/json;charset=utf-8" }),
    count: rows.length };
}
