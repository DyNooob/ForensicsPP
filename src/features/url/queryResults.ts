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
import type { UrlQueryEncoding, UrlQueryParameter } from "../../utils/url";

export const URL_QUERY_ENCODINGS = ["encoded", "percent", "form"] as const;
export const URL_QUERY_FILTERS = ["all", "repeated", "empty", "encoding"] as const;
export type UrlQueryFilter = typeof URL_QUERY_FILTERS[number];
export type UrlQueryRow = UrlQueryParameter & { occurrences: number };

export function indexUrlParameters(fields: UrlQueryParameter[], encoding: UrlQueryEncoding): UrlQueryRow[] {
  const counts = new Map<string, number>();
  for (const field of fields) {
    if (field.kind === "separator") continue;
    const { name } = field[encoding];
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return fields.map((field) => ({
    ...field, occurrences: field.kind === "separator" ? 0 : counts.get(field[encoding].name) ?? 0,
  }));
}

export function filterUrlParameters(rows: UrlQueryRow[], query: string, filter: UrlQueryFilter) {
  const needle = query.trim().toLowerCase();
  if (!needle && filter === "all") return rows;
  return rows.filter((row) => {
    if (filter === "repeated" && row.occurrences < 2) return false;
    if (filter === "empty" && row.encoded.value !== "" && row.encoded.value !== null) return false;
    if (filter === "encoding" && row.problems.length === 0) return false;
    return !needle || row.segment.toLowerCase().includes(needle) || URL_QUERY_ENCODINGS.some((encoding) => {
      const field = row[encoding];
      return field.name.toLowerCase().includes(needle) || field.value?.toLowerCase().includes(needle);
    });
  });
}

export function urlParametersToCsv(rows: UrlQueryRow[], encoding: UrlQueryEncoding) {
  return ["position,kind,encoding,name,value,encoded_segment,occurrences,encoding_issues",
    ...rows.map((row) => [
      row.position, row.kind, encoding, row[encoding].name, row[encoding].value, row.segment, row.occurrences, row.problems.join(" "),
    ].map(spreadsheetCsvCell).join(","))
  ].join("\n");
}
