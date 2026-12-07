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

export const sqliteBrowsePageSizes = [50, 100, 250, 500] as const;

type ColumnSelection = { mode: "hide" | "show"; names: string[] };
export type StoredSqliteColumnView = { table: string; rowLabel: string | null; selection?: ColumnSelection };
export type SqliteBrowseColumnView = { hidden?: ReadonlySet<string>; rowLabel: string | null; names?: readonly string[] };
export type SqliteBrowseReview = {
  table: string;
  tableSearch: string;
  filter: string;
  filterColumn: string;
  sortColumn: string;
  sortDirection: "asc" | "desc";
  limit: typeof sqliteBrowsePageSizes[number];
  offset: number;
  columns: StoredSqliteColumnView[];
};

export function isSqliteBrowseReview(value: unknown): value is SqliteBrowseReview {
  if (!value || typeof value !== "object") return false;
  const review = value as Partial<SqliteBrowseReview>;
  const { limit, offset, sortDirection, columns } = review;
  return [review.table, review.tableSearch, review.filter, review.filterColumn, review.sortColumn].every(text => typeof text === "string")
    && (sortDirection === "asc" || sortDirection === "desc")
    && limit !== undefined && sqliteBrowsePageSizes.includes(limit)
    && typeof offset === "number" && Number.isSafeInteger(offset) && offset >= 0 && offset % limit === 0
    && Array.isArray(columns) && columns.every(view => view && typeof view.table === "string"
      && (view.rowLabel === null || typeof view.rowLabel === "string")
      && (view.selection === undefined || (view.selection && (view.selection.mode === "hide" || view.selection.mode === "show")
        && Array.isArray(view.selection.names) && view.selection.names.every(name => typeof name === "string"))));
}

export function storeSqliteColumnView(table: string, view: SqliteBrowseColumnView): StoredSqliteColumnView {
  const { hidden, rowLabel, names } = view;
  if (!hidden?.size) return { table, rowLabel };
  const hiddenNames = [...hidden];
  if (names && hidden.size > names.length / 2) {
    const visible = names.filter(name => !hidden.has(name));
    if (visible.length && JSON.stringify(visible).length < JSON.stringify(hiddenNames).length) {
      return { table, rowLabel, selection: { mode: "show", names: visible } };
    }
  }
  return { table, rowLabel, selection: { mode: "hide", names: hiddenNames } };
}

export function restoreSqliteColumnView(view: StoredSqliteColumnView, readNames: () => string[]): SqliteBrowseColumnView {
  const { rowLabel, selection } = view;
  if (!selection) return { rowLabel };
  const selected = new Set(selection.names);
  if (selection.mode === "hide") return { rowLabel, hidden: selected };
  const names = readNames();
  if (!names.some(name => selected.has(name))) return { rowLabel };
  return { rowLabel, names, hidden: new Set(names.filter(name => !selected.has(name))) };
}
