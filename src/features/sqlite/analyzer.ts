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

import { bytesToHex } from "@noble/hashes/utils.js";
import type { Database, SqlValue } from "sql.js";
import { fileSignatureForBytes, hexPreview, previewText } from "../../utils/binary";
import { formatBytes, limitReportText } from "../../utils/files";
import { detectHashType } from "../../utils/hash";
import type {
  SqliteCellSelection,
  SqliteChangeLog,
  SqliteColumnInfo,
  SqliteColumnProfile,
  SqliteContentHit,
  SqliteDataSet,
  SqliteIndexInfo,
  SqlitePrimaryKey,
  SqliteRowTarget,
  SqliteObjectInfo,
  SqliteQueryHistoryEntry,
  SqliteQueryTemplate,
  SqliteTableInfo,
  SqliteValue
} from "../../models";

type SqliteResultReader = {
  exec: (sql: string, params: undefined, config: { useBigInt: true }) => Array<{ columns: string[]; values: SqliteValue[][] }>;
};

function normalizeSqliteInteger(value: SqliteValue): SqliteValue {
  if (typeof value !== "bigint") return value;
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : value;
}

function readSqliteResults(db: SqliteResultReader, sql: string) {
  return db.exec(sql, undefined, { useBigInt: true }).map(({ columns, values }) => ({
    columns,
    values: values.map((row) => row.map(normalizeSqliteInteger)),
  }));
}

export function quoteSqlIdentifier(value: string) {
  return `"${value.replace(/"/g, "\"\"")}"`;
}

export function quoteSqlLiteral(value: string) {
  return `'${value.replace(/'/g, "''")}'`;
}

export function displaySqliteValue(value: SqliteValue) {
  if (value === null) return "NULL";
  if (value instanceof Uint8Array) return `BLOB ${formatBytes(value.byteLength)}`;
  return String(value);
}

export function displaySqliteCell(value: SqliteValue, limit = Infinity) {
  if (Object.is(value, -0)) return "-0";
  if (typeof value !== "string") return displaySqliteValue(value);
  if (value.includes("\0")) return JSON.stringify(value.length > limit ? `${value.slice(0, limit)}…` : value);
  if (value.length > limit) return `${value.slice(0, limit)}…`;
  return value === "" || value === "NULL" || (value.startsWith('"') && value.endsWith('"')) ? JSON.stringify(value) : value;
}

export function sqliteCellClipboardText(value: SqliteValue) {
  if (value instanceof Uint8Array) return bytesToHex(value);
  return typeof value === "string" ? value : displaySqliteCell(value);
}

function escapeSqliteCsv(text: string, quote = false) {
  return quote || /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
}

export function* sqliteCsvChunks(columns: string[], values: SqliteValue[][]) {
  yield sqliteCsvHeader(columns);
  for (const row of values) yield sqliteCsvRow(row);
}

function sqliteCsvHeader(columns: string[]) {
  return columns.map((column) => escapeSqliteCsv(column)).join(",");
}

function sqliteCsvRow(row: SqliteValue[]) {
  const cells = row.map((value) => {
    if (value instanceof Uint8Array) return `X'${bytesToHex(value)}'`;
    if (typeof value === "string") return escapeSqliteCsv(value, value === "" || /^(?:NULL|NaN|[+-]?Infinity|X'[0-9a-f]*')$/i.test(value));
    return value === null ? "NULL" : Object.is(value, -0) ? "-0" : String(value);
  });
  return "\n" + cells.join(",");
}

export function sqliteRowsToCsv(columns: string[], values: SqliteValue[][]) {
  return Array.from(sqliteCsvChunks(columns, values)).join("");
}

function sqliteJsonValue(value: SqliteValue) {
  if (value instanceof Uint8Array) return { type: "blob", hex: bytesToHex(value) };
  if (typeof value === "bigint") return { type: "integer", decimal: String(value) };
  if (typeof value === "number" && (!Number.isFinite(value) || Object.is(value, -0))) {
    return { type: "real", decimal: Object.is(value, -0) ? "-0" : String(value) };
  }
  return value;
}

export function sqliteRowJsonPayload(columns: string[], row: SqliteValue[]) {
  const values = columns.map((_, column) => sqliteJsonValue(row[column] ?? null));
  if (new Set(columns).size < columns.length) return { columns, values };
  return Object.fromEntries(columns.map((column, index) => [column, values[index]]));
}

export function sqliteColumnLabels(columns: string[], unnamed: string) {
  const counts = new Map<string, number>();
  for (const name of columns) counts.set(name, (counts.get(name) ?? 0) + 1);
  return columns.map((name, index) => {
    if ((counts.get(name) ?? 0) > 1) return `${name || unnamed} (#${index + 1})`;
    return name || `${unnamed} ${index + 1}`;
  });
}

export function sqliteQueryExport(sql: string, data: SqliteDataSet) {
  // Keep decimal strings in existing query exports and identify large integer cells by zero-based coordinates.
  const integerCells: [row: number, column: number][] = [];
  const rows = data.values.map((row, rowIndex) => row.map((value, columnIndex) => {
    if (typeof value !== "bigint") return sqliteJsonValue(value);
    integerCells.push([rowIndex, columnIndex]);
    return String(value);
  }));
  return {
    sql,
    columns: data.columns,
    truncated: Boolean(data.truncated),
    rows,
    ...(integerCells.length ? { integerCells } : {}),
  };
}

export function sqliteValueKind(value: SqliteValue) {
  if (value === null) return "NULL";
  if (value instanceof Uint8Array) return "BLOB";
  if (typeof value === "bigint") return "INTEGER";
  if (typeof value === "number") return Number.isInteger(value) ? "INTEGER" : "REAL";
  return "TEXT";
}

export function sqliteValueSize(value: SqliteValue) {
  if (value === null) return 0;
  if (value instanceof Uint8Array) return value.byteLength;
  return new Blob([String(value)]).size;
}

export function sqliteValueBytes(value: SqliteValue) {
  if (value === null) return new Uint8Array();
  if (value instanceof Uint8Array) return value;
  return new TextEncoder().encode(String(value));
}

export function sqliteValueSignature(value: SqliteValue) {
  const bytes = sqliteValueBytes(value);
  if (!bytes.length) return "--";
  return fileSignatureForBytes(bytes)?.label ?? "Binary";
}

export function sqliteValueExportExtension(value: SqliteValue) {
  if (!(value instanceof Uint8Array)) return "txt";
  const signature = fileSignatureForBytes(value);
  if (!signature) return "bin";
  return signature.extensions[0] ?? "bin";
}

export function sqliteCellPreviewRows(value: SqliteValue): Array<[string, string]> {
  if (value === null) return [["Text preview", "NULL"], ["Hex preview", "--"]];
  const bytes = sqliteValueBytes(value);
  return [
    ["Signature", sqliteValueSignature(value)],
    ["Text preview", previewText(bytes, 1200) || "--"],
    ["Hex preview", hexPreview(bytes, 160)]
  ];
}

export function sqliteHexDump(value: SqliteValue, maxBytes = 4096) {
  const bytes = sqliteValueBytes(value);
  const visible = bytes.slice(0, Math.max(0, maxBytes));
  const lines: string[] = [];
  for (let offset = 0; offset < visible.length; offset += 16) {
    const chunk = visible.slice(offset, offset + 16);
    const hex = Array.from(chunk).map((byte) => byte.toString(16).padStart(2, "0").toUpperCase()).join(" ").padEnd(47, " ");
    const ascii = Array.from(chunk).map((byte) => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".").join("");
    lines.push(`${offset.toString(16).padStart(8, "0").toUpperCase()}  ${hex}  ${ascii}`);
  }
  if (bytes.length > visible.length) lines.push(`... ${bytes.length - visible.length} more byte(s)`);
  return lines.join("\n") || "--";
}

export function sqliteValueRisk(column: string, value: SqliteValue): string[] {
  if (value === null || value instanceof Uint8Array) return [];
  const text = String(value).trim();
  if (!text) return [];

  const findings: string[] = [];
  const columnName = column.toLowerCase();
  if (/(?:password|passwd|pwd|token|secret|credential|api[_-]?key|access[_-]?key|refresh[_-]?token|cookie|session|authorization)/i.test(columnName)) {
    findings.push("sensitive column name");
  }
  if (/https?:\/\/[^\s"'<>]+/i.test(text)) findings.push("URL value");
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text)) findings.push("email value");
  const ipv4 = text.match(/(?:^|\s)((?:\d{1,3}\.){3}\d{1,3})(?=\s|$|[:/])/i)?.[1];
  if (ipv4 && ipv4.split(".").every((part) => Number(part) <= 255)) findings.push("IPv4 value");
  if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(text)) findings.push("JWT-like value");
  const hashType = detectHashType(text);
  if (hashType) findings.push(`hash-like ${hashType}`);
  if (/-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/i.test(text)) {
    findings.push("known secret pattern");
  }
  return findings;
}

export function sqliteColumnProfiles(data: SqliteDataSet, columns: SqliteColumnInfo[]): SqliteColumnProfile[] {
  const columnType = new Map(columns.map((column) => [column.name, column.type || "--"]));
  return data.columns.map((column, columnIndex) => {
    const values = data.values.map((row) => row[columnIndex] ?? null);
    const distinct = new Set(values.slice(0, 1000).map(displaySqliteValue));
    const risk = new Set<string>();
    values.slice(0, 300).forEach((value) => sqliteValueRisk(column, value).forEach((item) => risk.add(item)));
    return {
      column,
      type: columnType.get(column) ?? "--",
      nulls: values.filter((value) => value === null).length,
      distinct: distinct.size,
      numeric: values.filter((value) => typeof value === "number" || typeof value === "bigint").length,
      text: values.filter((value) => typeof value === "string").length,
      blob: values.filter((value) => value instanceof Uint8Array).length,
      risk: Array.from(risk),
      sample: values.map(displaySqliteValue).find((value) => value !== "NULL" && value !== "") ?? "--"
    };
  });
}

export function sqliteSensitiveHits(data: SqliteDataSet) {
  const hits: SqliteContentHit[] = [];
  data.values.slice(0, 500).forEach((row, rowIndex) => {
    data.columns.forEach((column, columnIndex) => {
      const value = row[columnIndex] ?? null;
      const risk = sqliteValueRisk(column, value);
      if (!risk.length) return;
      const display = displaySqliteValue(value);
      const type = risk.includes("known secret pattern")
        ? "Secret"
        : risk.some((item) => item.startsWith("hash-like"))
        ? "Hash"
        : risk.includes("URL value")
        ? "URL"
        : risk.includes("JWT-like value")
        ? "JWT"
        : risk.includes("email value")
        ? "Email"
        : risk.includes("IPv4 value")
        ? "IPv4"
        : risk.includes("sensitive column name")
        ? "Sensitive Column"
        : sqliteValueKind(value);
      hits.push({
        rowIndex,
        rowid: data.rowids[rowIndex] ?? null,
        column,
        type,
        value: display,
        risk
      });
    });
  });
  return hits.slice(0, 500);
}

export function sqliteEmptyDataSet(message = ""): SqliteDataSet {
  return { columns: [], values: [], rowids: [], editable: false, message, totalRows: null };
}

export function sqliteInternalRowidIdentifier(columns: SqliteColumnInfo[]) {
  const columnNames = new Set(columns.map((column) => column.name.toLowerCase()));
  return (["rowid", "_rowid_", "oid"] as const).find((identifier) => !columnNames.has(identifier)) ?? null;
}

function sqliteRowidAlias(columns: SqliteColumnInfo[]) {
  const columnNames = new Set(columns.map((column) => column.name.toLowerCase()));
  let alias = "__forensicspp_rowid__";
  while (columnNames.has(alias.toLowerCase())) alias = `_${alias}`;
  return alias;
}

export function getSqliteTables(db: { exec: (sql: string) => Array<{ columns: string[]; values: SqliteValue[][] }> }) {
  const rows = db.exec("SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY type, name")[0]?.values ?? [];
  const withoutRowid = new Set(db.exec("SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'table' AND wr = 1")[0]?.values.flat() ?? []);
  return rows.map((row) => {
    const name = String(row[0] ?? "");
    const type = String(row[1] ?? "");
    const sql = String(row[2] ?? "");
    let count: number | null = null;
    let columns = 0;
    try {
      const countValue = db.exec(`SELECT COUNT(*) FROM ${quoteSqlIdentifier(name)}`)[0]?.values?.[0]?.[0];
      count = countValue == null ? null : Number(countValue);
    } catch {
      count = null;
    }
    try {
      columns = getSqliteColumns(db, name).filter((column) => !column.hidden).length;
    } catch {
      columns = 0;
    }
    return { name, type, sql, rows: Number.isFinite(count) ? count : null, columns, ...(withoutRowid.has(name) ? { withoutRowid: true } : {}) };
  });
}

export function sqliteObjectRisk(type: string, name: string, sql: string) {
  const text = `${type} ${name} ${sql}`;
  const findings: string[] = [];
  if (/\bload_extension\s*\(/i.test(text)) findings.push("loads SQLite extension");
  if (/\battach\s+(?:database\s+)?/i.test(sql)) findings.push("attaches external database");
  return findings;
}

export function getSqliteObjects(db: { exec: (sql: string) => Array<{ columns: string[]; values: SqliteValue[][] }> }): SqliteObjectInfo[] {
  const rows = db.exec("SELECT name, type, tbl_name, rootpage, sql FROM sqlite_master ORDER BY type, tbl_name, name")[0]?.values ?? [];
  return rows.map((row) => {
    const name = String(row[0] ?? "");
    const type = String(row[1] ?? "");
    const tblName = String(row[2] ?? "");
    const rootpage = row[3] == null ? null : Number(row[3]);
    const sql = String(row[4] ?? "");
    return {
      name,
      type,
      tblName,
      rootpage: Number.isFinite(rootpage) ? rootpage : null,
      sql,
      risk: sqliteObjectRisk(type, name, sql)
    };
  });
}

export function getSqliteIndexInfo(db: { exec: (sql: string) => Array<{ columns: string[]; values: SqliteValue[][] }> }, table: string): SqliteIndexInfo[] {
  const rows = db.exec(`PRAGMA index_list(${quoteSqlIdentifier(table)})`)[0]?.values ?? [];
  return rows.map((row) => {
    const name = String(row[1] ?? "");
    const detailRows = db.exec(`PRAGMA index_xinfo(${quoteSqlIdentifier(name)})`)[0]?.values ?? [];
    const terms = detailRows.map((term) => ({
      cid: Number(term[1]),
      column: term[2] == null ? null : String(term[2]),
      descending: Number(term[3]) === 1,
      collation: String(term[4] ?? ""),
      key: Number(term[5]) === 1,
    }));
    return {
      name,
      unique: Number(row[2] ?? 0) === 1,
      origin: String(row[3] ?? ""),
      partial: Number(row[4] ?? 0) === 1,
      columns: terms.flatMap((term) => term.key && term.column !== null ? [term.column] : []),
      terms,
    };
  });
}

export function getSqlitePragmaRows(db: { exec: (sql: string) => Array<{ columns: string[]; values: SqliteValue[][] }> }): Array<[string, string]> {
  const readOne = (sql: string) => {
    try {
      return displaySqliteValue(db.exec(sql)[0]?.values?.[0]?.[0] ?? null);
    } catch {
      return "--";
    }
  };
  return [
    ["SQLite version", readOne("SELECT sqlite_version()")],
    ["Page count", readOne("PRAGMA page_count")],
    ["Page size", readOne("PRAGMA page_size")],
    ["Freelist pages", readOne("PRAGMA freelist_count")],
    ["Journal mode", readOne("PRAGMA journal_mode")],
    ["Auto vacuum", readOne("PRAGMA auto_vacuum")],
    ["Encoding", readOne("PRAGMA encoding")],
    ["User version", readOne("PRAGMA user_version")],
    ["Application ID", readOne("PRAGMA application_id")],
    ["Foreign keys", readOne("PRAGMA foreign_keys")],
    ["Integrity check", readOne("PRAGMA quick_check")]
  ];
}

export function sqliteFindings(fileName: string, objects: SqliteObjectInfo[], tables: SqliteTableInfo[], pragmaRows: Array<[string, string]>) {
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  const triggers = objects.filter((object) => object.type === "trigger");
  const views = objects.filter((object) => object.type === "view");
  const indexes = objects.filter((object) => object.type === "index");
  const internal = tables.filter((table) => /^sqlite_/i.test(table.name));
  const sensitive = objects.filter((object) => /password|token|secret|credential|auth|session|cookie|key|history|message|chat|account/i.test(`${object.name} ${object.sql}`));
  const riskyObjects = objects.filter((object) => object.risk.length);
  const quickCheck = pragmaRows.find(([key]) => key === "Integrity check")?.[1] ?? "";
  if (!objects.length) findings.push({ level: "warn", title: "No sqlite_master objects", detail: "The database opened, but no schema objects were listed." });
  if (quickCheck && quickCheck !== "ok" && quickCheck !== "--") findings.push({ level: "danger", title: "SQLite quick_check anomaly", detail: quickCheck });
  if (triggers.length) findings.push({ level: "warn", title: "Triggers present", detail: triggers.slice(0, 12).map((object) => object.name).join(", ") });
  if (views.length) findings.push({ level: "info", title: "Views present", detail: views.slice(0, 12).map((object) => object.name).join(", ") });
  if (!indexes.length && tables.some((table) => table.type === "table")) findings.push({ level: "info", title: "No user indexes found", detail: "Queries on larger evidence tables may be slow; verify table row counts before broad filtering." });
  if (internal.length) findings.push({ level: "info", title: "SQLite internal tables", detail: internal.map((table) => table.name).join(", ") });
  if (sensitive.length) findings.push({ level: "warn", title: "Sensitive schema names", detail: sensitive.slice(0, 12).map((object) => `${object.type}:${object.name}`).join(", ") });
  if (riskyObjects.length) findings.push({ level: "warn", title: "Schema objects worth review", detail: riskyObjects.slice(0, 12).map((object) => `${object.type}:${object.name} (${object.risk.join(", ")})`).join("\n") });
  if (/\b(history|cache|cookies|webcache|sms|chat|message|contacts|calls|location)\b/i.test(fileName)) findings.push({ level: "info", title: "Evidence-oriented filename", detail: fileName });
  if (!findings.length) findings.push({ level: "info", title: "SQLite database opened", detail: `${tables.length} table/view object(s) available for local browsing, editing, and export.` });
  return findings;
}

export function getSqliteColumns(db: { exec: (sql: string) => Array<{ columns: string[]; values: SqliteValue[][] }> }, table: string): SqliteColumnInfo[] {
  const values = db.exec(`PRAGMA table_xinfo(${quoteSqlIdentifier(table)})`)[0]?.values ?? [];
  return values.map((row) => ({
    name: String(row[1] ?? ""),
    type: String(row[2] ?? ""),
    notNull: Number(row[3] ?? 0) === 1,
    defaultValue: row[4] == null ? null : String(row[4]),
    primaryKey: Number(row[5] ?? 0) > 0,
    primaryKeyOrder: Number(row[5] ?? 0),
    generated: Number(row[6] ?? 0) >= 2,
    hidden: Number(row[6] ?? 0) === 1
  }));
}

export function sqliteFilterWhere(columns: SqliteColumnInfo[], filter: string, filterColumn = "") {
  const value = filter.trim();
  if (!value) return "";
  const like = `%${value.replace(/[\\%_]/g, (match) => `\\${match}`)}%`;
  const selectedColumns = columns.filter((column) => !column.hidden && (!filterColumn || column.name === filterColumn));
  return selectedColumns.length
    ? ` WHERE ${selectedColumns.map((column) => `CAST(${quoteSqlIdentifier(column.name)} AS TEXT) LIKE ${quoteSqlLiteral(like)} ESCAPE '\\'`).join(" OR ")}`
    : " WHERE 0";
}

function sqliteTableOrder(columns: SqliteColumnInfo[], sortColumn: string, sortDirection: "asc" | "desc", rowid: string | null) {
  const sortedColumn = sortColumn ? columns.find((column) => !column.hidden && column.name === sortColumn) : undefined;
  const direction = sortedColumn && sortDirection === "desc" ? "DESC" : "ASC";
  const order = sortedColumn ? [quoteSqlIdentifier(sortedColumn.name)] : [];
  if (rowid) {
    order.push(rowid);
  } else {
    const primaryKey = columns.filter((column) => column.primaryKey && column !== sortedColumn)
      .sort((first, second) => (first.primaryKeyOrder ?? 0) - (second.primaryKeyOrder ?? 0));
    order.push(...primaryKey.map((column) => quoteSqlIdentifier(column.name)));
  }
  return order.length ? ` ORDER BY ${order.map((expression) => `${expression} ${direction}`).join(", ")}` : "";
}

function sqliteTableRowid(table: SqliteTableInfo, columns: SqliteColumnInfo[]) {
  const identifier = table.type === "table" && !table.withoutRowid ? sqliteInternalRowidIdentifier(columns) : null;
  // Qualification prevents SQLite from interpreting a missing quoted identifier as a string.
  return identifier ? { identifier, expression: `${quoteSqlIdentifier(table.name)}.${quoteSqlIdentifier(identifier)}` } : null;
}

export function loadSqliteTableRows(
  db: SqliteResultReader,
  table: SqliteTableInfo,
  columns: SqliteColumnInfo[],
  limit: number,
  offset: number,
  filter: string,
  sortColumn: string,
  sortDirection: "asc" | "desc",
  filterColumn = "",
  knownTotalRows?: number | null,
): SqliteDataSet {
  const tableName = quoteSqlIdentifier(table.name);
  const where = sqliteFilterWhere(columns, filter, filterColumn);
  const boundedLimit = Math.min(1000, Math.max(10, limit));
  const boundedOffset = Math.max(0, offset);
  const rowidAlias = sqliteRowidAlias(columns);
  const rowid = sqliteTableRowid(table, columns);
  const visibleNames = columns.filter((column) => !column.hidden).map((column) => column.name);
  let totalRows = knownTotalRows ?? null;
  if (knownTotalRows === undefined) {
    try {
      const countValue = readSqliteResults(db, `SELECT COUNT(*) FROM ${tableName}${where}`)[0]?.values?.[0]?.[0];
      const count = countValue == null ? null : Number(countValue);
      totalRows = Number.isSafeInteger(count) ? count : null;
    } catch {
      totalRows = null;
    }
  }
  if (rowid) {
    try {
      const orderBy = sqliteTableOrder(columns, sortColumn, sortDirection, rowid.expression);
      const result = readSqliteResults(db, `SELECT ${rowid.expression} AS ${quoteSqlIdentifier(rowidAlias)}, * FROM ${tableName}${where}${orderBy} LIMIT ${boundedLimit} OFFSET ${boundedOffset}`)[0];
      const rowidIndex = result?.columns.indexOf(rowidAlias) ?? -1;
      const visibleColumns = result?.columns.filter((_, index) => index !== rowidIndex) ?? visibleNames;
      const rows = result?.values ?? [];
      const editable = (!result || rowidIndex >= 0) && !visibleColumns.some((name) => name.toLowerCase() === rowid.identifier);
      return {
        columns: visibleColumns,
        values: rows.map((row) => row.filter((_, index) => index !== rowidIndex)),
        rowids: rows.map((row) => {
          const rowid = row[rowidIndex];
          if (!editable) return null;
          if (typeof rowid === "bigint") return String(rowid);
          return typeof rowid === "number" && Number.isSafeInteger(rowid) ? rowid : null;
        }),
        editable,
        message: totalRows === null ? `${rows.length} rows` : `${rows.length}/${totalRows} rows`,
        totalRows
      };
    } catch {
      // Some virtual tables do not expose an accessible rowid.
    }
  }
  const orderBy = sqliteTableOrder(columns, sortColumn, sortDirection, null);
  const keyColumns = table.withoutRowid ? columns.filter((column) => column.primaryKey)
    .sort((first, second) => (first.primaryKeyOrder ?? 0) - (second.primaryKeyOrder ?? 0)) : [];
  // Preserve the original SQLite bytes of TEXT keys, even when they cannot round-trip through Unicode.
  const keyProjection = keyColumns.map(({ name }) => {
    const column = quoteSqlIdentifier(name);
    return `, CASE typeof(${column}) WHEN 'text' THEN CAST(${column} AS BLOB) END`;
  }).join("");
  const result = readSqliteResults(db, `SELECT *${keyProjection} FROM ${tableName}${where}${orderBy} LIMIT ${boundedLimit} OFFSET ${boundedOffset}`)[0];
  const valueCount = (result?.columns.length ?? visibleNames.length + keyColumns.length) - keyColumns.length;
  const names = result?.columns.slice(0, valueCount) ?? visibleNames;
  const indexes = keyColumns.map(({ name }) => names.indexOf(name));
  const primaryKeys = keyColumns.length && indexes.every((index) => index >= 0) ? result?.values.map((row) => {
    const key: SqlitePrimaryKey = [];
    for (const [index, column] of keyColumns.entries()) {
      const value = row[indexes[index]];
      const raw = row[valueCount + index];
      if (value == null || (typeof value === "string" && !(raw instanceof Uint8Array))) return null;
      key.push({ column: column.name, value, ...(typeof value === "string" && raw instanceof Uint8Array ? { textBytes: raw } : {}) });
    }
    return key;
  }) ?? [] : undefined;
  return {
    columns: names,
    values: result?.values.map((row) => row.slice(0, valueCount)) ?? [],
    rowids: [],
    ...(primaryKeys ? { primaryKeys } : {}),
    editable: Boolean(primaryKeys),
    message: result ? (totalRows === null ? `${result.values.length} rows` : `${result.values.length}/${totalRows} rows`) : "",
    totalRows
  };
}

type SqliteQueryMode = "read" | "write" | "isolated";
type SqliteQueryPlan = {
  mode: SqliteQueryMode;
  statements: Array<{ sql: string; mode: SqliteQueryMode }>;
};

const sqliteWriteCommands = new Set(["INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "REINDEX", "ANALYZE"]);
const sqliteConnectionCommands = new Set(["BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE", "ATTACH", "DETACH", "VACUUM"]);
const sqliteArgumentInspectionPragmas = new Set([
  "FOREIGN_KEY_CHECK", "FOREIGN_KEY_LIST", "INDEX_INFO", "INDEX_LIST", "INDEX_XINFO",
  "INTEGRITY_CHECK", "QUICK_CHECK", "TABLE_INFO", "TABLE_XINFO", "TABLE_LIST"
]);
const sqliteInspectionPragmas = new Set([
  "APPLICATION_ID", "COLLATION_LIST", "COMPILE_OPTIONS", "DATABASE_LIST", "ENCODING", "FOREIGN_KEYS",
  "FREELIST_COUNT", "FUNCTION_LIST", "JOURNAL_MODE", "MODULE_LIST", "PAGE_COUNT", "PAGE_SIZE",
  "PRAGMA_LIST", "QUERY_ONLY", "SCHEMA_VERSION", "USER_VERSION"
]);

function sqliteCommandIndex(tokens: string[]) {
  if (tokens[0] !== "EXPLAIN") return 0;
  return tokens[1] === "QUERY" && tokens[2] === "PLAN" ? 3 : 1;
}

function sqliteStatementMode(tokens: string[]): SqliteQueryMode {
  let command = sqliteCommandIndex(tokens);
  const explain = command !== 0;
  if (tokens[command] === "WITH") {
    command += tokens[command + 1] === "RECURSIVE" ? 2 : 1;
    while (true) {
      command += 1; // CTE name
      if (tokens[command] === "(") command += 2; // Optional column list
      if (tokens[command++] !== "AS") return "read";
      if (tokens[command] === "NOT") command += 1;
      if (tokens[command] === "MATERIALIZED") command += 1;
      if (tokens[command] !== "(") return "read";
      command += 2; // CTE body
      if (tokens[command] !== ",") break;
      command += 1;
    }
  }

  const verb = tokens[command];
  if (verb === "PRAGMA") {
    let name = command + 1;
    if (tokens[name + 1] === ".") name += 2;
    const pragma = tokens[name]?.replace(/^["'`\[]|["'`\]]$/g, "");
    if (sqliteArgumentInspectionPragmas.has(pragma) && tokens[name + 1] !== "=") return "read";
    if (sqliteInspectionPragmas.has(pragma) && tokens.length === name + 1) return "read";
    // These are database header values which SQLite can roll back with the batch.
    return !explain && (pragma === "USER_VERSION" || pragma === "APPLICATION_ID") ? "write" : "isolated";
  }
  // EXPLAIN only runs bytecode that reports the plan, except for prepare-time PRAGMAs above.
  if (explain) return "read";
  if (sqliteConnectionCommands.has(verb)) return "isolated";
  return sqliteWriteCommands.has(verb) ? "write" : "read";
}

export function planSqliteQuery(sql: string): SqliteQueryPlan {
  const statements: SqliteQueryPlan["statements"] = [];
  let start = 0;
  let depth = 0;
  let tokens: string[] = [];
  const pushStatement = (end: number) => {
    if (tokens.length) statements.push({ sql: sql.slice(start, end), mode: sqliteStatementMode(tokens) });
    start = end + 1;
    tokens = [];
  };
  // Match escaped SQL quotes, identifiers, variables and comments before punctuation.
  const lexemes = /\uFEFF|--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|'(?:''|[^'])*(?:'|$)|"(?:""|[^"])*(?:"|$)|`(?:``|[^`])*(?:`|$)|\[[^\]]*(?:\]|$)|\$[\w\u0080-\uffff]+(?:::[\w\u0080-\uffff]+)*(?:\([^\s)]*\))?|[:@][\w\u0080-\uffff]+|[\w$\u0080-\uffff]+|[^\s]/g;
  for (const match of sql.matchAll(lexemes)) {
    const value = match[0];
    if (value === "\uFEFF" || value.startsWith("--") || value.startsWith("/*")) continue;
    if (value === "(") {
      if (depth++ === 0) tokens.push(value);
      continue;
    }
    if (value === ")" && depth > 0) {
      if (--depth === 0) tokens.push(value);
      continue;
    }
    if (depth) continue;
    if (value === ";") {
      const command = sqliteCommandIndex(tokens);
      const modifier = tokens[command + 1];
      const object = tokens[command + (modifier === "TEMP" || modifier === "TEMPORARY" ? 2 : 1)];
      const trigger = tokens[command] === "CREATE" && object === "TRIGGER";
      if (!trigger || (tokens.at(-2) === ";" && tokens.at(-1) === "END")) {
        pushStatement(match.index);
        continue;
      }
    }
    tokens.push(value.toUpperCase());
  }
  pushStatement(sql.length);
  const mode = statements.some(statement => statement.mode === "isolated") ? "isolated"
    : statements.some(statement => statement.mode === "write") ? "write" : "read";
  return { mode, statements };
}

export function runSqliteQuery(db: Pick<Database, "prepare" | "run">, query: string | SqliteQueryPlan): SqliteDataSet {
  const plan = typeof query === "string" ? planSqliteQuery(query) : query;
  if (!plan.statements.length) return sqliteEmptyDataSet();
  if (plan.statements.some(({ sql }) => sql.includes("\0"))) throw new Error("SQL contains a NUL character.");
  const transactional = plan.mode === "write";
  if (transactional) db.run("SAVEPOINT forensicspp_query_batch");
  let result = sqliteEmptyDataSet("Statement executed");
  try {
    for (const command of plan.statements) {
      const statement = db.prepare(command.sql);
      try {
        const columns = statement.getColumnNames();
        const values: SqliteValue[][] = [];
        let truncated = false;
        while (statement.step()) {
          if (values.length < 2000) values.push(statement.get(null, { useBigInt: true }).map(normalizeSqliteInteger));
          else {
            truncated = true;
            // Read statements can stop here. Finish stepping through writes with RETURNING.
            if (command.mode === "read") break;
          }
        }
        if (columns.length) result = { ...sqliteEmptyDataSet(`${values.length} rows`), columns, values, totalRows: values.length, truncated };
      } finally {
        statement.free();
      }
    }
    if (transactional) db.run("RELEASE forensicspp_query_batch");
    return result;
  } catch (error) {
    if (transactional) {
      try {
        db.run("ROLLBACK TO forensicspp_query_batch; RELEASE forensicspp_query_batch");
      } catch {
        // SQLite may have already rolled back the transaction, for example on INSERT OR ROLLBACK.
      }
    }
    throw error;
  }
}

export function sqliteQueryHistoryToCsv(rows: SqliteQueryHistoryEntry[]) {
  const escape = (value: string | number | boolean) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["at", "mutating", "rows", "columns", "message", "sql"].join(","),
    ...rows.map((row) => [row.at, row.mutating, row.rows, row.columns, row.message, row.sql].map(escape).join(","))
  ].join("\n");
}

export function sqliteQueryTemplates(table: SqliteTableInfo | null, columns: SqliteColumnInfo[]): SqliteQueryTemplate[] {
  if (!table) {
    return [
      {
        label: "List objects",
        sql: "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master ORDER BY type, tbl_name, name;",
        detail: "查看 sqlite_master 中的表、视图、索引和触发器。",
        level: "info"
      },
      {
        label: "Database metadata",
        sql: "PRAGMA database_list;\nPRAGMA quick_check;\nPRAGMA page_count;\nPRAGMA freelist_count;",
        detail: "快速查看数据库元信息和完整性检查结果。",
        level: "info"
      }
    ];
  }
  const tableName = quoteSqlIdentifier(table.name);
  const timeColumn = columns.find((column) => /\b(ts|time|date|created|updated|modified|deleted|last|expires)\b/i.test(column.name))?.name ?? "";
  const rowid = sqliteTableRowid(table, columns)?.expression;
  const rowPrefix = rowid ? `${rowid}, ` : "";
  const templates: SqliteQueryTemplate[] = [
    {
      label: "Preview current table",
      sql: `SELECT ${rowPrefix}* FROM ${tableName} LIMIT 100;`,
      detail: "预览当前表记录。",
      level: "info"
    },
    {
      label: "Count rows",
      sql: `SELECT COUNT(*) AS row_count FROM ${tableName};`,
      detail: "统计当前表行数，和侧栏记录数交叉核对。",
      level: "info"
    },
    {
      label: "Schema for table",
      sql: `PRAGMA table_info(${tableName});\nPRAGMA index_list(${tableName});`,
      detail: "查看当前表列、主键、索引信息。",
      level: "info"
    }
  ];
  if (timeColumn) {
    templates.push({
      label: "Timeline candidates",
      sql: `SELECT ${rowPrefix}${quoteSqlIdentifier(timeColumn)}, * FROM ${tableName} WHERE ${quoteSqlIdentifier(timeColumn)} IS NOT NULL ORDER BY ${quoteSqlIdentifier(timeColumn)} DESC LIMIT 200;`,
      detail: `按疑似时间字段 ${timeColumn} 排序，辅助时间线分析。`,
      level: "info"
    });
  }
  return templates;
}

type SqliteTableExportScope = {
  filter: string;
  sortColumn: string;
  sortDirection: "asc" | "desc";
  filterColumn: string;
  limit: number;
};

function sqliteTableExportSelect(
  db: SqliteResultReader,
  table: SqliteTableInfo,
  columns: SqliteColumnInfo[],
  { filter, sortColumn, sortDirection, filterColumn, limit }: SqliteTableExportScope,
) {
  const tableName = quoteSqlIdentifier(table.name);
  const where = sqliteFilterWhere(columns, filter, filterColumn);
  let rowid = sqliteTableRowid(table, columns)?.expression ?? null;
  if (rowid) {
    try {
      readSqliteResults(db, `SELECT ${rowid} FROM ${tableName} LIMIT 0`);
    } catch {
      rowid = null;
    }
  }
  const orderBy = sqliteTableOrder(columns, sortColumn, sortDirection, rowid);
  return `SELECT * FROM ${tableName}${where}${orderBy} LIMIT ${limit + 1}`;
}

export function loadSqliteTableRowsForExport(
  db: SqliteResultReader,
  table: SqliteTableInfo,
  columns: SqliteColumnInfo[],
  filter: string,
  sortColumn: string,
  sortDirection: "asc" | "desc",
  maxRows = 50000,
  filterColumn = ""
): SqliteDataSet {
  const limit = Math.max(1, maxRows);
  const result = readSqliteResults(db, sqliteTableExportSelect(db, table, columns, { filter, sortColumn, sortDirection, filterColumn, limit }))[0];
  const truncated = (result?.values.length ?? 0) > limit;
  const values = truncated && result ? result.values.slice(0, limit) : result?.values ?? [];
  return {
    columns: result?.columns ?? columns.filter((column) => !column.hidden).map((column) => column.name),
    values,
    rowids: [],
    editable: false,
    message: result ? `${values.length} exported row(s)` : "",
    totalRows: values.length,
    truncated,
  };
}

const waitForCsvTurn = () => new Promise<void>(resolve => setTimeout(resolve, 0));

export async function exportSqliteTableCsv(
  db: SqliteResultReader & Pick<Database, "prepare">,
  table: SqliteTableInfo,
  columns: SqliteColumnInfo[],
  scope: SqliteTableExportScope,
  signal: AbortSignal,
  onProgress: (rows: number) => void,
) {
  // Show the export controls before preparing or stepping the statement.
  await waitForCsvTurn();
  signal.throwIfAborted();
  const statement = db.prepare(sqliteTableExportSelect(db, table, columns, scope));
  const release = () => statement.free();
  // A write or a database replacement can abort between turns. Release the
  // cursor immediately so the next operation can use or close the database.
  signal.addEventListener("abort", release, { once: true });
  try {
    const parts: Blob[] = [];
    let chunk = [sqliteCsvHeader(statement.getColumnNames())];
    let chunkLength = chunk[0].length;
    let rows = 0;
    let truncated = false;
    let turnStarted = performance.now();
    let turnRows = 0;
    while (statement.step()) {
      if (rows === scope.limit) {
        truncated = true;
        break;
      }
      const row = sqliteCsvRow(statement.get(null, { useBigInt: true }));
      chunk.push(row);
      chunkLength += row.length;
      rows += 1;
      turnRows += 1;
      if (chunkLength >= 128 * 1024) {
        parts.push(new Blob([chunk.join("")]));
        chunk = [];
        chunkLength = 0;
      }
      if (turnRows >= 1024 || performance.now() - turnStarted >= 8) {
        onProgress(rows);
        await waitForCsvTurn();
        signal.throwIfAborted();
        turnStarted = performance.now();
        turnRows = 0;
      }
    }
    if (chunk.length) parts.push(new Blob([chunk.join("")]));
    return { blob: new Blob(parts, { type: "text/csv;charset=utf-8" }), rows, truncated };
  } finally {
    signal.removeEventListener("abort", release);
    if (!signal.aborted) release();
  }
}

export function sqlitePrimaryKeyJson(primaryKey: SqlitePrimaryKey) {
  return sqliteRowJsonPayload(primaryKey.map(({ column }) => column), primaryKey.map(({ value }) => value));
}

export function sqliteRowTarget(data: SqliteDataSet, rowIndex: number): SqliteRowTarget | null {
  const rowid = data.rowids[rowIndex];
  if (rowid != null) return { rowid };
  const primaryKey = data.primaryKeys?.[rowIndex];
  return primaryKey ? { rowid: null, primaryKey } : null;
}

export function sqliteRowTargetKey(target: SqliteRowTarget) {
  if (target.rowid != null) return `rowid:${target.rowid}`;
  return JSON.stringify(target.primaryKey.map(({ column, value, textBytes }) => [
    column, textBytes ? { textHex: bytesToHex(textBytes) } : sqliteJsonValue(value)
  ]));
}

export function sqliteRowWhere(target: SqliteRowTarget, columns: SqliteColumnInfo[]) {
  if (target.rowid != null) {
    const rowid = sqliteInternalRowidIdentifier(columns);
    if (!rowid) return null;
    return { sql: `${quoteSqlIdentifier(rowid)} = CAST(? AS INTEGER)`, params: [target.rowid] };
  }
  if (!target.primaryKey.length) return null;
  const params: SqlValue[] = [];
  const expressions = target.primaryKey.map(({ column, value, textBytes }) => {
    const identifier = quoteSqlIdentifier(column);
    if (textBytes) {
      params.push(textBytes);
      return `typeof(${identifier}) = 'text' AND CAST(${identifier} AS BLOB) = ?`;
    }
    if (typeof value === "bigint") {
      params.push(String(value));
      return `${identifier} = CAST(? AS INTEGER)`;
    }
    params.push(value);
    return `${identifier} = ?`;
  });
  return { sql: expressions.join(" AND "), params };
}

export function sqliteSelectedRowIndex(data: SqliteDataSet, selectedCell: Pick<SqliteCellSelection, "rowid" | "primaryKey" | "rowIndex">) {
  const { rowid, primaryKey, rowIndex } = selectedCell;
  if (rowid != null) return data.rowids.indexOf(rowid);
  if (primaryKey) {
    const key = sqliteRowTargetKey({ rowid: null, primaryKey });
    return data.primaryKeys?.findIndex((candidate) => candidate != null && sqliteRowTargetKey({ rowid: null, primaryKey: candidate }) === key) ?? -1;
  }
  return sqliteRowTarget(data, rowIndex) === null ? rowIndex : -1;
}

export function sqliteSelectedRowJson(data: SqliteDataSet, selectedCell: SqliteCellSelection | null) {
  if (!selectedCell) return "";
  const rowIndex = sqliteSelectedRowIndex(data, selectedCell);
  const row = data.values[rowIndex];
  if (!row) return "";
  const payload = sqliteRowJsonPayload(data.columns, row);
  return JSON.stringify({ rowid: selectedCell.rowid, ...(selectedCell.primaryKey ? { primaryKey: sqlitePrimaryKeyJson(selectedCell.primaryKey) } : {}), rowIndex: rowIndex + 1, values: payload }, null, 2);
}

export function sqliteSelectedRowData(data: SqliteDataSet, selectedCell: SqliteCellSelection | null): SqliteDataSet | null {
  if (!selectedCell) return null;
  const rowIndex = sqliteSelectedRowIndex(data, selectedCell);
  const row = data.values[rowIndex];
  if (!row) return null;
  return {
    columns: data.columns,
    values: [row],
    rowids: [selectedCell.rowid],
    ...(selectedCell.primaryKey ? { primaryKeys: [selectedCell.primaryKey] } : {}),
    editable: false,
    message: `row ${rowIndex + 1}`,
    totalRows: 1
  };
}

export function sqliteReportText(info: {
  fileName: string;
  fileSize: number;
  tables: SqliteTableInfo[];
  objects: SqliteObjectInfo[];
  pragmaRows: Array<[string, string]>;
  findings: Array<{ level: string; title: string; detail: string }>;
  selectedTable: string;
  columns: SqliteColumnInfo[];
  indexes: SqliteIndexInfo[];
  profiles: SqliteColumnProfile[];
  contentHits: SqliteContentHit[];
  changeLog: SqliteChangeLog[];
  queryHistory: SqliteQueryHistoryEntry[];
}) {
  return [
    "# SQLite Evidence Browser Report",
    "",
    "## Database",
    `- Name: ${info.fileName || "--"}`,
    `- Size: ${info.fileSize ? formatBytes(info.fileSize) : "--"}`,
    `- Tables/views: ${info.tables.length}`,
    `- Objects: ${info.objects.length}`,
    "",
    "## PRAGMA / Metadata",
    ...info.pragmaRows.map(([key, value]) => `- ${key}: ${limitReportText(value, 600)}`),
    "",
    "## Findings",
    ...info.findings.map((finding) => `- [${finding.level.toUpperCase()}] ${finding.title}: ${limitReportText(finding.detail, 1200)}`),
    "",
    "## Objects",
    ...info.objects.slice(0, 160).map((object) => `- ${object.type} ${object.name} table=${object.tblName || "--"} rootpage=${object.rootpage ?? "--"}${object.risk.length ? ` review=${object.risk.join(", ")}` : ""}`),
    "",
    `## Current Table: ${info.selectedTable || "--"}`,
    ...info.columns.map((column) => `- ${column.name}: ${column.type || "--"} not_null=${column.notNull ? "yes" : "no"} pk=${column.primaryKey ? "yes" : "no"} default=${column.defaultValue ?? "--"}`),
    "",
    "## Column Profile",
    ...(info.profiles.length
      ? info.profiles.map((profile) => `- ${profile.column}: type=${profile.type} nulls=${profile.nulls} distinct=${profile.distinct} review=${profile.risk.join(", ") || "--"} sample=${limitReportText(profile.sample, 240)}`)
      : ["- --"]),
    "",
    "## Sensitive Value Hits",
    ...(info.contentHits.length
      ? info.contentHits.slice(0, 120).map((hit) => `- row=${hit.rowid ?? hit.rowIndex + 1} column=${hit.column} type=${hit.type} review=${hit.risk.join(", ")} value=${limitReportText(hit.value, 400)}`)
      : ["- --"]),
    "",
    "## Change Log",
    ...(info.changeLog.length
      ? info.changeLog.map((entry) => `- ${entry.at} [${entry.action}] table=${entry.table || "--"} rowid=${entry.rowid ?? "--"}${entry.column ? ` column=${entry.column}` : ""}: ${limitReportText(entry.detail, 800)}`)
      : ["- --"]),
    "",
    "## Query History",
    ...(info.queryHistory.length
      ? info.queryHistory.map((entry) => `- ${entry.at} ${entry.mutating ? "[MUTATING]" : "[READ]"} rows=${entry.rows} columns=${entry.columns}\n  ${limitReportText(entry.sql, 1000)}`)
      : ["- --"]),
    "",
    "## Indexes",
    ...(info.indexes.length
      ? info.indexes.map((index) => `- ${index.name}: unique=${index.unique ? "yes" : "no"} origin=${index.origin || "--"} partial=${index.partial ? "yes" : "no"} columns=${index.columns.join(", ") || "--"}`)
      : ["- --"])
  ].join("\n");
}

export function sqliteTriageCards(info: {
  fileName: string;
  fileSize: number;
  tables: SqliteTableInfo[];
  objects: SqliteObjectInfo[];
  findings: Array<{ level: string; title: string; detail: string }>;
  selectedTable: string;
  columns: SqliteColumnInfo[];
  data: SqliteDataSet;
  contentHits: SqliteContentHit[];
  dirty: boolean;
}) {
  const danger = info.findings.filter((finding) => finding.level === "danger").length;
  const warn = info.findings.filter((finding) => finding.level === "warn").length;
  const selected = info.tables.find((table) => table.name === info.selectedTable);
  const riskyObjects = info.objects.filter((object) => object.risk.length);
  return [
    {
      label: "数据库",
      value: info.fileName || "--",
      level: danger ? "danger" : warn ? "warn" : info.fileName ? "info" : "warn",
      detail: info.fileSize ? `${formatBytes(info.fileSize)}; ${info.tables.length} table/view object(s).` : "等待 SQLite 文件。"
    },
    {
      label: "当前表",
      value: selected?.name ?? "--",
      level: info.contentHits.length ? "warn" : "info",
      detail: selected ? `${selected.type}; ${selected.columns} columns; ${selected.rows ?? "?"} rows; page ${info.data.message || "--"}.` : "尚未选择表。"
    },
    {
      label: "敏感线索",
      value: `${info.contentHits.length} hit(s)`,
      level: info.contentHits.length ? "warn" : "info",
      detail: info.contentHits.slice(0, 3).map((hit) => `${hit.column}:${hit.type}`).join(" / ") || "当前页未命中敏感值。"
    },
    {
      label: "修改状态",
      value: info.dirty ? "pending export" : "clean",
      level: info.dirty ? "warn" : "info",
      detail: `${riskyObjects.length} review-marked object(s); ${info.columns.length} selected columns.`
    }
  ];
}

export function sqliteBriefing(info: {
  fileName: string;
  fileSize: number;
  tables: SqliteTableInfo[];
  objects: SqliteObjectInfo[];
  pragmaRows: Array<[string, string]>;
  findings: Array<{ level: string; title: string; detail: string }>;
  selectedTable: string;
  columns: SqliteColumnInfo[];
  indexes: SqliteIndexInfo[];
  profiles: SqliteColumnProfile[];
  contentHits: SqliteContentHit[];
  selectedCell: SqliteCellSelection | null;
  data: SqliteDataSet;
  dirty: boolean;
  changeLog: SqliteChangeLog[];
  queryHistory: SqliteQueryHistoryEntry[];
}) {
  const selected = info.tables.find((table) => table.name === info.selectedTable);
  return limitReportText([
    "# SQLite Evidence Browser Briefing",
    `Generated: ${new Date().toISOString()}`,
    "",
    "## Database",
    `- Name: ${info.fileName || "--"}`,
    `- Size: ${info.fileSize ? formatBytes(info.fileSize) : "--"}`,
    `- Tables/views: ${info.tables.length}`,
    `- Objects: ${info.objects.length}`,
    `- Dirty/export pending: ${info.dirty ? "yes" : "no"}`,
    `- Change log entries: ${info.changeLog.length}`,
    `- Query history entries: ${info.queryHistory.length}`,
    "",
    "## Current Table",
    selected
      ? `- Name: ${selected.name}\n- Type: ${selected.type}\n- Rows: ${selected.rows ?? "--"}\n- Columns: ${selected.columns}\n- Current page: ${info.data.message || "--"}`
      : "- --",
    "",
    "## Current Cell",
    info.selectedCell
      ? `- Row: ${info.selectedCell.rowid == null ? info.selectedCell.rowIndex + 1 : `rowid ${info.selectedCell.rowid}`}\n- Column: ${info.selectedCell.column}\n- Type: ${sqliteValueKind(info.selectedCell.value)}\n- Size: ${formatBytes(sqliteValueSize(info.selectedCell.value))}\n- Signature: ${sqliteValueSignature(info.selectedCell.value)}\n- Check markers: ${sqliteValueRisk(info.selectedCell.column, info.selectedCell.value).join(", ") || "--"}\n- Text preview: ${limitReportText(previewText(sqliteValueBytes(info.selectedCell.value), 1200) || displaySqliteValue(info.selectedCell.value), 1200)}\n- Hex preview: ${hexPreview(sqliteValueBytes(info.selectedCell.value), 160)}`
      : "- --",
    "",
    "## Findings",
    ...(info.findings.length
      ? info.findings.map((finding) => `- [${finding.level.toUpperCase()}] ${finding.title}: ${limitReportText(finding.detail, 900)}`)
      : ["- --"]),
    "",
    "## Column Profile",
    ...(info.profiles.length
      ? info.profiles.slice(0, 80).map((profile) => `- ${profile.column}: type=${profile.type} nulls=${profile.nulls} distinct=${profile.distinct} review=${profile.risk.join(", ") || "--"} sample=${limitReportText(profile.sample, 240)}`)
      : ["- --"]),
    "",
    "## Sensitive Hits",
    ...(info.contentHits.length
      ? info.contentHits.slice(0, 100).map((hit) => `- row=${hit.rowid ?? hit.rowIndex + 1} column=${hit.column} type=${hit.type} review=${hit.risk.join(", ")} value=${limitReportText(hit.value, 400)}`)
      : ["- --"]),
    "",
    "## Change Log",
    ...(info.changeLog.length
      ? info.changeLog.slice(-80).map((entry) => `- ${entry.at} [${entry.action}] table=${entry.table || "--"} rowid=${entry.rowid ?? "--"}${entry.column ? ` column=${entry.column}` : ""}: ${limitReportText(entry.detail, 600)}`)
      : ["- --"]),
    "",
    "## Query History",
    ...(info.queryHistory.length
      ? info.queryHistory.slice(0, 40).map((entry) => `- ${entry.at} ${entry.mutating ? "MUTATING" : "READ"} rows=${entry.rows} columns=${entry.columns} ${limitReportText(entry.sql, 500)}`)
      : ["- --"]),
    "",
    "## PRAGMA",
    ...info.pragmaRows.map(([key, value]) => `- ${key}: ${limitReportText(value, 600)}`)
  ].join("\n"), 30000);
}
