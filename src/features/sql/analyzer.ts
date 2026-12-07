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

import type { SqlColumn, SqlDumpRow, SqlFinding, SqlParseResult, SqlTable } from "../../models";
import { spreadsheetCsvCell } from "../../utils/csv";
import { detectHashType } from "../../utils/hash";

const identifier = String.raw`(?:"(?:[^"]|"")*"|\x60(?:[^\x60]|\x60\x60)*\x60|\[(?:[^\]]|\]\])*\]|[\w$\u0080-\uFFFF]+)`;
const qualified = identifier + String.raw`(?:\s*\.\s*` + identifier + ")*";
const createPattern = new RegExp(String.raw`^CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?` + "(" + qualified + ")" + String.raw`\s*\(`, "i");
const columnPattern = new RegExp("^(" + identifier + ")" + String.raw`(?:\s+([\s\S]+))?$`);
const insertPattern = new RegExp(String.raw`^(?:INSERT\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE|OR\s+(?:ABORT|FAIL|IGNORE|REPLACE|ROLLBACK))\s+)*|REPLACE\s+(?:(?:LOW_PRIORITY|DELAYED)\s+)*)INTO\s+` + "(" + qualified + ")" + String.raw`\s*`, "i");
const usePattern = new RegExp("^USE\\s+(" + identifier + ")$", "i");

const DEFAULT_LIMITS = { rows: 100_000, cells: 500_000 };

function quotedEnd(text: string, index: number) {
  const first = text[index];
  if (first === "$" && (index === 0 || !/[\w$]/.test(text[index - 1]))) {
    const tag = /^\$(?:[A-Za-z_][\w]*)?\$/.exec(text.slice(index, index + 256))?.[0];
    if (tag) {
      const close = text.indexOf(tag, index + tag.length);
      return close < 0 ? text.length : close + tag.length;
    }
  }
  if (first !== "'" && first !== '"' && first !== '\x60' && first !== "[") return index;
  const close = first === "[" ? "]" : first;
  for (let cursor = index + 1; cursor < text.length; cursor += 1) {
    if (text[cursor] === "\\" && first !== "[") cursor += 1;
    else if (text[cursor] === close) {
      if (text[cursor + 1] !== close) return cursor + 1;
      cursor += 1;
    }
  }
  return text.length;
}

function sqlLayout(source: string, compact: boolean) {
  const chunks: string[] = [];
  let cursor = 0;
  let plainStart = 0;
  let lineStartsWithWhitespace = true;
  const appendPlain = (end: number) => {
    const part = source.slice(plainStart, end);
    if (part) chunks.push(compact ? part.replace(/\s+/g, " ") : part);
  };
  while (cursor < source.length) {
    const char = source[cursor];
    let end = quotedEnd(source, cursor);
    let keep = true;
    if (end === cursor && source.startsWith("/*", cursor)) {
      const close = source.indexOf("*/", cursor + 2);
      end = close < 0 ? source.length : close + 2;
      keep = compact && ["!", "+"].includes(source[cursor + 2]);
    } else if (end === cursor && ((source.startsWith("--", cursor) && (cursor + 2 === source.length || /\s/.test(source[cursor + 2])))
      || (char === "#" && lineStartsWithWhitespace))) {
      const close = source.indexOf("\n", cursor);
      end = close < 0 ? source.length : close;
      keep = false;
    }
    if (end > cursor) {
      appendPlain(cursor);
      chunks.push(keep ? source.slice(cursor, end) : " ");
      cursor = end;
      plainStart = end;
      lineStartsWithWhitespace = false;
    } else {
      if (char === "\n" || char === "\r") lineStartsWithWhitespace = true;
      else if (lineStartsWithWhitespace && !/\s/.test(char)) lineStartsWithWhitespace = false;
      cursor += 1;
    }
  }
  appendPlain(source.length);
  return chunks.join("");
}

export function stripSqlComments(sql: string) {
  return sqlLayout(sql, false);
}

export function minifySqlText(value: string) {
  return sqlLayout(value, true).trim();
}

function* sqlStatements(sql: string) {
  let start = 0;
  let cursor = 0;
  let delimiter = ";";
  while (cursor < sql.length) {
    // MySQL client directives keep a routine body together, so its internal INSERTs are not dump rows.
    if ((sql[cursor] === "D" || sql[cursor] === "d") && sql.slice(cursor, cursor + 9).toUpperCase() === "DELIMITER"
      && !sql.slice(start, cursor).trim()) {
      const end = sql.indexOf("\n", cursor);
      const directive = /^DELIMITER[ \t]+(\S+)\s*$/i.exec(sql.slice(cursor, end < 0 ? sql.length : end));
      if (directive) {
        delimiter = directive[1];
        start = cursor = end < 0 ? sql.length : end + 1;
        continue;
      }
    }
    if (sql.startsWith(delimiter, cursor)) {
      const statement = sql.slice(start, cursor).trim();
      if (statement) yield statement;
      start = cursor += delimiter.length;
      continue;
    }
    const end = quotedEnd(sql, cursor);
    cursor = end > cursor ? end : cursor + 1;
  }
  const tail = sql.slice(start).trim();
  if (tail) yield tail;
}

function splitTopLevelComma(text: string) {
  const parts: string[] = [];
  let start = 0;
  let depth = 0;
  for (let index = 0; index < text.length; index += 1) {
    const end = quotedEnd(text, index);
    if (end > index) {
      index = end - 1;
      continue;
    }
    const char = text[index];
    if (char === "(") depth += 1;
    if (char === ")") depth = Math.max(0, depth - 1);
    if (char === "," && depth === 0) {
      parts.push(text.slice(start, index).trim());
      start = index + 1;
    }
  }
  if (start < text.length) parts.push(text.slice(start).trim());
  return parts;
}

function parenthesizedEnd(text: string, start: number) {
  let depth = 1;
  for (let index = start + 1; index < text.length; index += 1) {
    const end = quotedEnd(text, index);
    if (end > index) {
      index = end - 1;
      continue;
    }
    if (text[index] === "(") depth += 1;
    if (text[index] === ")" && --depth === 0) return index;
  }
  return -1;
}

function decodeIdentifier(raw: string) {
  const first = raw[0];
  if (first === '\x60') return raw.slice(1, -1).replace(/\x60\x60/g, "\x60");
  if (first === '"') return raw.slice(1, -1).replace(/""/g, '"');
  if (first === "[") return raw.slice(1, -1).replace(/\]\]/g, "]");
  return raw;
}

function qualifiedParts(raw: string) {
  return [...raw.matchAll(new RegExp(identifier, "g"))].map(([part]) => {
    const name = decodeIdentifier(part);
    return /^[\w$]+$/u.test(name) ? name : '"' + name.replace(/"/g, '""') + '"';
  });
}

function parseCreateTable(statement: string) {
  const match = createPattern.exec(statement);
  if (!match) return null;
  const start = match[0].length - 1;
  const end = parenthesizedEnd(statement, start);
  if (end < 0) return null;
  const columns: SqlColumn[] = [];
  for (const definition of splitTopLevelComma(statement.slice(start + 1, end))) {
    if (/^(PRIMARY|UNIQUE|KEY|INDEX|CONSTRAINT|FOREIGN|FULLTEXT|SPATIAL|CHECK)\b/i.test(definition)) continue;
    const column = columnPattern.exec(definition);
    if (!column) continue;
    const rest = column[2]?.trim() ?? "";
    const type = rest.split(/\s+(?:CHARACTER|COLLATE|NOT|NULL|DEFAULT|COMMENT|PRIMARY|UNIQUE|KEY|AUTO_INCREMENT|GENERATED|REFERENCES)\b/i)[0];
    columns.push({ name: decodeIdentifier(column[1]), type: type || rest });
  }
  return { parts: qualifiedParts(match[1]), columns };
}

const escapes: Readonly<Record<string, string>> = {
  "0": "\0", n: "\n", r: "\r", t: "\t", b: "\b", Z: "\x1a", "'": "'", '"': '"', "\\": "\\",
};

function sqlValue(raw: string) {
  if (/^NULL$/i.test(raw)) return null;
  if (/^x'[0-9a-f]+'$/i.test(raw)) return raw.toUpperCase();
  const quote = raw[0];
  if ((quote === "'" || quote === '"') && raw.endsWith(quote) && quotedEnd(raw, 0) === raw.length) {
    return raw.slice(1, -1).replace(/''|""|\\([0nrtbZ'"\\])/g, (match, escaped: string | undefined) =>
      escaped === undefined ? (match[0] === quote ? quote : match) : escapes[escaped]);
  }
  return raw;
}

function skipWhitespace(text: string, start: number) {
  while (start < text.length && /\s/.test(text[start])) start += 1;
  return start;
}

function parseInsertStatement(statement: string) {
  const match = insertPattern.exec(statement);
  if (!match) return null;
  let start = match[0].length;
  let columns: string[] = [];
  if (statement[start] === "(") {
    const end = parenthesizedEnd(statement, start);
    if (end < 0) return null;
    columns = splitTopLevelComma(statement.slice(start + 1, end)).map(decodeIdentifier);
    start = skipWhitespace(statement, end + 1);
  }
  const values = /^VALUES?\s*/i.exec(statement.slice(start, start + 12));
  if (!values) return null;
  start = skipWhitespace(statement, start + values[0].length);
  if (statement[start] !== "(") return null;
  return { parts: qualifiedParts(match[1]), columns, start };
}

function* tupleRanges(statement: string, start: number) {
  while (statement[start] === "(") {
    const end = parenthesizedEnd(statement, start);
    if (end < 0) return;
    yield [start + 1, end] as const;
    const separator = skipWhitespace(statement, end + 1);
    if (statement[separator] !== ",") return;
    start = skipWhitespace(statement, separator + 1);
  }
}

function analyzeSqlFindings(tables: SqlTable[]) {
  const findings: SqlFinding[] = [];
  const sensitiveColumn = /(pass(word)?|pwd|token|secret|api[_-]?key|access[_-]?key|salt|hash|mail|email|phone|mobile|user(name)?|login|auth|session)/i;
  const seen = new Set<string>();
  const push = (finding: SqlFinding) => {
    const key = JSON.stringify([finding.table, finding.column, finding.type, finding.sample]);
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(finding);
  };
  for (const table of tables) {
    for (const column of table.columns) {
      if (!sensitiveColumn.test(column.name)) continue;
      const sample = table.rows.find(row => typeof row[column.name] === "string" && row[column.name] !== "")?.[column.name] ?? "--";
      push({ table: table.name, column: column.name, type: "sensitive column", sample });
      if (findings.length >= 100) return findings;
    }
    for (const row of table.rows.slice(0, 250)) {
      for (const [column, value] of Object.entries(row)) {
        const hashType = typeof value === "string" && value.length <= 512 && detectHashType(value);
        if (hashType) push({ table: table.name, column, type: hashType, sample: value as string });
        if (findings.length >= 100) return findings;
      }
    }
  }
  return findings;
}

export function sqlRowsToCsv(columns: string[], rows: readonly SqlDumpRow[]) {
  const escape = (value: string | null | undefined) => value === null ? "NULL" : value === "NULL" || value === "" ? '"' + value + '"' : spreadsheetCsvCell(value);
  return [columns.map(escape).join(","), ...rows.map(row => columns.map(column => escape(Object.prototype.hasOwnProperty.call(row, column) ? row[column] : undefined)).join(","))].join("\n");
}

export function filterSqlRows(table: SqlTable | null, query: string) {
  if (!table) return [];
  const trimmed = query.trim().toLowerCase();
  const number = /^#([1-9][0-9]*)$/.exec(trimmed.normalize("NFKC"))?.[1];
  if (number) {
    const index = Number(number) - 1;
    return table.rows[index] ? [{ row: table.rows[index], number: index + 1 }] : [];
  }
  return table.rows.flatMap((row, index) =>
    !trimmed || Object.entries(row).some(([column, value]) => (column + " " + (value ?? "null")).toLowerCase().includes(trimmed))
      ? [{ row, number: index + 1 }] : []);
}

export function sqlTableToJson(table: SqlTable | null, rows: readonly SqlDumpRow[]) {
  if (!table) return "{}";
  return JSON.stringify({ table: table.name, columns: table.columns, sampledRows: rows, exportedRows: rows.length, parsedRows: table.rows.length, insertRows: table.insertRows }, null, 2);
}

export function parseSqlDump(sql: string, name: string, size: number, limits = DEFAULT_LIMITS): SqlParseResult {
  const tableMap = new Map<string, { table: SqlTable; columns: Map<string, SqlColumn>; declared: string[] }>();
  const ensureTable = (name: string) => {
    const existing = tableMap.get(name);
    if (existing) return existing;
    const record = { table: { name, columns: [], rows: [], insertRows: 0 } as SqlTable, columns: new Map<string, SqlColumn>(), declared: [] as string[] };
    tableMap.set(name, record);
    return record;
  };
  let statementCount = 0;
  let unsupportedDataStatements = 0;
  let storedRows = 0;
  let storedCells = 0;
  let currentSchema = "";
  const scopedName = (parts: string[]) => currentSchema && parts.length === 1 ? currentSchema + "." + parts[0] : parts.join(".");
  for (const statement of sqlStatements(stripSqlComments(sql))) {
    statementCount += 1;
    const use = usePattern.exec(statement);
    if (use) {
      currentSchema = qualifiedParts(use[1])[0];
      continue;
    }
    const create = parseCreateTable(statement);
    if (create) {
      const record = ensureTable(scopedName(create.parts));
      record.declared = create.columns.map(column => column.name);
      for (const column of create.columns) record.columns.set(column.name, column);
      continue;
    }
    const insert = parseInsertStatement(statement);
    if (!insert) {
      if (/^(?:INSERT|REPLACE|COPY|LOAD\s+DATA|UPDATE|DELETE|TRUNCATE|MERGE)\b/i.test(statement)) unsupportedDataStatements += 1;
      continue;
    }
    const record = ensureTable(scopedName(insert.parts));
    const { table, columns } = record;
    const positional = insert.columns.length ? insert.columns : record.declared;
    for (const column of insert.columns) {
      if (!columns.has(column)) columns.set(column, { name: column, type: "" });
    }
    const before = table.insertRows;
    for (const [start, end] of tupleRanges(statement, insert.start)) {
      table.insertRows += 1;
      if (table.rows.length !== table.insertRows - 1 || storedRows >= limits.rows || storedCells >= limits.cells) continue;
      const items = splitTopLevelComma(statement.slice(start, end));
      if (storedCells + items.length > limits.cells) continue;
      const row = Object.create(null) as SqlDumpRow;
      items.forEach((item, index) => {
        const column = positional[index] ?? "col_" + (index + 1);
        if (!columns.has(column)) columns.set(column, { name: column, type: "" });
        row[column] = sqlValue(item);
      });
      table.rows.push(row);
      storedRows += 1;
      storedCells += items.length;
    }
    if (table.insertRows === before) unsupportedDataStatements += 1;
  }
  const tables = Array.from(tableMap.values(), ({ table, columns, declared }) => {
    const preferred = new Set(declared);
    table.columns = [...declared.map(column => columns.get(column)!), ...Array.from(columns.values()).filter(column => !preferred.has(column.name))];
    return table;
  }).sort((a, b) => a.name.localeCompare(b.name));
  return { name, size, statementCount, unsupportedDataStatements, tables, findings: analyzeSqlFindings(tables) };
}
