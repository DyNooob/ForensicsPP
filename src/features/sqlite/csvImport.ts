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

import type { Database } from "sql.js";
import { quoteSqlIdentifier } from "./analyzer";

export const SQLITE_CSV_MAX_BYTES = 16 * 1024 * 1024;
const MAX_ROWS = 50_000;
const MAX_COLUMNS = 256;
const MAX_CELLS = 500_000;

export type SqliteCsvData = { columns: string[]; rows: string[][] };
export type SqliteCsvErrorCode = "empty" | "quotes" | "width" | "limit" | "identifier";

export class SqliteCsvError extends Error {
  constructor(readonly code: SqliteCsvErrorCode, readonly record?: number) {
    super(code);
  }
}

export function parseSqliteCsv(source: string, delimiter: "," | "\t", hasHeader: boolean): SqliteCsvData {
  const rows: string[][] = [];
  let row: string[] = [];
  let value = "";
  let state: "start" | "plain" | "quoted" | "closed" = "start";
  let cells = 0;
  let active = false;
  const pushCell = () => {
    if (row.length >= MAX_COLUMNS || ++cells > MAX_CELLS) throw new SqliteCsvError("limit");
    row.push(value);
    value = "";
    state = "start";
  };
  const pushRow = () => {
    pushCell();
    if (rows.length >= MAX_ROWS + Number(hasHeader)) throw new SqliteCsvError("limit");
    if (rows.length && row.length !== rows[0].length) throw new SqliteCsvError("width", rows.length + 1);
    rows.push(row);
    row = [];
    active = false;
  };
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    active = true;
    if (state === "quoted") {
      if (char !== '"') value += char;
      else if (source[index + 1] === '"') { value += '"'; index++; }
      else state = "closed";
      continue;
    }
    if (char === delimiter) { pushCell(); continue; }
    if (char === "\r" || char === "\n") {
      if (char === "\r" && source[index + 1] === "\n") index++;
      pushRow();
      continue;
    }
    if (char === '"' && state === "start") { state = "quoted"; continue; }
    if (char === '"' || state === "closed") throw new SqliteCsvError("quotes", rows.length + 1);
    state = "plain";
    value += char;
  }
  if (state === "quoted") throw new SqliteCsvError("quotes", rows.length + 1);
  if (active) pushRow();
  if (!rows.length) throw new SqliteCsvError("empty");
  const header = hasHeader ? rows.shift()! : rows[0].map(() => "");
  const used = new Set<string>();
  const columns = header.map((name, index) => {
    if (name.includes("\0")) throw new SqliteCsvError("identifier", 1);
    const base = name.trim() || `Column_${index + 1}`;
    let candidate = base;
    for (let suffix = 2; used.has(candidate.replace(/[A-Z]/g, (letter) => letter.toLowerCase())); suffix++) {
      candidate = `${base}_${suffix}`;
    }
    used.add(candidate.replace(/[A-Z]/g, (letter) => letter.toLowerCase()));
    return candidate;
  });
  return { columns, rows };
}

export function importSqliteCsv(db: Pick<Database, "run" | "prepare">, name: string, data: SqliteCsvData) {
  if (!name.trim() || name.includes("\0")) throw new SqliteCsvError("identifier");
  const target = `main.${quoteSqlIdentifier(name)}`;
  db.run("SAVEPOINT fpp_csv_import");
  try {
    db.run(`CREATE TABLE ${target} (${data.columns.map((column) => `${quoteSqlIdentifier(column)} TEXT`).join(", ")})`);
    const statement = db.prepare(`INSERT INTO ${target} VALUES (${data.columns.map(() => "?").join(", ")})`);
    try {
      for (const row of data.rows) {
        statement.bind(row);
        statement.step();
      }
    } finally {
      statement.free();
    }
    db.run("RELEASE fpp_csv_import");
  } catch (error) {
    db.run("ROLLBACK TO fpp_csv_import");
    db.run("RELEASE fpp_csv_import");
    throw error;
  }
}
