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

import { expect, it } from "vitest";
import initSqlJs from "sql.js";
import { importSqliteCsv, parseSqliteCsv } from "../src/features/sqlite/csvImport";
import { getSqliteColumns, getSqliteTables, loadSqliteTableRows, runSqliteQuery, sqliteQueryExport, sqliteRowTarget, sqliteRowWhere, sqliteSelectedRowIndex, sqliteSelectedRowJson } from "../src/features/sqlite/analyzer";
import { getSqliteForeignKeys } from "../src/features/sqlite/schema";
import { compileVisualQuery, newVisualQuery, visualForeignKeyPairs } from "../src/features/sqlite/visualQuery";
import { writeSqliteSingleRow } from "../src/features/sqlite/writeFields";
import { inspectSqliteShm } from "../src/features/sqlite/shm";
import { sqliteWalChecksum, sqliteWalTransactions, type SqliteWalFrameInfo, type SqliteWalInspection } from "../src/features/sqlite/wal";

it("reads CSV headers and quoted fields without coercing text, and rejects inconsistent records", () => {
  const parsed = parseSqliteCsv('Code,CODE,\r\n001,"a""b\r\nc",""\r\n', ",", true);
  expect(parsed).toEqual({ columns: ["Code", "CODE_2", "Column_3"], rows: [["001", 'a"b\r\nc', ""]] });
  expect(parseSqliteCsv("a\tb\n", "\t", false)).toEqual({ columns: ["Column_1", "Column_2"], rows: [["a", "b"]] });
  expect(() => parseSqliteCsv("a,b\nvalue", ",", true)).toThrow("width");
  expect(() => parseSqliteCsv('"a"b,c', ",", false)).toThrow("quotes");
  expect(() => parseSqliteCsv('"unfinished', ",", false)).toThrow("quotes");
});

it("imports a text table atomically and retains the original on a name collision", async () => {
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  try {
    const imported = parseSqliteCsv('code,payload\r\n001,"a\nb"\r\n002,""\r\n', ",", true);
    importSqliteCsv(db, 'case "a"', imported);
    expect(db.exec('SELECT code, payload, typeof(code) FROM "case ""a""" ORDER BY code')[0]?.values).toEqual([
      ["001", "a\nb", "text"], ["002", "", "text"],
    ]);
    expect(() => importSqliteCsv(db, 'CASE "a"', { columns: ["replacement"], rows: [["wrong"]] })).toThrow();
    expect(db.exec('SELECT COUNT(*) FROM "case ""a"""')[0]?.values).toEqual([[2]]);
    db.run("BEGIN; ROLLBACK");
    db.run("CREATE TABLE defaults(missing TEXT, explicitly_null TEXT DEFAULT NULL, literal TEXT DEFAULT 'NULL')");
    expect(getSqliteColumns(db, "defaults").map((column) => column.defaultValue)).toEqual([null, "NULL", "'NULL'"]);
  } finally {
    db.close();
  }
});

it("checks native-order SHM headers, copies and the inspected WAL commit", () => {
  const wal = new Uint8Array(32 + 24 + 512);
  const walView = new DataView(wal.buffer);
  walView.setUint32(0, 0x377f0682);
  walView.setUint32(16, 0x12345678);
  walView.setUint32(20, 0x87654321);
  walView.setUint32(48, 17);
  walView.setUint32(52, 41);
  const frame: SqliteWalFrameInfo = { index: 1, offset: 32, pageNumber: 1, commitPages: 1, valid: true, committed: true, latestForPage: true, reason: "" };
  const analysis: SqliteWalInspection = {
    frames: [frame], trailingBytes: 0,
    info: { pageSize: 512, frames: 1, validFrames: 1, committedFrames: 1, databasePages: 1, ignoredFrames: 0, invalidFrame: null, checksumVerified: true },
  };
  for (const little of [true, false]) {
    const header = new Uint8Array(136);
    const view = new DataView(header.buffer);
    view.setUint32(0, 3007000, little);
    header[12] = 1;
    view.setUint16(14, 512, little);
    view.setUint32(16, 1, little);
    view.setUint32(20, 1, little);
    view.setUint32(24, 17, little);
    view.setUint32(28, 41, little);
    header.set(wal.subarray(16, 24), 32);
    sqliteWalChecksum(header, 0, 40, little, [0, 0]).forEach((word, index) => view.setUint32(40 + index * 4, word, little));
    header.copyWithin(48, 0, 48);
    const source = { name: "case-shm", size: 32768, header };
    expect(inspectSqliteShm(source, wal, analysis)).toMatchObject({ status: "wal-agrees", byteOrder: little ? "little" : "big", lastCommitFrame: 1 });
    expect(inspectSqliteShm(source).status).toBe("header-only");
    view.setUint32(96, 2, little);
    expect(inspectSqliteShm(source, wal, analysis).status).toBe("wal-disagrees");
    header[48] ^= 1;
    expect(inspectSqliteShm(source, wal, analysis).status).toBe("header-copies-differ");
    header[0] ^= 1;
    expect(inspectSqliteShm(source, wal, analysis).status).toBe("invalid-header");
  }
  expect(sqliteWalTransactions([
    { ...frame, commitPages: 0 },
    { ...frame, index: 2, commitPages: 2 },
    { ...frame, index: 3, pageNumber: 2, commitPages: 2 },
    { ...frame, index: 4, commitPages: 0, committed: false },
  ])).toEqual([
    { firstFrame: 1, commitFrame: 2, pages: 2, distinctPages: 1 },
    { firstFrame: 3, commitFrame: 3, pages: 2, distinctPages: 1 },
  ]);
});

it("executes visual composite joins and typed filters without losing SQLite values", async () => {
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  try {
    db.run(`
      CREATE TABLE "Parent" (kind TEXT, stamp INTEGER, PRIMARY KEY(kind, stamp));
      CREATE TABLE entries (id INTEGER PRIMARY KEY, category TEXT, stamp INTEGER, note TEXT,
        FOREIGN KEY (category, stamp) REFERENCES parent);
      INSERT INTO "Parent" VALUES ('present', 1), ('present', 2);
      INSERT INTO entries VALUES (1, 'present', 1, 'first'), (2, 'present', 3, 'missing'),
        (9223372036854775807, 'present', 2, '');`);
    const sources = new Map(["entries", "Parent"].map((table) => [table, { columns: getSqliteColumns(db, table), keys: getSqliteForeignKeys(db, table) }]));
    const options = visualForeignKeyPairs("entries", "Parent", sources);
    expect(options).toEqual([[{ from: "category", to: "kind" }, { from: "stamp", to: "stamp" }]]);
    const query = newVisualQuery("entries");
    query.nodes.push({ id: 2, table: "Parent", join: { from: 1, kind: "left", pairs: options[0] } });
    query.projections = [
      { field: { node: 1, column: "id" }, alias: 'ID "quoted"', aggregate: "" },
      { field: { node: 2, column: "stamp" }, alias: "parent stamp", aggregate: "" },
    ];
    query.filters = [{ field: { node: 1, column: "id" }, operator: "gte", kind: "integer", value: "+2" }];
    query.orders = [{ output: 1, direction: "desc" }];
    const first = compileVisualQuery(query, sources);
    expect(first.sql).toMatch(/LEFT JOIN.* ON .* AND /);
    expect(runSqliteQuery(db, first.sql!).values).toEqual([[9223372036854775807n, 2], [2, null]]);
    query.filters[0].value = "9223372036854775808";
    expect(compileVisualQuery(query, sources)).toMatchObject({ error: "number" });
    query.filters = [{ field: { node: 1, column: "note" }, operator: "eq", kind: "text", value: "'; DROP TABLE entries; --" }];
    expect(runSqliteQuery(db, compileVisualQuery(query, sources).sql!).values).toEqual([]);
    expect(db.exec("SELECT count(*) FROM entries")[0].values).toEqual([[3]]);
    query.nodes[1].join!.pairs[0].from = null;
    expect(compileVisualQuery(query, sources)).toEqual({ error: "join", position: 1 });
  } finally {
    db.close();
  }
});

it("groups selected columns, supports NULL conditions and compares literal text containing a NUL", async () => {
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  try {
    db.run("CREATE TABLE x (group_name TEXT, value TEXT); INSERT INTO x VALUES ('same', CAST(X'610062' AS TEXT)), ('same', NULL), ('other', 'ab');");
    const sources = new Map([["x", { columns: getSqliteColumns(db, "x"), keys: [] }]]);
    const query = newVisualQuery("x");
    query.projections = [
      { field: { node: 1, column: "group_name" }, alias: "", aggregate: "" },
      { field: null, alias: "total", aggregate: "count" },
    ];
    query.match = "any";
    query.filters = [
      { field: { node: 1, column: "value" }, operator: "eq", kind: "text", value: "a\0b" },
      { field: { node: 1, column: "value" }, operator: "null", kind: "text", value: "" },
    ];
    const result = compileVisualQuery(query, sources);
    expect(result.sql).toContain("GROUP BY");
    expect(result.sql).not.toContain("\0");
    expect(runSqliteQuery(db, result.sql!).values).toEqual([["same", 2]]);
  } finally {
    db.close();
  }
});

it.each(["UTF-8", "UTF-16le", "UTF-16be"])("edits exact composite keys and exports NUL text in %s databases", async (encoding) => {
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  try {
    db.run(`PRAGMA encoding='${encoding}';
      CREATE TABLE compound (key TEXT, n INTEGER, note TEXT, blob BLOB, PRIMARY KEY(key, n)) WITHOUT ROWID;
      INSERT INTO compound VALUES ('a', 9223372036854775807, 'neighbor', X'00FF');`);
    db.run("INSERT INTO compound VALUES (?, 9223372036854775807, ?, X'FF00')", ["a\0b", "left\0雪\uFEFF"]);
    db.run("INSERT INTO compound VALUES (?, 4, 'other', X'')", ["a\0b"]);
    const table = getSqliteTables(db)[0];
    const columns = getSqliteColumns(db, table.name);
    const load = (direction: "asc" | "desc") => loadSqliteTableRows(db, table, columns, 20, 0, "", "note", direction);
    const ascending = load("asc");
    const position = ascending.values.findIndex((row) => row[2] === "left\0雪\uFEFF");
    const target = sqliteRowTarget(ascending, position);
    expect(target?.primaryKey?.map(({ value }) => value)).toEqual(["a\0b", 9223372036854775807n]);
    if (!target?.primaryKey) throw new Error("Missing primary key");
    const selected = { ...target, rowIndex: position, columnIndex: 2, column: "note", value: ascending.values[position][2] };
    const descending = load("desc");
    expect(descending.values[sqliteSelectedRowIndex(descending, selected)][2]).toBe("left\0雪\uFEFF");
    expect(JSON.parse(sqliteSelectedRowJson(descending, selected))).toMatchObject({
      primaryKey: { key: "a\0b", n: { type: "integer", decimal: "9223372036854775807" } },
      values: { note: "left\0雪\uFEFF", blob: { type: "blob", hex: "ff00" } },
    });
    const where = sqliteRowWhere(target, columns);
    if (!where) throw new Error("Missing row selector");
    db.run(`UPDATE compound SET note = ? WHERE ${where.sql}`, ["right\0雪", ...where.params]);
    expect(db.getRowsModified()).toBe(1);
    const statement = "SELECT note FROM compound ORDER BY note";
    expect(sqliteQueryExport(statement, runSqliteQuery(db, statement)).rows).toEqual([["neighbor"], ["other"], ["right\0雪"]]);
    db.run(`DELETE FROM compound WHERE ${where.sql}`, where.params);
    expect(db.getRowsModified()).toBe(1);
    expect(load("asc").values.map((row) => row[2])).toEqual(["neighbor", "other"]);
  } finally {
    db.close();
  }
});

it("rolls back trigger side effects when a single-row write is ignored", async () => {
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  try {
    db.run(`CREATE TABLE records(id INTEGER PRIMARY KEY, note TEXT);
      CREATE TABLE audit(note TEXT);
      INSERT INTO records VALUES (1, 'original');
      CREATE TRIGGER ignore_edit BEFORE UPDATE ON records WHEN new.note = 'ignored'
      BEGIN
        INSERT INTO audit VALUES ('discard me');
        SELECT raise(ignore);
      END;`);
    expect(() => writeSqliteSingleRow(db, "UPDATE records SET note = ? WHERE id = ?", ["ignored", 1], "no changes")).toThrow("no changes");
    expect(db.exec("SELECT count(*) FROM audit")[0].values).toEqual([[0]]);
    expect(db.exec("SELECT note FROM records")[0].values).toEqual([["original"]]);
    writeSqliteSingleRow(db, "UPDATE records SET note = ? WHERE id = ?", ["updated", 1], "no changes");
    expect(db.exec("SELECT note FROM records")[0].values).toEqual([["updated"]]);
  } finally {
    db.close();
  }
});
