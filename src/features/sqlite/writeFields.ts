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

import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Database, SqlValue } from "sql.js";
import type { SqliteValue } from "../../models";

export const sqliteWriteKinds = ["text", "null", "integer", "real", "blob"] as const;
export type SqliteWriteKind = (typeof sqliteWriteKinds)[number];
export type SqliteFieldDraft = { kind: SqliteWriteKind | "default"; text: string };

export class SqliteWriteValueError extends Error {
  constructor(readonly code: "integer" | "range" | "real" | "blob") {
    super(code);
    this.name = "SqliteWriteValueError";
  }
}

export function preferredSqliteWriteKind(declaredType = ""): SqliteWriteKind {
  const type = declaredType.toUpperCase();
  if (type.includes("INT")) return "integer";
  if (/CHAR|CLOB|TEXT/.test(type)) return "text";
  if (type.includes("BLOB")) return "blob";
  return /REAL|FLOA|DOUB/.test(type) ? "real" : "text";
}

export function sqliteFieldDraft(value: SqliteValue, declaredType = ""): SqliteFieldDraft {
  if (value === null) return { kind: "null", text: "" };
  if (value instanceof Uint8Array) return { kind: "blob", text: bytesToHex(value) };
  if (typeof value === "string") return { kind: "text", text: value };
  const integer = typeof value === "bigint" || (Number.isSafeInteger(value) && !Object.is(value, -0)
    && preferredSqliteWriteKind(declaredType) !== "real");
  return { kind: integer ? "integer" : "real", text: Object.is(value, -0) ? "-0" : String(value) };
}

export function sqliteFieldDraftChanged(initial: SqliteFieldDraft, draft: SqliteFieldDraft) {
  return initial.kind !== draft.kind || (draft.kind !== "null" && draft.kind !== "default" && initial.text !== draft.text);
}

type SqliteFieldBinding = { placeholder: string; parameter: SqlValue; value: SqliteValue };

export function sqliteFieldBinding(draft: SqliteFieldDraft): SqliteFieldBinding | undefined {
  const { kind, text } = draft;
  if (kind === "default") return undefined;
  if (kind === "null") return { placeholder: "?", parameter: null, value: null };
  if (kind === "text") return { placeholder: "?", parameter: text, value: text };
  if (kind === "blob") {
    const token = text.replace(/\s/g, "");
    const hex = token.replace(/^0x/i, "");
    if ((token && !hex) || !/^(?:[0-9a-f]{2})*$/i.test(hex)) throw new SqliteWriteValueError("blob");
    const value = hexToBytes(hex);
    return { placeholder: "?", parameter: value, value };
  }
  if (kind === "integer") {
    const input = text.trim();
    if (!/^[+-]?\d+$/.test(input)) throw new SqliteWriteValueError("integer");
    const digits = input.replace(/^[+-]?0*/, "");
    if (digits.length > 19) throw new SqliteWriteValueError("range");
    const value = BigInt((input.startsWith("-") ? "-" : "") + (digits || "0"));
    if (BigInt.asIntN(64, value) !== value) throw new SqliteWriteValueError("range");
    return { placeholder: "CAST(? AS INTEGER)", parameter: String(value), value };
  }
  const input = text.trim();
  const decimal = /^[+-]?Infinity$/.test(input) ? input.replace("Infinity", "1e999") : input;
  if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(decimal)) throw new SqliteWriteValueError("real");
  return { placeholder: "CAST(? AS REAL)", parameter: decimal, value: Number(decimal) };
}

export function writeSqliteSingleRow(db: Pick<Database, "run" | "getRowsModified">, sql: string, parameters: SqlValue[], notChanged: string) {
  db.run("SAVEPOINT fpp_row_edit");
  try {
    db.run(sql, parameters);
    if (db.getRowsModified() !== 1) throw new Error(notChanged);
    db.run("RELEASE fpp_row_edit");
  } catch (caught) {
    try {
      db.run("ROLLBACK TO fpp_row_edit");
      db.run("RELEASE fpp_row_edit");
    } catch {
      // RAISE(ROLLBACK) or a rollback conflict can already have ended the savepoint.
    }
    throw caught;
  }
}
