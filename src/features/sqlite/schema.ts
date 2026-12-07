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
import type { SqliteDataSet, SqliteValue } from "../../models";

export type SqliteForeignKey = {
  id: number;
  table: string;
  from: string[];
  to: Array<string | null>;
  onUpdate: string;
  onDelete: string;
  match: string;
};

export function getSqliteForeignKeys(db: Pick<Database, "exec">, table: string) {
  const rows = db.exec(`PRAGMA main.foreign_key_list(${quoteSqlIdentifier(table)})`)[0]?.values ?? [];
  const keys = new Map<number, SqliteForeignKey>();
  for (const [id, sequence, target, from, to, update, remove, match] of rows) {
    const keyId = Number(id);
    let key = keys.get(keyId);
    if (!key) {
      key = { id: keyId, table: String(target), from: [], to: [], onUpdate: String(update), onDelete: String(remove), match: String(match) };
      keys.set(keyId, key);
    }
    key.from[Number(sequence)] = String(from);
    key.to[Number(sequence)] = to == null ? null : String(to);
  }
  return [...keys.values()];
}

export const SQLITE_FOREIGN_KEY_CHECK_LIMIT = 1000;

export function checkSqliteForeignKeys(db: Pick<Database, "prepare">, table: string): SqliteDataSet {
  const statement = db.prepare('SELECT "table", rowid, parent, fkid FROM pragma_foreign_key_check(?) LIMIT ?');
  const columns = ["table", "rowid", "parent", "fkid"];
  const values: SqliteValue[][] = [];
  try {
    statement.bind([table, SQLITE_FOREIGN_KEY_CHECK_LIMIT + 1]);
    while (statement.step()) values.push(statement.get(null, { useBigInt: true }));
  } finally {
    statement.free();
  }
  const truncated = values.length > SQLITE_FOREIGN_KEY_CHECK_LIMIT;
  if (truncated) values.pop();
  return { columns, values, truncated, rowids: [], editable: false, message: "", totalRows: truncated ? null : values.length };
}
