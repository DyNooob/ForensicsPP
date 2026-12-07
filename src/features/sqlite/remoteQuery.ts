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

import type { SqliteDataSet, SqliteValue } from "../../models";
import { planSqliteQuery, sqliteEmptyDataSet } from "./analyzer";

const MAX_RESULT_BYTES = 16 * 1024 * 1024;
const MAX_SQL_LENGTH = 100_000;
const MAX_ROWS = 2000;

export class RemoteSqliteError extends Error {
  constructor(readonly kind: "url" | "token" | "statement" | "size" | "response" | "auth" | "http" | "network" | "timeout" | "query", message?: string) {
    super(message || kind);
  }
}

export type RemoteSqliteConnection = { endpoint: string; token: string };

export function createRemoteSqliteConnection(input: string, token: string): RemoteSqliteConnection {
  let url: URL;
  try {
    url = new URL(input.trim().replace(/^libsql:\/\//i, "https://"));
  } catch {
    throw new RemoteSqliteError("url");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.username || url.password || url.search || url.hash || (url.protocol !== "https:" && !(url.protocol === "http:" && loopback))) {
    throw new RemoteSqliteError("url");
  }
  const path = url.pathname.replace(/\/+$/, "");
  url.pathname = /\/v[23]\/pipeline$/.test(path) ? path : `${path}/v2/pipeline`;
  const cleanToken = token.trim();
  if (cleanToken && (cleanToken.length > 8192 || /[^\x21-\x7e]/.test(cleanToken))) throw new RemoteSqliteError("token");
  return { endpoint: url.href, token: cleanToken };
}

function boundedSelect(sql: string, limit: number) {
  if (sql.length > MAX_SQL_LENGTH || sql.includes("\0")) throw new RemoteSqliteError("statement");
  const { mode, statements } = planSqliteQuery(sql);
  const statement = statements[0]?.sql.trim();
  const leading = statement?.replace(/^(?:[\s\uFEFF]|--[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/)*/, "");
  if (mode !== "read" || statements.length !== 1 || !leading || !/^(SELECT|WITH|VALUES)\b/i.test(leading)) {
    throw new RemoteSqliteError("statement");
  }
  // The outer SELECT requires a read-only subquery and limits result rows before transfer.
  // A newline keeps a trailing SQL line comment inside the subquery.
  return `SELECT * FROM (\n${statement}\n) AS "_fpp_remote_result" LIMIT ${limit + 1}`;
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function decodeValue(input: unknown): SqliteValue {
  const cell = record(input);
  if (!cell) throw new RemoteSqliteError("response");
  switch (cell.type) {
    case "null": return null;
    case "text":
      if (typeof cell.value === "string") return cell.value;
      break;
    case "float":
      if (typeof cell.value === "number" && Number.isFinite(cell.value)) return cell.value;
      break;
    case "integer":
      if (typeof cell.value === "string" && /^-?\d{1,19}$/.test(cell.value)) {
        const bigint = BigInt(cell.value);
        if (BigInt.asIntN(64, bigint) !== bigint) break;
        const number = Number(bigint);
        return Number.isSafeInteger(number) ? number : bigint;
      }
      break;
    case "blob":
      if (typeof cell.base64 === "string") {
        try {
          return Uint8Array.from(atob(cell.base64), (character) => character.charCodeAt(0));
        } catch { break; }
      }
  }
  throw new RemoteSqliteError("response");
}

async function readResponse(response: Response): Promise<unknown> {
  if (Number(response.headers.get("content-length")) > MAX_RESULT_BYTES) {
    await response.body?.cancel().catch(() => {});
    throw new RemoteSqliteError("size");
  }
  if (!response.body) throw new RemoteSqliteError("response");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const chunks: string[] = [];
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read().catch(() => {
        throw new RemoteSqliteError("network");
      });
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_RESULT_BYTES) throw new RemoteSqliteError("size");
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return JSON.parse(chunks.join(""));
  } catch (caught) {
    await reader.cancel().catch(() => {});
    if (caught instanceof RemoteSqliteError) throw caught;
    throw new RemoteSqliteError("response");
  } finally {
    reader.releaseLock();
  }
}

function decodeResults(payload: unknown, limit: number, token: string): SqliteDataSet {
  const results = record(payload)?.results;
  if (!Array.isArray(results) || results.length !== 2) throw new RemoteSqliteError("response");
  const execution = record(results[0]);
  if (execution?.type === "error") {
    const message = record(execution.error)?.message;
    const safe = typeof message === "string" ? (token ? message.split(token).join("[redacted]") : message) : "";
    throw new RemoteSqliteError("query", safe.slice(0, 400));
  }
  const result = record(record(execution?.response)?.result);
  if (execution?.type !== "ok" || record(execution.response)?.type !== "execute" || !result
    || record(results[1])?.type !== "ok" || record(record(results[1])?.response)?.type !== "close"
    || !Array.isArray(result.cols) || !Array.isArray(result.rows)) throw new RemoteSqliteError("response");
  const columns = result.cols.map((column: unknown) => {
    const name = record(column)?.name;
    if (typeof name !== "string") throw new RemoteSqliteError("response");
    return name;
  });
  const values = result.rows.slice(0, limit).map((row: unknown) => {
    if (!Array.isArray(row) || row.length !== columns.length) throw new RemoteSqliteError("response");
    return row.map(decodeValue);
  });
  const truncated = result.rows.length > limit;
  return { ...sqliteEmptyDataSet(), columns, values, truncated, totalRows: truncated ? null : values.length };
}

export async function runRemoteSqliteQuery(connection: RemoteSqliteConnection, query: string, signal: AbortSignal, limit = MAX_ROWS) {
  const boundedLimit = Math.max(1, Math.min(MAX_ROWS, Math.trunc(limit)));
  const sql = boundedSelect(query, boundedLimit);
  const timeout = AbortSignal.timeout(20_000);
  try {
    const response = await fetch(connection.endpoint, {
      method: "POST",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(connection.token ? { Authorization: `Bearer ${connection.token}` } : {}),
      },
      body: JSON.stringify({ requests: [{ type: "execute", stmt: { sql, want_rows: true } }, { type: "close" }] }),
      signal: AbortSignal.any([signal, timeout]),
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      if (response.status === 401 || response.status === 403) throw new RemoteSqliteError("auth");
      throw new RemoteSqliteError("http", `HTTP ${response.status}`);
    }
    return decodeResults(await readResponse(response), boundedLimit, connection.token);
  } catch (caught) {
    if (signal.aborted) throw signal.reason;
    if (timeout.aborted) throw new RemoteSqliteError("timeout");
    if (caught instanceof RemoteSqliteError) throw caught;
    throw new RemoteSqliteError("network");
  }
}
