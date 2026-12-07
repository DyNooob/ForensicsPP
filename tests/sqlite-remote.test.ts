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

import { afterEach, expect, it, vi } from "vitest";
import { createRemoteSqliteConnection, runRemoteSqliteQuery } from "../src/features/sqlite/remoteQuery";

afterEach(() => vi.unstubAllGlobals());

const connection = createRemoteSqliteConnection("libsql://db.example", "synthetic-test-token");
const signal = () => new AbortController().signal;
const result = (rows: unknown[][]) => Response.json({
  baton: null,
  results: [
    { type: "ok", response: { type: "execute", result: { cols: [{ name: "sample" }], rows } } },
    { type: "ok", response: { type: "close" } },
  ],
});

it("validates destination URLs and keeps credentials out of the endpoint", () => {
  expect(connection.endpoint).toBe("https://db.example/v2/pipeline");
  expect(createRemoteSqliteConnection("http://[::1]:9000/libsql/v3/pipeline/", "").endpoint).toBe("http://[::1]:9000/libsql/v3/pipeline");
  for (const url of ["http://example.com", "https://a:b@example.com", "file:///dev/null", "https://db.example/?auth=x"]) {
    expect(() => createRemoteSqliteConnection(url, "")).toThrow("url");
  }
  expect(() => createRemoteSqliteConnection("https://db.example", "a\nb")).toThrow("token");
});

it("limits read queries on the server and decodes exact typed cells", async () => {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => result([
    [{ type: "text", value: "before\0after" }],
    [{ type: "integer", value: "9223372036854775807" }],
    [{ type: "blob", base64: "AP8=" }],
    [{ type: "null" }],
  ]));
  vi.stubGlobal("fetch", fetch);
  const data = await runRemoteSqliteQuery(connection, "/* heading */ SELECT 1 -- trailing comment", signal(), 3);
  const [endpoint, request] = fetch.mock.calls[0];
  expect(endpoint).toBe(connection.endpoint);
  expect(request).toMatchObject({
    method: "POST", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
    headers: { Authorization: "Bearer synthetic-test-token" },
  });
  expect(JSON.parse(String(request.body)).requests).toEqual([
    { type: "execute", stmt: { sql: 'SELECT * FROM (\n/* heading */ SELECT 1 -- trailing comment\n) AS "_fpp_remote_result" LIMIT 4', want_rows: true } },
    { type: "close" },
  ]);
  expect(data.values).toEqual([["before\0after"], [9223372036854775807n], [new Uint8Array([0, 255])]]);
  expect(data.truncated).toBe(true);
  expect(data.totalRows).toBeNull();
});

it("rejects modification statements and batches before sending anything", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  for (const sql of [
    "DELETE FROM items", "SELECT 1; UPDATE items SET id = 1",
    "WITH c AS (SELECT 1) DELETE FROM items", "PRAGMA query_only=OFF", "SELECT 'a\0b'",
  ]) {
    await expect(runRemoteSqliteQuery(connection, sql, signal())).rejects.toMatchObject({ kind: "statement" });
  }
  expect(fetch).not.toHaveBeenCalled();
});

it("distinguishes authentication, invalid responses, oversized results and redacted query errors", async () => {
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(new Response("", { status: 403 }))
    .mockResolvedValueOnce(result([[{ type: "integer", value: "9223372036854775808" }]]))
    .mockResolvedValueOnce(new Response("", { headers: { "Content-Length": String(17 * 1024 * 1024) } }))
    .mockResolvedValueOnce(Response.json({ results: [{ type: "error", error: { message: "Failed for synthetic-test-token" } }, {}] })));
  for (const kind of ["auth", "response", "size"]) {
    await expect(runRemoteSqliteQuery(connection, "SELECT 1", signal())).rejects.toMatchObject({ kind });
  }
  await expect(runRemoteSqliteQuery(connection, "SELECT 1", signal())).rejects.toMatchObject({ kind: "query", message: "Failed for [redacted]" });
});

it("preserves UTF-8 characters split between response chunks", async () => {
  const body = new TextEncoder().encode(await result([[{ type: "text", value: "雪🌨\0after" }]]).text());
  const split = body.indexOf(0xf0) + 2;
  expect(split).toBeGreaterThan(2);
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(body.subarray(0, split));
      controller.enqueue(body.subarray(split));
      controller.close();
    },
  }))));
  const data = await runRemoteSqliteQuery(connection, "SELECT 1", signal());
  expect(data.values).toEqual([["雪🌨\0after"]]);
});

it("cancels a streaming response that exceeds the size limit without a Content-Length", async () => {
  const chunk = new Uint8Array(1024 * 1024);
  let pulls = 0;
  const cancelled = vi.fn();
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(new ReadableStream({
    pull(controller) {
      pulls += 1;
      controller.enqueue(chunk);
      if (pulls === 19) controller.close();
    },
    cancel: cancelled,
  }))));
  await expect(runRemoteSqliteQuery(connection, "SELECT 1", signal())).rejects.toMatchObject({ kind: "size" });
  expect(pulls).toBeLessThanOrEqual(18);
  expect(cancelled).toHaveBeenCalledOnce();
});

it("distinguishes a disconnected stream from a complete malformed response", async () => {
  const bytes = new TextEncoder().encode('{"results":[');
  let firstChunk = true;
  const interrupted = new Response(new ReadableStream({
    pull(controller) {
      if (firstChunk) {
        firstChunk = false;
        controller.enqueue(bytes);
      } else controller.error(new TypeError("connection reset"));
    },
  }));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(interrupted).mockResolvedValueOnce(new Response(bytes)));
  await expect(runRemoteSqliteQuery(connection, "SELECT 1", signal())).rejects.toMatchObject({ kind: "network" });
  await expect(runRemoteSqliteQuery(connection, "SELECT 1", signal())).rejects.toMatchObject({ kind: "response" });
});

it("reports timeout while reading and lets a fresh request complete", async () => {
  const elapsed = new AbortController();
  const timer = vi.spyOn(AbortSignal, "timeout").mockReturnValueOnce(elapsed.signal);
  const fetch = vi.fn()
    .mockImplementationOnce(async (_url: string, options: RequestInit) => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"results":['));
        options.signal?.addEventListener("abort", () => controller.error(options.signal?.reason), { once: true });
      },
    })))
    .mockResolvedValueOnce(result([[{ type: "integer", value: "42" }]]));
  vi.stubGlobal("fetch", fetch);
  try {
    const pending = runRemoteSqliteQuery(connection, "SELECT 1", signal());
    elapsed.abort(new DOMException("Time elapsed", "TimeoutError"));
    await expect(pending).rejects.toMatchObject({ kind: "timeout" });
    await expect(runRemoteSqliteQuery(connection, "SELECT 42", signal())).resolves.toMatchObject({ values: [[42]] });
  } finally {
    timer.mockRestore();
  }
});
