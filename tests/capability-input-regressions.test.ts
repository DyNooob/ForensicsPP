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

import { describe, expect, it } from "vitest";
import initSqlJs from "sql.js";
import { runSqliteQuery } from "../src/features/sqlite/analyzer";
import { launchTarget } from "../src/core/launchTarget";
import { analyzeRegex } from "../src/features/regex/analyzer";
import { parseTimelineTimestamp, parseTimestampCandidates, parseTimestampRows, timestampCandidateRows } from "../src/features/timestamp/analyzer";
import { analyzeValue, baseRowsToCsv, convertBaseBatch, MAX_BASE_CONVERT_DIGITS, MAX_BASE_CONVERT_INPUT_CHARS, MAX_BASE_CONVERT_ROWS } from "../src/features/baseconvert/analyzer";
import { parseHttpMessage } from "../src/tools/HttpTool";
import { analyzeUuid, analyzeUuidBatch, compareUuidTime, MAX_UUID_INPUT_CHARS, randomUuid, uuidAnalysesToCsv } from "../src/features/uuid/analyzer";
import { parseUrlInput, sortUrlQuery } from "../src/utils/url";

describe("tool input regressions", () => {
  it("keeps HTTP body line endings and counts UTF-8 bytes", () => {
    const body = "中\r\nZ";
    const message = parseHttpMessage(`HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n${body}`);
    expect(message).toMatchObject({ body, bodyBytes: 6, lengthStatus: "match" });
    expect(parseHttpMessage("POST / HTTP/1.1\nContent-Length: 3\nContent-Length: 4\n\nabc").lengthStatus).toBe("invalid");
    expect(parseHttpMessage("POST / HTTP/1.1\nContent-Length: 1\nTransfer-Encoding: chunked\n\nabc").lengthStatus).toBe("transfer-encoded");
    expect(parseHttpMessage("POST / HTTP/1.1\nContent-Length: 1\n\nabc").lengthStatus).toBe("mismatch");
    expect(parseHttpMessage("GET /??literal=first&?literal=second HTTP/1.1").params).toEqual([
      { source: "Query", name: "?literal", value: "first" },
      { source: "Query", name: "?literal", value: "second" }
    ]);
  });

  it("distinguishes bodyless HTTP responses from incomplete captures", () => {
    const notModified = "HTTP/1.1 304 Not Modified\r\nContent-Length: 125\r\n\r\n";
    expect(parseHttpMessage(notModified)).toMatchObject({ body: "", contentLength: "125", lengthStatus: "bodyless" });
    expect(parseHttpMessage(notModified.replace("304 Not Modified", "200 OK"))).toMatchObject({
      bodyBytes: 0, expectedBodyLength: "125", lengthStatus: "mismatch"
    });
    expect(parseHttpMessage(notModified.trimEnd()).lengthStatus).toBe("incomplete-headers");
    expect(parseHttpMessage("HTTP/1.1 100 Continue\r\n\r\n").lengthStatus).toBe("bodyless");
    expect(parseHttpMessage("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").lengthStatus).toBe("forbidden-framing");
    expect(parseHttpMessage("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n").lengthStatus).toBe("forbidden-framing");
    expect(parseHttpMessage("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n").lengthStatus).toBe("bodyless");
    expect(parseHttpMessage(`${notModified}中\r\n`)).toMatchObject({
      body: "", bodyBytes: 0, trailingData: "中\r\n", trailingBytes: 5, lengthStatus: "unexpected-data"
    });
  });

  it("uses the original method for HEAD and CONNECT response framing", () => {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n";
    expect(parseHttpMessage(response, "HEAD")).toMatchObject({ body: "", expectedBodyLength: null, lengthStatus: "bodyless" });
    expect(parseHttpMessage(`${response}payload`, "CONNECT")).toMatchObject({
      body: "", bodyBytes: 0, trailingData: "payload", trailingBytes: 7, lengthStatus: "tunnel"
    });
    expect(parseHttpMessage(`${response.replace("200 OK", "407 Proxy Authentication Required")}payload`, "CONNECT"))
      .toMatchObject({ body: "payload", trailingData: "", lengthStatus: "match" });
    expect(parseHttpMessage("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nnew"))
      .toMatchObject({ body: "", trailingData: "new", lengthStatus: "upgrade" });
    expect(parseHttpMessage("POST / HTTP/1.1\r\nContent-Length: 3\r\n\nabc", "HEAD"))
      .toMatchObject({ body: "abc", lengthStatus: "match" });
  });

  it("reassembles chunk text by UTF-8 byte count and retains trailers and following data", () => {
    const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n";
    const wire = "3;sample=yes\r\n中\r\n4\r\n🙂\r\n00\r\nX-Report: complete\r\nX-Report: checked\r\n\r\n";
    const message = parseHttpMessage(`${head}${wire}other data`);
    expect(message).toMatchObject({
      body: "中🙂", bodyBytes: 7, wireBodyBytes: Buffer.byteLength(wire), lengthStatus: "chunked-complete",
      trailers: [{ name: "X-Report", value: "complete" }, { name: "X-Report", value: "checked" }],
      trailingData: "other data", trailingBytes: 10
    });
    expect(message.headers.map(({ name }) => name)).toEqual(["Transfer-Encoding"]);
    expect(parseHttpMessage(head + "0\r\n\r\n")).toMatchObject({ bodyBytes: 0, wireBodyBytes: 5, lengthStatus: "chunked-complete" });
    expect(parseHttpMessage(head + wire, "HEAD").lengthStatus).toBe("unexpected-data");
  });

  it("keeps exact binary bytes and decodes a UTF-8 character split across chunks of an imported file", () => {
    const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const character = Buffer.from("中");
    const split = Buffer.concat([Buffer.from(head + "1\r\n"), character.subarray(0, 1), Buffer.from("\r\n2\r\n"), character.subarray(1), Buffer.from("\r\n0\r\n\r\n")]);
    expect(parseHttpMessage(split)).toMatchObject({ body: "中", bodyBytes: 3, lengthStatus: "chunked-complete" });
    const bytes = [0x00, 0xff, 0x80, 0x41];
    const body = Buffer.from(bytes);
    const binary = parseHttpMessage(Buffer.concat([Buffer.from(head + "4\r\n"), body, Buffer.from("\r\n0\r\n\r\n")]));
    expect(binary).toMatchObject({ bodyBytes: 4, lengthStatus: "chunked-complete", payload: { text: null } });
    expect([...binary.payload.bytes]).toEqual(bytes);
    const fixedLength = parseHttpMessage(Buffer.concat([Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"), body]));
    expect(fixedLength.lengthStatus).toBe("match");
    expect([...fixedLength.payload.bytes]).toEqual(bytes);
  });

  it("keeps truncated and malformed chunk data available in its original form", () => {
    const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (const data of ["4\r\nWi", "4\r\nWiki\r\n", "4\r\nWiki\r\n0\r\n"]) {
      expect(parseHttpMessage(head + data)).toMatchObject({ body: data, wireBodyBytes: null, lengthStatus: "chunked-partial" });
    }
    for (const data of ["Z\r\nWiki\r\n0\r\n\r\n", "FFFFFFFFFFFFFFFF\r\n", "0\r\nnot a trailer field\r\n\r\n"]) {
      expect(parseHttpMessage(head + data)).toMatchObject({ body: data, wireBodyBytes: null, lengthStatus: "chunked-invalid" });
    }
    const layered = head.replace("Encoding: chunked", "Encoding: gzip, chunked") + "0\r\n\r\n";
    expect(parseHttpMessage(layered).lengthStatus).toBe("transfer-encoded");
  });

  it("parses form fields from a reassembled chunked request", () => {
    const post = "POST /?mode=test HTTP/1.1\nTransfer-Encoding: chunked\nContent-Type: application/x-www-form-urlencoded\n\n";
    expect(parseHttpMessage(`${post}3\na=1\n4\n&a=2\n0\n\n`).params).toEqual([
      { source: "Query", name: "mode", value: "test" },
      { source: "Form", name: "a", value: "1" },
      { source: "Form", name: "a", value: "2" }
    ]);
  });

  it("refangs the authority and preserves the spelling and order of duplicate query values", () => {
    const url = parseUrlInput("hxxps[:]//example[.]org/a[.]b?q=%20&a=%2B&a=+&empty");
    expect(url.pathname).toBe("/a[.]b");
    expect(sortUrlQuery(url)).toBe("https://example.org/a[.]b?a=%2B&a=+&empty&q=%20");
    expect(parseUrlInput("https://example.org/x[:]y").pathname).toBe("/x[:]y");
  });

  it("routes recognizable encodings and UUIDs from the workbench", () => {
    expect(launchTarget("SGVsbG8gd29ybGQ=")).toBe("codec");
    expect(launchTarget("01001000 01101001")).toBe("codec");
    expect(launchTarget("01890a5d-ac96-774b-bcce-b302099a8057")).toBe("uuid");
  });

  it("classifies Nil and Max UUIDs and reads timestamps only from the correct variant", () => {
    expect(analyzeUuid("00000000-0000-0000-0000-000000000000").version).toBe("Nil");
    expect(analyzeUuid("ffffffff-ffff-ffff-ffff-ffffffffffff").version).toBe("Max");
    expect(analyzeUuid("01890a5d-ac96-774b-7cce-b302099a8057")).toMatchObject({ version: "--", timestamp: "--" });
    const uuid = "01890a5d-ac96-774b-bcce-b302099a8057";
    const iso = new Date(0x01890a5dac96).toISOString();
    expect(analyzeUuid(uuid).timestamp).toBe(iso);
    expect(parseTimestampRows(uuid)).toContainEqual(["UUID v7 timestamp", iso]);
    expect(parseTimestampCandidates(`id=${uuid}`)).toEqual([expect.objectContaining({ raw: uuid, iso, format: "UUID v7 timestamp" })]);
    const mismatchedVariant = "13814000-1dd2-11b2-0000-000000000000";
    expect(analyzeUuid(mismatchedVariant)).toMatchObject({ variant: "NCS", timestamp: "--" });
    expect(timestampCandidateRows(parseTimestampRows(mismatchedVariant))).toEqual([]);
    expect(parseTimelineTimestamp(mismatchedVariant)).toBeNull();
    expect(parseTimestampCandidates("id=" + mismatchedVariant)).toEqual([]);
  });

  it.each([
    ["c232ab00-9414-11ec-b3c8-9f6bdeced846", 1, "138648505420000000"],
    ["1ec9414c-232a-6b00-b3c8-9f6bdeced846", 6, "138648505420000000"],
    ["017f22e2-79b0-7cc3-98c4-dc0c0c07398f", 7, "1645557742000"],
  ])("uses the RFC 9562 sample %s consistently across the tools", (uuid, version, raw) => {
    const iso = "2022-02-22T19:22:22.000Z";
    const format = `UUID v${version} timestamp`;
    const wrapped = `URN:UUID:{${uuid.toUpperCase()}}`;
    const compact = `urn:uuid:${uuid.replaceAll("-", "")}`;
    expect(analyzeUuid(wrapped)).toMatchObject({ normalized: uuid, timestamp: iso, timestampValue: raw, epochMs: 1_645_557_742_000 });
    expect(timestampCandidateRows(parseTimestampRows(wrapped))).toEqual([[format, iso]]);
    expect(parseTimestampCandidates(`id=${wrapped} id=${compact}`).map(({ raw, iso, format }) => ({ raw, iso, format }))).toEqual([
      { raw: wrapped, iso, format }, { raw: compact, iso, format }
    ]);
  });

  it("preserves 100 ns fractions and sorts equal millisecond UUIDs by their exact fields", () => {
    const v1 = analyzeUuid("13814002-1dd2-11b2-8000-000000000000");
    const v6 = analyzeUuid("1b21dd21-3814-6001-8000-000000000000");
    const noTime = analyzeUuid("550e8400-e29b-41d4-a716-446655440000");
    expect(v1).toMatchObject({ timestamp: "1970-01-01T00:00:00.0000002Z", remainder100ns: 2, timestampValue: "122192928000000002" });
    expect(v6).toMatchObject({ timestamp: "1970-01-01T00:00:00.0000001Z", remainder100ns: 1 });
    expect([{ item: v1, index: 0 }, { item: noTime, index: 1 }, { item: v6, index: 2 }]
      .sort(compareUuidTime).map(({ index }) => index)).toEqual([2, 0, 1]);
    expect(analyzeUuid("00000000-0000-1000-8000-000000000000").timestamp).toBe("1582-10-15T00:00:00.000Z");
    expect(analyzeUuid("ffffffff-ffff-7fff-bfff-ffffffffffff").timestamp).toBe("+010889-08-02T05:31:50.655Z");
  });

  it("keeps the standard and mixed-endian GUID bytes and safely exports filtered positions", () => {
    const uuid = "f81d4fae-7dec-11d0-a765-00a0c91e6bf6";
    const result = analyzeUuidBatch(`logged: {${uuid}}\r\n=1+2; invalid input`);
    expect(result.items).toHaveLength(3);
    expect(result.items?.[0]).toMatchObject({
      normalized: uuid, bytes: "F8 1D 4F AE 7D EC 11 D0 A7 65 00 A0 C9 1E 6B F6",
      guidBytes: "AE 4F 1D F8 EC 7D D0 11 A7 65 00 A0 C9 1E 6B F6",
      node: "00:a0:c9:1e:6b:f6", nodeKind: "unicast"
    });
    const invalid = result.items![1];
    expect(invalid).toMatchObject({ valid: false, input: "=1+2" });
    expect(uuidAnalysesToCsv([{ index: 1, item: invalid }])).toMatch(/^'=1\+2,false,.*?,2,,,$/m);
    expect(analyzeUuidBatch(`${uuid}\n`.repeat(10_001))).toEqual({ error: "row-limit" });
    expect(analyzeUuidBatch("x".repeat(MAX_UUID_INPUT_CHARS + 1))).toEqual({ error: "input-limit" });
  });

  it("generates random v4 and timestamped v7 with the intended variant", () => {
    const start = Date.now();
    const v4 = analyzeUuid(randomUuid(4));
    const v7 = analyzeUuid(randomUuid(7));
    expect(v4).toMatchObject({ valid: true, version: "v4 random", variant: "RFC 9562", timestamp: "--" });
    expect(v7).toMatchObject({ valid: true, version: "v7 Unix epoch time", variant: "RFC 9562", timestampUnit: "unix-ms" });
    expect(v7.epochMs).toBeGreaterThanOrEqual(start);
    expect(v7.epochMs).toBeLessThanOrEqual(Date.now());
  });

  it("handles grouped base input and retains width on byte sequences", () => {
    expect(analyzeValue("+1_000", 10).decimal).toBe("1000");
    expect(analyzeValue("00 01", 16)).toMatchObject({ decimal: "1", bytesBE: "00 01", bytesLE: "01 00" });
    expect(analyzeValue("12 34", 10)).toMatchObject({ decimal: "1234", radix: 10, method: "fallback" });
    expect(analyzeValue("12 34", 16, 10)).toMatchObject({ decimal: "1234", radix: 10, method: "manual" });
    expect(analyzeValue("12 34", 16)).toMatchObject({ decimal: "4660", radix: 16, method: "hex-bytes" });
    expect(analyzeValue("0x00_0F", 10)).toMatchObject({ decimal: "15", radix: 16, bytesBE: "00 0F" });
    expect(analyzeValue("0b10", 16, 10)).toMatchObject({ error: "invalid", radix: 10 });
    expect(analyzeValue("0x", 16).error).toBe("invalid");
    expect(analyzeValue("1__2", 10).error).toBe("invalid");
    expect(analyzeValue("01000001 01000010", 10)).toMatchObject({ ascii: "AB", method: "binary-bytes" });
    expect(analyzeValue("01 : 02 - 03", 10)).toMatchObject({ bytesBE: "01 02 03", bytesLE: "03 02 01" });
    expect(analyzeValue("1".repeat(4097), 2).error).toBeTruthy();
  });

  it("uses exact integers across every supported radix and handles the maximum digit count", () => {
    const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
    for (let radix = 2; radix <= 36; radix += 1) {
      const input = digits.slice(0, radix).repeat(9);
      const expected = [...input].reduce((total, digit) => total * BigInt(radix) + BigInt(digits.indexOf(digit)), 0n);
      expect(analyzeValue(input, 16, radix)).toMatchObject({ decimal: expected.toString() });
    }
    const allZ = "Z".repeat(MAX_BASE_CONVERT_DIGITS);
    expect(analyzeValue(allZ, 16, 36)).toMatchObject({ decimal: (36n ** BigInt(MAX_BASE_CONVERT_DIGITS) - 1n).toString() });
  });

  it("separates signed magnitudes from fixed-width patterns without truncating overflowing values", () => {
    expect(analyzeValue("-0", 10)).toMatchObject({ hex: "0x0", decimal: "0", bytesBE: "00" });
    expect(analyzeValue("-1", 10)).toMatchObject({ bytesBE: "01", representation: "magnitude" });
    expect(analyzeValue("-129", 10, 10, 16)).toMatchObject({
      decimal: "-129", bytesBE: "FF 7F", bytesLE: "7F FF", representation: "twos-complement", signedWidth: "-129", unsignedWidth: "65407"
    });
    expect(analyzeValue("0xFF", 10, "auto", 8)).toMatchObject({ bytesBE: "FF", signedWidth: "-1", unsignedWidth: "255" });
    expect(analyzeValue("256", 10, "auto", 8)).toMatchObject({ decimal: "256", bytesBE: "", widthError: true });
    expect(analyzeValue("-129", 10, "auto", 8)).toMatchObject({ decimal: "-129", bytesBE: "", widthError: true });
    const min128 = -(1n << 127n);
    expect(analyzeValue(min128.toString(), 10, 10, 128)).toMatchObject({
      signedWidth: min128.toString(), unsignedWidth: (1n << 127n).toString(), bytesBE: "80" + " 00".repeat(15)
    });
  });

  it("keeps large batches in order and exports original positions with width and input errors", () => {
    const options = { fallbackBase: 10, width: 8, mode: 10 } as const;
    const input = Array.from({ length: MAX_BASE_CONVERT_ROWS }, (_, index) => String(index)).join("\n");
    const full = convertBaseBatch(input, options);
    expect(full).toMatchObject({ converted: 10_000, widthWarnings: 9744 });
    expect(full.rows?.[9999]).toMatchObject({ input: "9999", widthError: true });
    expect(convertBaseBatch(input + ",0", options)).toEqual({ error: "row-limit" });
    expect(convertBaseBatch(" ".repeat(MAX_BASE_CONVERT_INPUT_CHARS + 1), options)).toEqual({ error: "input-limit" });
    const sample = convertBaseBatch("-1\r\n=1+2, 256\r0", options);
    expect(sample).toMatchObject({ converted: 3, widthWarnings: 1 });
    const rows = sample.rows!;
    const csv = baseRowsToCsv([{ index: 0, row: rows[0] }, { index: 1, row: rows[1] }, { index: 2, row: rows[2] }]);
    expect(csv).toMatch(/^-1,10,-1,-0x1,-0b1,-0o1,FF,FF,[^\n]+twos-complement,-1,255,,1$/m);
    expect(csv).toMatch(/^'=1\+2,10,[^\n]+invalid,[^\n]+,2$/m);
    expect(csv).toMatch(/^256,10,256,[^\n]+,out-of-range,3$/m);
  });

  it("keeps SQLite query headers when the data set has zero rows", async () => {
    const SQL = await initSqlJs();
    const db = new SQL.Database();
    try {
      const result = runSqliteQuery(db, "SELECT 1 AS empty WHERE 0");
      expect(result).toMatchObject({ columns: ["empty"], values: [], totalRows: 0 });
    } finally {
      db.close();
    }
  });

  it("counts ECMAScript line separators in regex match positions", () => {
    expect(analyzeRegex("x", "g", "x\r\nx\u2028x\u2029x", "").matches.map(({ line }) => line)).toEqual([1, 2, 3, 4]);
  });
});
