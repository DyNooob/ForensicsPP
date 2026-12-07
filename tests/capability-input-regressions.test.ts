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
import { deflateSync, gzipSync } from "node:zlib";
import initSqlJs from "sql.js";
import { runSqliteQuery } from "../src/features/sqlite/analyzer";
import { launchTarget } from "../src/core/launchTarget";
import { analyzeRegex } from "../src/features/regex/analyzer";
import { parseTimelineTimestamp, parseTimestampCandidates, parseTimestampRows, timestampCandidateRows } from "../src/features/timestamp/analyzer";
import { analyzeValue, baseRowsToCsv, convertBaseBatch, MAX_BASE_CONVERT_DIGITS, MAX_BASE_CONVERT_INPUT_CHARS, MAX_BASE_CONVERT_ROWS } from "../src/features/baseconvert/analyzer";
import { parseHttpMessage } from "../src/tools/HttpTool";
import { reconcileHttpEditorText } from "../src/features/http/analyzer";
import { decodeHttpContent, httpContentDecodingAvailable, HttpDecodedSizeError } from "../src/features/http/contentCoding";
import { analyzeUuid, analyzeUuidBatch, compareUuidTime, MAX_UUID_INPUT_CHARS, randomUuid, uuidAnalysesToCsv } from "../src/features/uuid/analyzer";
import { defangUrl, parseUrlInput, readUrlQuery, sortUrlQuery } from "../src/utils/url";
import { filterUrlParameters, indexUrlParameters, urlParametersToCsv } from "../src/features/url/queryResults";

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

  it("keeps unchanged CRLF, LF and CR through edits made in a native textarea", () => {
    const original = "GET / HTTP/1.1\r\nHost: example.test\nX-Note: before\r\n\r\nhello\rworld";
    expect(reconcileHttpEditorText(original, original.replace(/\r\n?/g, "\n").replace("before", "after")))
      .toBe(original.replace("before", "after"));
    expect(reconcileHttpEditorText("one\r\ntwo", "one\ntwo\nthree")).toBe("one\r\ntwo\r\nthree");
    expect(reconcileHttpEditorText("one\rX\ntwo", "one\n\ntwo")).toBe("one\r\n\ntwo");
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
    expect(Buffer.from(message.wireBody ?? [])).toEqual(Buffer.from(wire));
    expect(parseHttpMessage(head + "0\r\n\r\n")).toMatchObject({ bodyBytes: 0, wireBodyBytes: 5, lengthStatus: "chunked-complete" });
    expect(parseHttpMessage(head + wire, "HEAD").lengthStatus).toBe("unexpected-data");
  });

  it("locates duplicate and folded fields in text and byte sources", () => {
    const folded = "X-Sample:\tfirst\r\n continued \t";
    const emptyField = "X-Sample: ";
    const trailer = "X-Details:\t结果 ";
    const wire = `HTTP/1.1 200 OK\r\nX-Notes: 中🙂\n${folded}\r\n${emptyField}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n中\r\n0\r\n${trailer}\r\n\r\n`;
    const bytes = Buffer.from(wire);
    const textMessage = parseHttpMessage(wire);
    const binaryMessage = parseHttpMessage(bytes);
    for (const [message, source] of [[textMessage, wire], [binaryMessage, bytes]] as const) {
      const matches = message.headers.filter(row => row.name === "X-Sample");
      expect(matches.map(row => row.value)).toEqual(["first continued", ""]);
      expect(matches.map(row => source.slice(row.start, row.end).toString())).toEqual([folded, emptyField]);
      expect(message.trailers).toHaveLength(1);
      expect(source.slice(message.trailers[0].start, message.trailers[0].end).toString()).toBe(trailer);
    }
    const invalidUtf8 = Buffer.concat([Buffer.from("HTTP/1.1 200 OK\r\nX-Bytes: "), Buffer.of(0xff), Buffer.from("\r\n\r\n")]);
    const [field] = parseHttpMessage(invalidUtf8).headers;
    expect(invalidUtf8.subarray(field.start, field.end)).toEqual(Buffer.concat([Buffer.from("X-Bytes: "), Buffer.of(0xff)]));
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

  it("uses a declared charset for imported body bytes and preserves the original payload", () => {
    const header = 'HTTP/1.1 200 OK\r\nContent-Type: text/plain; note="x; charset=utf-8"; CHARSET="windows-1252"\r\nContent-Length: 6\r\n\r\n';
    const bytes = Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x20, 0x80]);
    const message = parseHttpMessage(Buffer.concat([Buffer.from(header), bytes]));
    expect(message).toMatchObject({ contentCharset: "windows-1252", body: "café €", bodyBytes: 6, lengthStatus: "match" });
    expect(Buffer.from(message.payload.bytes)).toEqual(bytes);
    expect(parseHttpMessage(header + "café").body).toBe("café");
    expect(parseHttpMessage(Buffer.concat([Buffer.from(header.replace("windows-1252", "iso-8859-1")), bytes])).payload.text).toBeNull();
    expect(parseHttpMessage(Buffer.concat([Buffer.from(header.replace("windows-1252", "unknown-codec")), bytes])).payload)
      .toMatchObject({ text: null, charset: "unknown-codec" });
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

  it("keeps Content-Encoding order and decompresses in reverse while retaining the captured data", async () => {
    const body = Buffer.from("正文\r\nwith exact line endings");
    const compressed = deflateSync(gzipSync(body));
    const head = Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip, identity\r\nContent-Encoding: deflate\r\nContent-Length: ${compressed.length}\r\n\r\n`);
    const parsed = parseHttpMessage(Buffer.concat([head, compressed]));
    expect(parsed.contentCodings).toEqual(["x-gzip", "deflate"]);
    expect(Buffer.from(await decodeHttpContent(parsed.payload.bytes, parsed.contentCodings, new AbortController().signal))).toEqual(body);
    expect(Buffer.from(parsed.payload.bytes)).toEqual(compressed);
    expect(httpContentDecodingAvailable(["br"])).toBe(false);
  });

  it("reports damaged content, cancellation, and output beyond the preview limit", async () => {
    const valid = gzipSync(Buffer.from("complete"));
    const signal = new AbortController().signal;
    await expect(decodeHttpContent(valid.subarray(0, valid.length - 2), ["gzip"], signal)).rejects.toThrow();
    await expect(decodeHttpContent(valid, ["gzip"], AbortSignal.abort())).rejects.toMatchObject({ name: "AbortError" });
    const large = gzipSync(Buffer.alloc(32 * 1024 * 1024 + 1, 0x41));
    await expect(decodeHttpContent(large, ["gzip"], signal)).rejects.toBeInstanceOf(HttpDecodedSizeError);
  });

  it("refangs the authority and preserves the spelling and order of duplicate query values", () => {
    const url = parseUrlInput("hxxps[:]//example[.]org/a[.]b?q=%20&a=%2B&a=+&empty");
    expect(url.pathname).toBe("/a[.]b");
    expect(sortUrlQuery(url)).toBe("https://example.org/a[.]b?a=%2B&a=+&empty&q=%20");
    expect(parseUrlInput("https://example.org/x[:]y").pathname).toBe("/x[:]y");
  });

  it("preserves query spelling, separators, and the distinction between missing and empty values", () => {
    const query = readUrlQuery(parseUrlInput("https://example.org/p?name=A+B&%6Eame=A%2BB&flag&flag=&=value&&q=a=b#fragment?unrelated"));
    expect(query.raw).toBe("name=A+B&%6Eame=A%2BB&flag&flag=&=value&&q=a=b");
    expect(query.fields.map(({ position, kind, encoded, percent, form }) =>
      [position, kind, encoded.name, encoded.value, percent.value, form.value])).toEqual([
      [1, "pair", "name", "A+B", "A+B", "A B"],
      [2, "pair", "%6Eame", "A%2BB", "A+B", "A+B"],
      [3, "flag", "flag", null, null, null],
      [4, "pair", "flag", "", "", ""],
      [5, "pair", "", "value", "value", "value"],
      [6, "separator", "", null, null, null],
      [7, "pair", "q", "a=b", "a=b", "a=b"],
    ]);
    const formRows = indexUrlParameters(query.fields, "form");
    const encodedRows = indexUrlParameters(query.fields, "encoded");
    expect(filterUrlParameters(formRows, "", "repeated").map(({ position }) => position)).toEqual([1, 2, 3, 4]);
    expect(filterUrlParameters(encodedRows, "", "repeated").map(({ position }) => position)).toEqual([3, 4]);
    expect(filterUrlParameters(formRows, "", "empty").map(({ position }) => position)).toEqual([3, 4, 6]);
    expect(readUrlQuery(new URL("https://example.org/?#top"))).toMatchObject({ present: true, raw: "", fields: [] });
    expect(readUrlQuery(new URL("https://example.org/#?elsewhere"))).toMatchObject({ present: false, raw: "", fields: [] });
    expect(readUrlQuery(new URL("https://example.org/?a&&b"), 2)).toMatchObject({ exceedsLimit: true, raw: "a&&b", fields: [] });
  });

  it("reports malformed escapes and UTF-8 while retaining exact query text and protecting spreadsheet cells", () => {
    const query = readUrlQuery(new URL("https://example.org/?z=%FF%2B%G0&valid=%EF%BB%BF&safe=%3D2%2B2&raw=%20"));
    expect(query.fields[0]).toMatchObject({ segment: "z=%FF%2B%G0", problems: ["malformed-percent", "invalid-utf8"],
      percent: { value: "�+%G0" }, form: { value: "�+%G0" } });
    expect(query.fields[1].percent.value).toBe("\uFEFF");
    const rows = indexUrlParameters(query.fields, "form");
    expect(filterUrlParameters(rows, "%FF", "encoding").map(({ position }) => position)).toEqual([1]);
    expect(filterUrlParameters(rows, "�+%G0", "all").map(({ position }) => position)).toEqual([1]);
    expect(urlParametersToCsv([rows[2]], "form")).toContain("3,pair,form,safe,'=2+2,safe=%3D2%2B2,1,");
  });

  it("sorts encoded query segments stably around empty slots", () => {
    expect(sortUrlQuery(new URL("https://example.org/?z&&a=%2B&a=+&#keep")))
      .toBe("https://example.org/?a=%2B&&a=+&z&#keep");
    expect(sortUrlQuery(new URL("https://example.org/?z=2&?literal=1#keep")))
      .toBe("https://example.org/??literal=1&z=2#keep");
    expect(sortUrlQuery(new URL("https://example.org/?#"))).toBe("https://example.org/?#");
  });

  it("can inspect literal query spelling before browser serialization", () => {
    const input = "https://example.org/?z=中 文'&&a=A+B&a=%2b#top?ignored";
    const url = parseUrlInput(input);
    const original = readUrlQuery(input);
    expect(original.fields.map(field => field.segment)).toEqual(["z=中 文'", "", "a=A+B", "a=%2b"]);
    expect(original.fields[0].encoded.value).toBe("中 文'");
    expect(readUrlQuery(url).fields[0].encoded.value).toBe("%E4%B8%AD%20%E6%96%87%27");
    expect(sortUrlQuery(url, original)).toBe("https://example.org/?a=A+B&&a=%2b&z=%E4%B8%AD%20%E6%96%87%27#top?ignored");
  });

  it("parses and defangs explicit non-authority URI schemes while retaining bare host input", () => {
    const mail = parseUrlInput("mailto:reviewer@example.test?subject=A+B");
    expect(mail).toMatchObject({ protocol: "mailto:", hostname: "", pathname: "reviewer@example.test" });
    expect(defangUrl(mail)).toBe("mailto[:]reviewer@example.test?subject=A+B");
    expect(parseUrlInput(defangUrl(mail)).href).toBe(mail.href);
    expect(parseUrlInput("urn:example:case").href).toBe("urn:example:case");
    expect(parseUrlInput("localhost:8080/path").href).toBe("https://localhost:8080/path");
  });

  it("round-trips defanged URLs without rewriting credentials or URL data", () => {
    const source = parseUrlInput("https://user[.]name:pass.word@evidence.example:8443/archive.tar.gz?q=a.b&x=one%2Etwo#page.2");
    const defanged = defangUrl(source);
    expect(defanged).toBe("hxxps://user%5B.%5Dname:pass.word@evidence[.]example:8443/archive.tar.gz?q=a.b&x=one%2Etwo#page.2");
    expect(parseUrlInput(defanged).href).toBe(source.href);
    const ftp = parseUrlInput("ftp://192.0.2.10/archive.tar.gz");
    expect(defangUrl(ftp)).toBe("ftp[:]//192[.]0[.]2[.]10/archive.tar.gz");
    expect(parseUrlInput(defangUrl(ftp)).href).toBe(ftp.href);
    expect(parseUrlInput("../folder[.]name/file", defanged).href)
      .toBe("https://user%5B.%5Dname:pass.word@evidence.example:8443/folder[.]name/file");
    expect(parseUrlInput("//other[.]example/path[.]name", defanged).href).toBe("https://other.example/path[.]name");
  });

  it("rejects raw delimiters that URL construction would silently remove", () => {
    for (const text of ["https://example.org/a\nhttps://other.example/b", "https://exa\tmple.org/path", "https://example.org/a\rb"]) {
      expect(() => parseUrlInput(text)).toThrow(/line breaks and tabs/);
    }
    expect(() => parseUrlInput("path", "https://exam\nple.org/")).toThrow(/line breaks and tabs/);
    expect(parseUrlInput(" \r\n https://example.org/a%0Ab \n").href).toBe("https://example.org/a%0Ab");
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
    const csv = uuidAnalysesToCsv([{ index: 1, item: invalid }]);
    expect(csv).toContain("source_encoding,line,column,start_utf16,end_utf16");
    expect(csv).toMatch(/^'=1\+2,false,.*?,2,,,,text,2,1,\d+,\d+$/m);
    expect(analyzeUuidBatch(`${uuid}\n`.repeat(10_001))).toEqual({ error: "row-limit" });
    expect(analyzeUuidBatch("x".repeat(MAX_UUID_INPUT_CHARS + 1))).toEqual({ error: "input-limit" });
  });

  it("separates strict validation from log extraction and maps every accepted entry to the source", () => {
    const uuid = "00112233-4455-4677-8899-aabbccddeeff";
    const wrapped = `URN:UUID:{${uuid.toUpperCase()}}`;
    const source = `💬 [${wrapped}] malformed\r\n  ${uuid},\tBAD; {${uuid}}\r\n`;
    const strict = analyzeUuidBatch(source, "list");
    expect(strict.items?.map(({ valid }) => valid)).toEqual([false, true, false, true]);
    const extracted = analyzeUuidBatch(source, "extract");
    expect(extracted).toMatchObject({ duplicateGroups: 1 });
    expect(extracted.items?.map(({ input, occurrences }) => [input, occurrences])).toEqual([[wrapped, 3], [uuid, 3], [`{${uuid}}`, 3]]);
    for (const item of extracted.items ?? []) expect(source.slice(item.source!.start, item.source!.end)).toBe(item.input);
    expect(extracted.items?.[0].source).toMatchObject({ line: 1, column: 5, encoding: "text" });
    expect(strict.items?.[2].source).toMatchObject({ line: 2, column: 41 });
    expect(analyzeUuidBatch("no valid UUID here", "extract")).toEqual({ items: [], duplicateGroups: 0 });
  });

  it("decodes 16-byte RFC and Windows GUID input without reversing the trailing bytes", () => {
    const uuid = "00112233-4455-4677-8899-aabbccddeeff";
    const bytes = "00 11 22 33 44 55 46 77 88 99 AA BB CC DD EE FF";
    const guidBytes = "33 22 11 00 55 44 77 46 88 99 AA BB CC DD EE FF";
    expect(analyzeUuid(bytes, "rfc-bytes")).toMatchObject({ normalized: uuid, version: "v4 random", guidBytes });
    const batch = analyzeUuidBatch(`${guidBytes}\n${guidBytes.replaceAll(" ", "")}\nAA BB`, "guid-bytes");
    expect(batch).toMatchObject({ duplicateGroups: 1 });
    expect(batch.items?.[0]).toMatchObject({ normalized: uuid, bytes, occurrences: 2, source: { encoding: "guid-bytes" } });
    expect(batch.items?.[1]).toMatchObject({ normalized: uuid, bytes, occurrences: 2 });
    expect(batch.items?.[2]).toMatchObject({ valid: false, source: { line: 3 } });
    const timed = analyzeUuidBatch("E2 22 7F 01 B0 79 C3 7C 98 C4 DC 0C 0C 07 39 8F", "guid-bytes");
    expect(timed.items?.[0]).toMatchObject({ normalized: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f", timestamp: "2022-02-22T19:22:22.000Z" });
    const csv = uuidAnalysesToCsv(timed.items!.map((item, index) => ({ index, item })));
    expect(csv).toContain("clock_sequence,rand_a,rand_b");
    expect(csv).toContain(",guid-bytes,1,1,0,47");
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
    expect(analyzeValue("0B 1F", 16)).toMatchObject({ method: "hex-bytes", bytesBE: "0B 1F", decimal: "2847" });
    expect(analyzeValue("1".repeat(4097), 2).error).toBeTruthy();
  });

  it("interprets compact byte sequences in either order and retains the original ASCII", () => {
    const options = { byteOrder: "little", outputRadix: 36 } as const;
    expect(analyzeValue("0x41424344", 10, "hex-bytes", 0, options)).toMatchObject({
      decimal: "1145258561", bytesBE: "44 43 42 41", bytesLE: "41 42 43 44", ascii: "DCBA",
      inputBytes: { order: "little", bits: 32, signed: false, hex: "41 42 43 44", ascii: "ABCD" },
      customOutput: { radix: 36, value: (0x44434241n).toString(36).toUpperCase() },
    });
    expect(analyzeValue("0100000101000010", 16, "binary-bytes", 0, options)).toMatchObject({
      decimal: "16961", bytesBE: "42 41", bytesLE: "41 42", inputBytes: { ascii: "AB", bits: 16 },
    });
    expect(analyzeValue("00 0F", 16, "auto", 0, options)).toMatchObject({ decimal: "3840", bytesBE: "0F 00", bytesLE: "00 0F" });
    expect(analyzeValue("AB1", 16, "hex-bytes")).toMatchObject({ error: "byte-length" });
    expect(analyzeValue("01000001 10", 2, "binary-bytes")).toMatchObject({ error: "byte-length" });
    expect(analyzeValue("0xAB1", 16, "auto", 0, options)).toMatchObject({ decimal: "2737", bytesBE: "0A B1", method: "prefix" });
  });

  it("decodes signed byte input at its source width before applying any widening or overflow checks", () => {
    const signed = { byteOrder: "little", signedBytes: true } as const;
    expect(analyzeValue("7F FF", 16, "hex-bytes", 0, signed)).toMatchObject({
      decimal: "-129", width: 16, bytesBE: "FF 7F", bytesLE: "7F FF", signedWidth: "-129", unsignedWidth: "65407",
    });
    expect(analyzeValue("7F FF", 16, "hex-bytes", 32, signed)).toMatchObject({
      decimal: "-129", bytesBE: "FF FF FF 7F", signedWidth: "-129", inputBytes: { bits: 16, signed: true },
    });
    expect(analyzeValue("7F FF", 16, "hex-bytes", 8, signed)).toMatchObject({ decimal: "-129", bytesBE: "", widthError: true });
    expect(analyzeValue("+FF", 16, "hex-bytes", 0, signed)).toMatchObject({ decimal: "255", inputBytes: { signed: false } });
    expect(analyzeValue("00 00 80", 16, "hex-bytes", 0, signed)).toMatchObject({ decimal: "-8388608", width: 24, bytesBE: "80 00 00" });
  });

  it("tracks trimmed source ranges and exports byte interpretation with the selected output radix", () => {
    const input = " \r\n 01:80,\t FF FF  \n";
    const result = convertBaseBatch(input, { mode: "hex-bytes", fallbackBase: 10, width: 0, byteOrder: "little", signedBytes: true, outputRadix: 3 });
    expect(result.rows?.map(({ input }) => input)).toEqual(["01:80", "FF FF"]);
    if (!result.rows) throw new Error("Expected analyzed rows");
    expect(result.inputRanges.map(({ start, end }) => input.slice(start, end))).toEqual(["01:80", "FF FF"]);
    const csv = baseRowsToCsv(result.rows.map((row, index) => ({ index, row })));
    expect(csv.split("\n")[0]).toContain("input_byte_order,input_bits,signed_input_bytes,input_bytes,input_ascii,output_radix,custom_output");
    expect(csv).toContain(`little,16,true,01 80,..,3,${(-32767n).toString(3)}`);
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
