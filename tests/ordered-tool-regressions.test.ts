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
import { minifySqlText, stripSqlComments } from "../src/features/sql/analyzer";
import { plistChildren, resolvePlistPath } from "../src/features/plist/analyzer";
import { parseExactJsonPath } from "../src/features/json/lossless";
import { normalizeIoc } from "../src/features/ioc/analyzer";
import { parseUrlInput } from "../src/utils/url";
import { parseHttpMessage } from "../src/tools/HttpTool";
import { findByteSequence } from "../src/utils/binary";
import { MemoryEvidenceReader } from "../src/core/evidence/reader";
import { analyzeMemoryTriage } from "../src/features/memory/analyzer";
import { scanBulkArtifacts } from "../src/features/bulk/analyzer";
import { parseExpectedHashSet, annotateBatchHashMatches } from "../src/features/hash/matching";
import { parseTimelineTimestamp, parseTimestampRows } from "../src/features/timestamp/analyzer";
import { analyzeUuid } from "../src/tools/UuidTool";
import { analyzeBasicJson } from "../src/features/json/basic";
import { decodeTextWithBom } from "../src/utils/textEncoding";

describe("ordered tool regressions", () => {
  it("preserves SQL literal bytes, quoting and executable directives during minification", () => {
    const source = "SELECT\n 'line one;\n  /* value */', $$a\n-- value$$, [a /* column */] /* remove */;\n-- note\n/*!40101 SET @x=1 */;";
    const minified = minifySqlText(source);
    for (const literal of ["'line one;\n  /* value */'", "$$a\n-- value$$", "[a /* column */]", "/*!40101 SET @x=1 */"]) {
      expect(minified).toContain(literal);
    }
    expect(minified).not.toMatch(/remove|-- note/);
    expect(stripSqlComments("INSERT INTO t VALUES ('/* keep */') /* remove */;")).toContain("'/* keep */'");
  });

  it("disambiguates Plist keys containing separators", () => {
    const root = { "a.b": true, a: { b: true }, "line\nname": true };
    expect(plistChildren(root).map(({ path }) => path)).toEqual(['$["a.b"]', "$.a", '$["line\\nname"]']);
  });

  it("resolves exact Plist paths and preserves the child index for paging", () => {
    const root = { a: 1, "a.b": [{ "0": false }], other: { "0": true }, bytes: Uint8Array.of(1) };
    const path = '$["a.b"][0]["0"]';
    const steps = parseExactJsonPath(path)!;
    expect(resolvePlistPath(root, steps)?.map(({ path, index }) => [path, index])).toEqual([
      ["$", 0], ['$["a.b"]', 1], ['$["a.b"][0]', 0], [path, 0],
    ]);
    expect(resolvePlistPath(root, steps)?.at(-1)?.value).toBe(false);
    expect(resolvePlistPath(root, ["a.b", "0"])).toBeNull();
    expect(resolvePlistPath(root, ["other", 0])).toBeNull();
    expect(resolvePlistPath(root, ["bytes", 0])).toBeNull();
  });

  it("preserves case-sensitive URL components during IOC normalization", () => {
    expect(normalizeIoc("URL", "HTTPS://CaseUser@EXAMPLE.TEST/aBc?k=MiX")).toBe("https://CaseUser@example.test/aBc?k=MiX");
    expect(normalizeIoc("BTC / ETH", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT")).toBe("1BoatSLRHtKNngkdXEeobR76b53LETtpyT");
  });

  it("resolves a relative URL only with its supplied base", () => {
    expect(parseUrlInput("../image%20one.png", "https://example.test/case/doc/").href).toBe("https://example.test/case/image%20one.png");
    expect(() => parseUrlInput("/case/image.png")).toThrow(/base URL/);
    expect(parseUrlInput("//example.test/case").href).toBe("https://example.test/case");
  });

  it("recognizes HTTP extension methods and treats the MIME type as a token", () => {
    const message = parseHttpMessage("M-SEARCH * HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded-invalid\r\n\r\na=b");
    expect(message).toMatchObject({ kind: "request", methodOrStatus: "M-SEARCH", params: [] });
  });

  it("finds nested and overlapping exact byte patterns", () => {
    const bytes = Uint8Array.of(1, 2, 1, 2, 1, 3, 1);
    const pattern = Uint8Array.of(1, 2, 1);
    expect(findByteSequence(bytes, pattern, 0)).toBe(0);
    expect(findByteSequence(bytes, pattern, 1)).toBe(2);
    expect(findByteSequence(bytes, pattern, 3)).toBe(-1);
    expect(findByteSequence(bytes, Uint8Array.of(1), 4)).toBe(4);
  });

  it("finds PE candidates when their headers are in the next chunk", async () => {
    const chunkSize = 8 * 1024 * 1024;
    const offset = chunkSize - 64;
    const bytes = new Uint8Array(chunkSize + 9_000);
    bytes.set([0x4d, 0x5a], offset);
    const view = new DataView(bytes.buffer);
    view.setUint32(offset + 0x3c, 8192, true);
    view.setUint32(offset + 8192, 0x4550, true);
    const result = await analyzeMemoryTriage(new MemoryEvidenceReader(bytes), "cross-chunk.raw");
    expect(result.peHits).toContainEqual(expect.objectContaining({ offset, peOffset: 8192 }));
  });

  it("keeps byte offsets after a UTF-16 byte order mark", async () => {
    const text = "https://example.test/case";
    for (const big of [false, true]) {
      const bom = big ? [0xfe, 0xff] : [0xff, 0xfe];
      const encoded = [...bom, ...Array.from(text).flatMap((char) => big ? [0, char.charCodeAt(0)] : [char.charCodeAt(0), 0])];
      const result = await scanBulkArtifacts(new Blob([Uint8Array.from(encoded)]), "test.log");
      expect(result.items).toContainEqual(expect.objectContaining({ value: text, offset: 2, encoding: big ? "UTF-16BE" : "UTF-16LE" }));
      expect(decodeTextWithBom(Uint8Array.from(encoded))).toBe(text);
    }
  });

  it("round-trips escaped checksum filenames and permits two files with the same digest", () => {
    const hash = "a".repeat(64);
    const manifest = `${hash}  notes, one.txt\n\\${hash}  source\\nname`;
    expect(parseExpectedHashSet(manifest).map(({ fileName }) => fileName)).toEqual(["notes, one.txt", "source\nname"]);
    expect(annotateBatchHashMatches([
      { name: "notes, one.txt", size: 1, sha256: hash },
      { name: "source\nname", size: 1, sha256: hash },
      { name: "other.txt", size: 1, sha256: hash },
    ], manifest).map(({ matched }) => matched)).toEqual([true, true, false]);
  });

  it("retains fractional seconds and timezone offsets for GeneralizedTime", () => {
    const raw = "20260612134522.123+0530";
    expect(parseTimestampRows(raw)).toContainEqual(["LDAP / AD GeneralizedTime", "2026-06-12T08:15:22.123Z"]);
    expect(parseTimelineTimestamp(raw)?.date.toISOString()).toBe("2026-06-12T08:15:22.123Z");
  });

  it("accepts GUID braces and uuid URNs", () => {
    const uuid = "550e8400-e29b-41d4-a716-446655440000";
    expect(analyzeUuid(`{${uuid}}`)).toMatchObject({ valid: true, normalized: uuid });
    expect(analyzeUuid(`urn:uuid:${uuid}`)).toMatchObject({ valid: true, normalized: uuid });
  });

  it("reports missing JSON paths only when exceeding the limit", () => {
    expect(analyzeBasicJson(JSON.stringify(Array(4999).fill(0))).pathsTruncated).toBe(false);
    const capped = analyzeBasicJson(JSON.stringify(Array(5000).fill(0)));
    expect(capped.pathsTruncated).toBe(true);
    expect(capped.paths).toHaveLength(5000);
  });
});
