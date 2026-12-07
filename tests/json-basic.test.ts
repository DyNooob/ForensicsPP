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
import { analyzeBasicJson, jsonPathValue, parseBasicJson } from "../src/features/json/basic";
import { MAX_JSON_DEPTH, MAX_JSON_PATHS, parseExactJsonPath, searchJsonPaths } from "../src/features/json/lossless";
import { exportJsonPaths, type JsonPathExport } from "../src/features/json/pathExports";

async function exportedText(result: JsonPathExport) {
  if (result.kind !== "file") throw new Error("Expected a path export file");
  return result.blob.text();
}

describe("basic JSON analyzer", () => {
  it("formats JSON and collects bounded paths", () => {
    const result = analyzeBasicJson('{"user":{"name":"alice"},"items":[1,true]}');

    expect(result.parsed).toMatchObject({ ok: true, kind: "JSON", minified: '{"user":{"name":"alice"},"items":[1,true]}' });
    expect(result.paths.map((row) => row.path)).toEqual(["$", "$.user", "$.user.name", "$.items", "$.items[0]", "$.items[1]"]);
  });

  it("recognizes JSON Lines without changing the original parser error path", () => {
    expect(parseBasicJson('{"id":1}\n{"id":2}')).toMatchObject({ ok: true, kind: "JSONL", jsonl: '{"id":1}\n{"id":2}' });
    expect(parseBasicJson("{broken")).toMatchObject({ ok: false, value: null });
  });

  it("limits path expansion for very large arrays", () => {
    const result = analyzeBasicJson(`[${Array.from({ length: 6000 }, (_, index) => index).join(",")}]`);

    expect(result.paths).toHaveLength(5000);
    expect(result.totalPaths).toBe(6001);
  });

  it("searches past the initial path index and matches decoded text beyond the preview", () => {
    const tokens = Array.from({ length: MAX_JSON_PATHS + 2 }, () => "0");
    const longValue = `"${"a".repeat(520)}\\u96ea tail-marker"`;
    const input = `[ ${tokens.join(",")}, { "last.member": ${longValue}, "ok": true } ]`;
    const byValue = searchJsonPaths(input, "JSON", "雪 TAIL-marker", "");
    expect(byValue.totalMatches).toBe(1);
    expect(byValue.paths[0].path).toBe(`$[${tokens.length}]["last.member"]`);
    expect(input.slice(byValue.paths[0].start, byValue.paths[0].end)).toBe(longValue);
    expect(searchJsonPaths(input, "JSON", "", "boolean")).toMatchObject({
      totalMatches: 1, paths: [{ path: `$[${tokens.length}].ok`, value: "true" }]
    });
  });

  it("matches complete case-sensitive paths while preserving duplicate positions and type scope", async () => {
    const source = '{"config":{"item":9007199254740993,"item":-0,"items":8},"CONFIG":{"item":3},"copy":"$.config.item","0":"key","a.b":["index"]}';
    const query = '$["config"].item';
    const find = (path: string, type: "number" | "string" | "" = "") =>
      searchJsonPaths(source, "JSON", path, type, 0, MAX_JSON_PATHS, "exact");
    const result = find(query);
    expect(result.totalMatches).toBe(2);
    expect(result.paths.map(row => [row.path, row.occurrence, source.slice(row.start, row.end)])).toEqual([
      ["$.config.item", 1, "9007199254740993"], ["$.config.item", 2, "-0"],
    ]);
    expect(find("$.CONFIG.item").paths[0].value).toBe("3");
    expect(find(query, "string").totalMatches).toBe(0);
    expect(find('$["0"]').paths[0].value).toBe("key");
    expect(find("$[0]").totalMatches).toBe(0);
    expect(find('$["a.b"][0]').paths[0].value).toBe("index");
    expect(find("$").paths).toMatchObject([{ path: "$", type: "object", end: source.length }]);
    const scoped = JSON.parse(await exportedText(exportJsonPaths(source, "JSON", query, "number", "json", { offset: 1, limit: 1, matchMode: "exact" })));
    expect(scoped).toMatchObject([{ path: "$.config.item", occurrence: 2, value: "-0" }]);
  });

  it("locates long keys past display truncation and distinguishes JSONL records from their synthetic root", () => {
    const stem = "a".repeat(1110);
    const input = JSON.stringify({ [stem + "x"]: { value: true }, [stem + "y"]: { value: false } });
    const match = searchJsonPaths(input, "JSON", '$["' + stem + 'y"].value', "", 0, 10, "exact");
    expect(match.paths).toMatchObject([{ pathTruncated: true, value: "false" }]);
    expect(match.totalMatches).toBe(1);
    const lines = '{"id":1}\r\n\r\n{"id":2}\r\n';
    expect(searchJsonPaths(lines, "JSONL", "$[1].id", "", 0, 10, "exact").paths).toMatchObject([{ path: "$[1].id", value: "2" }]);
    expect(searchJsonPaths(lines, "JSONL", "$", "", 0, 10, "exact").paths).toMatchObject([{ path: "$", value: "Array(2)", synthetic: true }]);
    for (const path of ["$.a..b", "$[01]", "$[-1]", '$["a"']) expect(parseExactJsonPath(path)).toBeNull();
  });

  it("keeps the exact total and the earliest paths when containers close after their children", () => {
    const items = Array.from({ length: MAX_JSON_PATHS * 3 }, () => "{}");
    const input = `[${items.join(",")}]`;
    const result = searchJsonPaths(input, "JSON", "", "");
    expect(result.totalMatches).toBe(items.length + 1);
    expect(result.paths).toHaveLength(MAX_JSON_PATHS);
    expect(result.paths[0].path).toBe("$");
    expect(result.paths.at(-1)?.path).toBe(`$[${MAX_JSON_PATHS - 2}]`);
    expect(searchJsonPaths(input, "JSON", "Array(", "array").paths[0].value).toBe(`Array(${items.length})`);
  });

  it("selects late windows in source order, including container counts and the synthetic JSONL root", () => {
    const containers = searchJsonPaths("[[0],[0],[[1]]]", "JSON", "Array(1)", "array", 2, 2);
    expect(containers.totalMatches).toBe(4);
    expect(containers.paths.map(({ path, value }) => [path, value])).toEqual([
      ["$[2]", "Array(1)"], ["$[2][0]", "Array(1)"],
    ]);
    const lines = "[0]\r\n".repeat(5001);
    const late = searchJsonPaths(lines, "JSONL", "array", "array", 5000, 2);
    expect(late.totalMatches).toBe(5002);
    expect(late.paths.map(({ path, start }) => [path, start])).toEqual([
      ["$[4999]", 24_995], ["$[5000]", 25_000],
    ]);
    const byCount = searchJsonPaths(lines, "JSONL", "Array(1)", "array", 5000, 1);
    expect(byCount.totalMatches).toBe(5001);
    expect(byCount.paths[0]).toMatchObject({ path: "$[5000]", start: 25_000, end: 25_003 });
    const start = searchJsonPaths(lines, "JSONL", "", "", 0, 2);
    expect(start.paths.map(({ path, start, synthetic }) => [path, start, synthetic])).toEqual([
      ["$", 0, true], ["$[0]", 0, undefined],
    ]);
  });

  it("exports all or a requested window with exact scalars, ordered containers and later duplicate annotations", async () => {
    const input = '{"items":[' + "1,".repeat(5009) + '0],"p":9007199254740993,"p":-0,"q":{"name":"ok","name":null}}';
    const all = JSON.parse(await exportedText(exportJsonPaths(input, "JSON", "", "number", "json")));
    expect(all).toHaveLength(5012);
    expect(all.slice(-2)).toMatchObject([
      { path: "$.p", value: "9007199254740993", occurrence: 1 }, { path: "$.p", value: "-0", occurrence: 2 },
    ]);
    const window = JSON.parse(await exportedText(exportJsonPaths(input, "JSON", "", "number", "json", { offset: 5009, limit: 2 })));
    expect(window).toEqual(all.slice(5009, 5011));
    expect(input.slice(window[1].start, window[1].end)).toBe("9007199254740993");
    const nested = JSON.parse(await exportedText(exportJsonPaths(input, "JSON", "Object(", "object", "json")));
    expect(nested.map((row: { path: string; value: string }) => [row.path, row.value])).toEqual([
      ["$", "Object(4)"], ["$.q", "Object(2)"],
    ]);
    const partialDuplicate = JSON.parse(await exportedText(exportJsonPaths(input, "JSON", "ok", "string", "json")));
    expect(partialDuplicate).toMatchObject([{ path: "$.q.name", value: "ok", occurrence: 1 }]);
    const csv = await exportedText(exportJsonPaths(input, "JSON", "", "number", "csv", { offset: 5010 }));
    expect(csv).toContain("$.p,number,2,-0,2,");
  });

  it("stops oversized JSON and CSV exports without returning a partial file", async () => {
    const records = '{"x":"雪"}\r\n{"x":-0}';
    for (const format of ["json", "csv"] as const) {
      const normal = await exportedText(exportJsonPaths(records, "JSONL", "", "", format));
      expect(await exportedText(exportJsonPaths(records, "JSONL", "", "", format, { outputLimit: normal.length }))).toBe(normal);
      expect(exportJsonPaths(records, "JSONL", "", "", format, { outputLimit: normal.length - 1 })).toEqual({ kind: "size-limit" });
    }
  });

  it("keeps JSONL offsets and duplicate occurrences when filtering out earlier values", () => {
    const input = '\uFEFF\r\n{"role":"viewer","role":"admin"}\r\n\r\n{"id":9007199254740993}\r\n';
    const result = searchJsonPaths(input, "JSONL", "admin", "string");
    expect(result).toMatchObject({ totalMatches: 1, paths: [{ path: "$[0].role", occurrence: 2 }] });
    expect(jsonPathValue(input, result.paths[0])).toBe("admin");
    const number = searchJsonPaths(input, "JSONL", "9007199254740993", "").paths[0];
    expect(input.slice(number.start, number.end)).toBe("9007199254740993");
    expect(searchJsonPaths(input, "JSONL", "Array(2)", "array").paths[0]).toMatchObject({ path: "$", synthetic: true });
  });

  it("preserves duplicate names, ordering, escaped spelling and the exact number tokens", () => {
    const input = String.raw`{ "sequence": 9007199254740993, "gain": 1e999, "z": -0, "10": 0.00000010, "2": 1e-999, "role": "viewer", "\u0072ole": "admin" }`;
    const result = analyzeBasicJson(input);
    expect(result.duplicateCount).toBe(1);
    expect(result.parsed.minified).toBe(String.raw`{"sequence":9007199254740993,"gain":1e999,"z":-0,"10":0.00000010,"2":1e-999,"role":"viewer","\u0072ole":"admin"}`);
    expect(result.parsed.normalized).toContain('"sequence": 9007199254740993');
    expect(result.parsed.normalized).toContain('"gain": 1e999');
    const roles = result.paths.filter((row) => row.path === "$.role");
    expect(roles.map((row) => [row.occurrence, jsonPathValue(input, row), input.slice(row.start, row.end)])).toEqual([
      [1, "viewer", '"viewer"'], [2, "admin", '"admin"']
    ]);
    expect(result.paths.find((row) => row.path === "$.z")?.value).toBe("-0");
    expect(result.paths.find((row) => row.path === "$.gain")?.value).toBe("1e999");
  });

  it("keeps JSONL offsets and array records without silently rewriting values", () => {
    const input = '\uFEFF {"a":1e999,"a":-0}\r\n\r\n[9007199254740993,1e-999]\r\n';
    const result = analyzeBasicJson(input);
    expect(result.parsed).toMatchObject({
      kind: "JSONL", minified: '[{"a":1e999,"a":-0},[9007199254740993,1e-999]]',
      jsonl: '{"a":1e999,"a":-0}\n[9007199254740993,1e-999]'
    });
    expect(result.duplicateCount).toBe(1);
    expect(jsonPathValue(input, result.paths[0], result.parsed.minified)).toBe(result.parsed.minified);
    const number = result.paths.find((row) => row.path === "$[1][0]")!;
    expect(input.slice(number.start, number.end)).toBe("9007199254740993");
    expect(parseBasicJson('[{"x":1e999,"x":-0}, [1,2]]').jsonl).toBe('{"x":1e999,"x":-0}\n[1,2]');
    expect(parseBasicJson("[]").jsonl).toBe("");
  });

  it("validates punctuation and escape grammar and reports the original JSONL line", () => {
    for (const input of [
      "01", "+1", "1e", "Infinity", "[1,]", '{"x":1,}', '{"x":1 "y":2}', '[01]',
      String.raw`"bad\q"`, String.raw`"bad\u22"`, '"bad\tstring"', '{"x":\u00a01}',
      '{"x": true} {"y": false}'
    ]) {
      expect(parseBasicJson(input), input).toMatchObject({ ok: false });
    }
    expect(parseBasicJson('{"id":1}\r\n\r\n{"id":}')).toMatchObject({ ok: false, error: expect.stringContaining("line 3, column 7") });
    const escaped = ' "a\\n\\u00e9\\t\\\\b" ';
    expect(parseBasicJson(escaped)).toMatchObject({ ok: true, stringValue: "a\né\t\\b", minified: escaped.trim() });
  });

  it("iterates deep documents while capping formatted output but retaining minification", () => {
    const input = "[".repeat(5000) + "-0" + "]".repeat(5000);
    const result = analyzeBasicJson(input);
    expect(result.parsed).toMatchObject({ ok: true, normalized: "", minified: input });
    expect(result).toMatchObject({ prettyTruncated: true, pathsTruncated: true, totalPaths: 5001 });
    expect(result.paths.some((row) => row.pathTruncated)).toBe(true);
    const tooDeep = "[".repeat(MAX_JSON_DEPTH + 1) + "]".repeat(MAX_JSON_DEPTH + 1);
    expect(parseBasicJson(tooDeep)).toMatchObject({ ok: false, error: expect.stringContaining("maximum nesting depth") });
  });
});
