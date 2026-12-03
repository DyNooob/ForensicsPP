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
import { MAX_JSON_DEPTH } from "../src/features/json/lossless";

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
