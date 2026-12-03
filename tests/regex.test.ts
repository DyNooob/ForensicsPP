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
import { analyzeRegex, regexMatchesToCsv, regexMatchValue } from "../src/features/regex/analyzer";

describe("regex analyzer", () => {
  it("returns match positions, groups and replacement output", () => {
    const result = analyzeRegex("user=(?<name>[a-z]+)", "gi", "user=alice\nuser=bob", "account=$<name>");

    expect(result.error).toBe("");
    expect(result.matches).toHaveLength(2);
    expect(result.matches[0]).toMatchObject({ value: "user=alice", line: 1, end: 10, namedGroups: { name: "alice" } });
    expect(result.replaced).toBe("account=alice\naccount=bob");
  });

  it("reports invalid expressions without throwing", () => {
    const result = analyzeRegex("(", "g", "text", "");

    expect(result.matches).toEqual([]);
    expect(result.replaced).toBe("text");
    expect(result.error).toContain("Invalid regular expression");
  });

  it("keeps source unchanged when no pattern is selected", () => {
    expect(analyzeRegex("", "g", "source", "x")).toMatchObject({ matches: [], replaced: "source", error: "" });
  });

  it("matches a literal space", () => {
    expect(analyzeRegex(" ", "g", "a b", "_")).toMatchObject({
      matches: [{ value: " ", index: 1 }],
      replaced: "a_b",
    });
  });

  it("marks a capped match list while still replacing across the input", () => {
    expect(analyzeRegex("x", "g", "x".repeat(1000), "").truncated).toBe(false);
    const result = analyzeRegex("x", "g", "x".repeat(1001), "_");
    expect(result.matches).toHaveLength(1000);
    expect(result.truncated).toBe(true);
    expect(result.totalMatches).toBe(1001);
    expect(result.replaced).toBe("_".repeat(1001));
  });

  it("respects no-global, global and sticky flags and rejects duplicate flags", () => {
    expect(analyzeRegex("a", "", "a a", "x")).toMatchObject({ totalMatches: 1, replaced: "x a", flags: "" });
    expect(analyzeRegex("a", "g", "a a", "x")).toMatchObject({ totalMatches: 2, replaced: "x x", flags: "g" });
    expect(analyzeRegex("a", "y", " a", "x")).toMatchObject({ totalMatches: 0, replaced: " a", flags: "y" });
    expect(analyzeRegex("a", "gy", "aa aa", "x")).toMatchObject({ totalMatches: 2, replaced: "xx aa" });
    expect(analyzeRegex("a", "gg", "aa", "x").error).toContain("flags");
  });

  it("reports unmatched, empty and nonempty captures separately, with native ranges", () => {
    const result = analyzeRegex("(?<optional>a)?(?<matchedEmpty>)(?<actual>😀)", "du", "q\r\n😀", "$<optional>-$<actual>");
    expect(result.matches[0]).toMatchObject({
      line: 2, column: 1, index: 3, end: 5,
      groups: [null, "", "😀"], groupRanges: [null, [3, 3], [3, 5]],
      namedGroups: { optional: null, matchedEmpty: "", actual: "😀" },
      namedGroupRanges: { optional: null, matchedEmpty: [3, 3], actual: [3, 5] }
    });
    expect(result.replaced).toBe("q\r\n-😀");
    expect(regexMatchesToCsv(result.matches, "q\r\n😀")).toContain('[null,"""",""😀""]');
  });

  it("advances zero-length global matches by the appropriate Unicode unit", () => {
    const source = "😀a";
    for (const flags of ["g", "gu", "gv", "gyu"]) {
      const expression = new RegExp("(?=)", flags);
      const result = analyzeRegex(expression.source, flags, source, "_");
      expect(result.replaced).toBe(source.replace(expression, "_"));
      expect(result.matches.map(({ index }) => index)).toEqual([...source.matchAll(expression)].map(({ index }) => index));
    }
  });

  it("matches native string-substitution behavior for common and ambiguous tokens", () => {
    const source = "za Z ab b";
    const expressions = [/(a)?b/g, /(?<main>a)?b/g, /a/, /(a)(b)?/gy];
    const templates = ["", "$&", "$$", "$0-$01-$1-$11-$12-$20-$99", "$<main>/$<missing>",
      "$<a$&b>", "$<without end $&", "$`[$&]$'", "hi $$ $& $1 $<main>"];
    for (const expression of expressions) for (const replacement of templates) {
      expect(analyzeRegex(expression.source, expression.flags, source, replacement).replaced).toBe(source.replace(expression, replacement));
    }
  });

  it("keeps the full match index and refuses partial replacement output after its limit", () => {
    const source = "ab".repeat(701);
    const underLimit = analyzeRegex("[ab]", "g", source, "x", source.length);
    expect(underLimit).toMatchObject({ totalMatches: source.length, replaced: "x".repeat(source.length), truncated: true, replacementLimited: false });
    const overLimit = analyzeRegex("[ab]", "g", source, "$&!", source.length);
    expect(overLimit).toMatchObject({ totalMatches: source.length, replaced: "", truncated: true, replacementLimited: true });
    expect(overLimit.matches).toHaveLength(1000);
    const long = "a".repeat(6000);
    const inspected = analyzeRegex("(?<long>a+)", "", long, "x").matches[0];
    expect(inspected).toMatchObject({ length: long.length, capturesTruncated: true, namedGroupRanges: { long: [0, long.length] } });
    expect(inspected.value.length).toBeLessThan(6000);
    expect(regexMatchValue(inspected, long)).toBe(long);
  });
});
