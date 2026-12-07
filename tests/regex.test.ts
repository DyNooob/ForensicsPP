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
import { analyzeRegex, browseRegexMatches, exportRegexMatches, filterRegexMatches, locateRegexMatch, regexMatchValue, replaceRegex } from "../src/features/regex/analyzer";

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

  it("filters past the first 1,000 matches and keeps the capture ranges of later results", () => {
    const source = "entry=ordinary\r\n".repeat(1100) + "-".repeat(120) + "\r\nentry=unique-value";
    const filtered = filterRegexMatches("entry=(?<value>[^\\r\\n]+)", "g", source, "unique-value");
    expect(filtered).toMatchObject({ totalMatches: 1101, matchingCount: 1, truncated: false, replaced: "" });
    expect(filtered.matches[0]).toMatchObject({ order: 1101, line: 1102, column: 1 });
    const [start, end] = filtered.matches[0].namedGroupRanges!.value!;
    expect(source.slice(start, end)).toBe("unique-value");
    const many = filterRegexMatches("entry=(?<value>[^\\r\\n]+)", "g", source, "ordinary");
    expect(many).toMatchObject({ totalMatches: 1101, matchingCount: 1100, truncated: true });
    expect(many.matches).toHaveLength(1000);
  });

  it("loads matches beyond the initial window with original line numbers and UTF-16 capture positions", () => {
    const source = "entry=😀\r\n".repeat(2254);
    const pattern = "entry=(?<value>😀)";
    const window = browseRegexMatches(pattern, "gu", source, "😀", 2000);
    expect(window.error).toBe("");
    expect(window.matches).toHaveLength(254);
    const [match] = window.matches;
    expect(match).toMatchObject({ order: 2001, line: 2001, column: 1, namedGroups: { value: "😀" },
      namedGroupRanges: { value: [20_006, 20_008] } });
    expect(source.slice(...match.namedGroupRanges!.value!)).toBe("😀");
    const zeroWidth = browseRegexMatches("(?=(?<value>.))", "gu", "😀".repeat(2254), "", 2000);
    expect(zeroWidth.matches[0]).toMatchObject({ order: 2001, index: 4000, end: 4000, groupRanges: [[4000, 4002]] });
  });

  it("locates the original number at its filtered position, including zero-width Unicode matches and context", () => {
    const pattern = "(?=(?<letter>[^\r\n]))";
    const source = "😀\r\n".repeat(1120) + "x";
    expect(locateRegexMatch(pattern, "gu", source, "😀", 1101)).toEqual({ position: 1100, error: "" });
    expect(locateRegexMatch(pattern, "gu", source, "😀", 1121)).toEqual({ position: 1120, error: "" });
    const lines = "item\r\n".repeat(1100) + "-".repeat(100) + "\r\nother";
    expect(locateRegexMatch("item|other", "g", lines, "item", 1101)).toEqual({ position: null, error: "" });
    expect(locateRegexMatch(pattern, "u", source, "", 2)).toEqual({ position: null, error: "" });
    expect(locateRegexMatch(pattern, "gu", source, "", 0)).toEqual({ position: null, error: "" });
  });

  it("exports all filtered matches or the exact requested range with complete values", async () => {
    const value = "a".repeat(620);
    const source = "skip\n" + "entry=ok\r\n".repeat(1005) + "-".repeat(160) + `\r\nentry=${value}`;
    const pattern = "entry=(?<value>[^\\r\\n]+)";
    const full = await exportRegexMatches(pattern, "g", source, "entry", "json").blob!.text();
    const records = JSON.parse(full);
    expect(records).toHaveLength(1006);
    expect(records.at(-1)).toMatchObject({ order: 1006, line: 1008, value: `entry=${value}`, groups: [value],
      namedGroups: { value }, capturesTruncated: false });
    const page = exportRegexMatches(pattern, "g", source, "entry", "json", { offset: 1000, limit: 3 });
    expect(page.count).toBe(3);
    expect(JSON.parse(await page.blob!.text()).map((match: { order: number }) => match.order)).toEqual([1001, 1002, 1003]);
    const latest = exportRegexMatches(pattern, "g", source, value.slice(0, 20), "csv");
    expect(latest.count).toBe(1);
    expect(await latest.blob!.text()).toContain(value);
    expect(exportRegexMatches(pattern, "g", source, "entry", "text", { offset: 1004 })).toMatchObject({
      text: `entry=ok\nentry=${value}`, count: 2, error: "",
    });
  });

  it("reports oversized exports without returning an incomplete file or clipboard text", () => {
    const source = "a".repeat(100);
    for (const format of ["json", "csv", "text"] as const) {
      expect(exportRegexMatches("(a+)", "g", source, "", format, { outputLimit: 64 })).toEqual({ error: "REGEX_EXPORT_LIMIT", count: 0 });
    }
    expect(exportRegexMatches("a", "g", source, "", "text", { offset: 60, limit: 3, outputLimit: 5 })).toEqual({
      error: "", count: 3, text: "a\na\na",
    });
  });

  it("matches a long capture outside the visible match and exports its exact text within the budget", async () => {
    const value = "x".repeat(650) + "tail-marker";
    const source = "tag:" + value;
    const result = filterRegexMatches("tag:(?=(?<value>.+))", "g", source, "tail-marker");
    expect(result).toMatchObject({ totalMatches: 1, matchingCount: 1, matches: [{ value: "tag:", capturesTruncated: true }] });
    const [exact] = JSON.parse(await exportRegexMatches("tag:(?=(?<value>.+))", "g", source, "tail-marker", "json").blob!.text());
    expect(exact).toMatchObject({ value: "tag:", groups: [value], namedGroups: { value }, capturesTruncated: false });
    expect(exact.namedGroupRanges).toEqual(result.matches[0].namedGroupRanges);
    const csv = exportRegexMatches("tag:(?=(?<value>.+))", "g", source, "tail-marker", "csv");
    expect(await csv.blob!.text()).toContain("tail-marker");
  });

  it("can regenerate replacement output without collecting any match rows", () => {
    const source = "a😀 ab 😀";
    const replacement = "[$&/$<named>]";
    const pattern = "(?<named>a)?😀";
    const result = replaceRegex(pattern, "gu", source, replacement);
    expect(result).toMatchObject({ totalMatches: 2, matchingCount: 2, matches: [],
      replaced: source.replace(new RegExp(pattern, "gu"), replacement), replacementLimited: false });
  });

  it("respects no-global, global and sticky flags and rejects duplicate flags", () => {
    expect(analyzeRegex("a", "", "a a", "x")).toMatchObject({ totalMatches: 1, replaced: "x a", flags: "" });
    expect(analyzeRegex("a", "g", "a a", "x")).toMatchObject({ totalMatches: 2, replaced: "x x", flags: "g" });
    expect(analyzeRegex("a", "y", " a", "x")).toMatchObject({ totalMatches: 0, replaced: " a", flags: "y" });
    expect(analyzeRegex("a", "gy", "aa aa", "x")).toMatchObject({ totalMatches: 2, replaced: "xx aa" });
    expect(analyzeRegex("a", "gg", "aa", "x").error).toContain("flags");
  });

  it("reports unmatched, empty and nonempty captures separately, with native ranges", async () => {
    const pattern = "(?<optional>a)?(?<matchedEmpty>)(?<actual>😀)";
    const source = "q\r\n😀";
    const result = analyzeRegex(pattern, "du", source, "$<optional>-$<actual>");
    expect(result.matches[0]).toMatchObject({
      line: 2, column: 1, index: 3, end: 5,
      groups: [null, "", "😀"], groupRanges: [null, [3, 3], [3, 5]],
      namedGroups: { optional: null, matchedEmpty: "", actual: "😀" },
      namedGroupRanges: { optional: null, matchedEmpty: [3, 3], actual: [3, 5] }
    });
    expect(result.replaced).toBe("q\r\n-😀");
    expect(await exportRegexMatches(pattern, "du", source, "", "csv").blob!.text()).toContain('[null,"""",""😀""]');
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
