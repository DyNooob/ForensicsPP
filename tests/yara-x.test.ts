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

import { readFile } from "node:fs/promises";
import init, { Compiler } from "@virustotal/yara-x";
import { beforeAll, describe, expect, it } from "vitest";
import { readYaraRuleDefinitions } from "../src/features/yara/ruleSource";
import { normalizeYaraXScan, YARA_ENGINE_MATCH_LIMIT, YARA_OFFSET_LIMIT, type YaraSample, type YaraXScanOutput } from "../src/features/yara/analyzer";

beforeAll(async () => {
  const wasm = await readFile(new URL("../node_modules/@virustotal/yara-x/pkg/yara_x_js_bg.wasm", import.meta.url));
  await init({ module_or_path: wasm });
});

function scan(ruleText: string, bytes: Uint8Array, sample?: YaraSample) {
  const compiler = new Compiler();
  try {
    compiler.addSource(ruleText);
    const compilerWarnings = compiler.warnings;
    const rules = compiler.build();
    try {
      const scanner = rules.scanner();
      try {
        scanner.setMaxMatchesPerPattern(YARA_ENGINE_MATCH_LIMIT);
        scanner.setTimeoutMs(2_000);
        return normalizeYaraXScan(ruleText, bytes, "sample.bin", scanner.scan(bytes) as YaraXScanOutput, compilerWarnings, sample);
      } finally {
        scanner.free();
      }
    } finally {
      rules.free();
    }
  } finally {
    compiler.free();
  }
}

describe("YARA-X integration", () => {
  it("supports hex jumps, alternatives and offsets", () => {
    const source = `rule advanced_hex : binary {
      strings:
        $header = { 4D 5A [1-3] (50 45 | 4E 45) }
      condition:
        $header at 0
    }`;
    const result = scan(source, new Uint8Array([0x4d, 0x5a, 0x00, 0x50, 0x45, 0x90]));

    expect(result.rows).toContainEqual(["Engine", "YARA-X"]);
    expect(result.results[0]).toMatchObject({ matched: true, rule: { name: "advanced_hex", tags: ["binary"] } });
    expect(result.results[0].hits[0].offsets).toEqual([0]);
  });

  it("keeps unmatched rules in the normalized result", () => {
    const source = `rule present { strings: $a = "needle" condition: $a }
      rule absent { strings: $b = "missing" condition: $b }`;
    const result = scan(source, new TextEncoder().encode("a needle in bytes"));

    expect(result.results.map((item) => [item.rule.name, item.matched])).toEqual([
      ["present", true],
      ["absent", false]
    ]);
  });

  it("reports compiler errors instead of silently falling back", () => {
    const compiler = new Compiler();
    try {
      expect(() => compiler.addSource("rule broken { condition: }")).toThrow();
      expect(compiler.errors.length).toBeGreaterThan(0);
    } finally {
      compiler.free();
    }
  });

  it("preserves count rules above the detail limit and retains absolute positions", () => {
    const source = `rule exact_250 { strings: $t = "LOCAL_MARKER" condition: #t == 250 }
      rule exact_200 { strings: $t = "LOCAL_MARKER" condition: #t == 200 }`;
    const bytes = new TextEncoder().encode("LOCAL_MARKER|".repeat(250));
    const result = scan(source, bytes, { sourceBytes: bytes.length + 500, sampleOffset: 400 });
    expect(result.coverage).toMatchObject({ sampleOffset: 400, scannedBytes: bytes.length, countConditionsMayBeLimited: false });
    expect(result.results.map(({ rule, matched }) => [rule.name, matched])).toEqual([["exact_250", true], ["exact_200", false]]);
    const hit = result.results[0].hits[0];
    expect(hit).toMatchObject({ count: 250, countIsLowerBound: false });
    expect(hit.offsets).toHaveLength(YARA_OFFSET_LIMIT);
    expect(hit.matches[0]).toMatchObject({ offset: 400, length: 12 });
    expect(hit.matches.at(-1)?.offset).toBe(400 + 199 * 13);
    expect(hit.contexts[0]).toContain("0x190:");
  });

  it("marks an engine-limited count as a lower bound", () => {
    const bytes = new Uint8Array(YARA_ENGINE_MATCH_LIMIT + 17).fill(65);
    const result = scan('rule frequent { strings: $a = "A" condition: $a }', bytes);
    expect(result.coverage.countConditionsMayBeLimited).toBe(true);
    const hit = result.results[0].hits[0];
    expect(hit.count).toBe(YARA_ENGINE_MATCH_LIMIT);
    expect(hit.countIsLowerBound).toBe(true);
    expect(hit.offsets).toHaveLength(YARA_OFFSET_LIMIT);
    expect(new Map(result.rows).get("Pattern hits")).toBe(`${YARA_ENGINE_MATCH_LIMIT}+`);
  });

  it("ignores commented rules and preserves conditions after braces in quoted or raw text", () => {
    const source = String.raw`// rule not_a_declaration { condition: true }
      /* rule also_a_comment { condition: false } */
      global private rule active_source : Group1 Group2 {
        meta:
          note = """第一行 {
rule inside_metadata { condition: false }
last line }"""
          quoted = "condition: \"quoted\" and }"
          escaped = "A\nB"
          binary = "\xFF"
        strings:
          $a = "LOCAL}MARKER"
          $b = """raw { pattern }"""
        condition:
          ($a or $b) /* } and ignored { */ and (6 \ 2 == 3)
      }
      rule absent : review { meta: rank = - 7 size = 2KB enabled = false condition: filesize == 99 }
    `;
    const bytes = new TextEncoder().encode("LOCAL}MARKER");
    const result = scan(source, bytes);
    expect(result.results.map(({ rule, matched }) => [rule.name, matched])).toEqual([
      ["active_source", true], ["absent", false]
    ]);
    const first = result.results[0];
    expect(first.score).toBe("1/2");
    expect(first.rule).toMatchObject({ isGlobal: true, isPrivate: true, tags: ["Group1", "Group2"] });
    expect(first.condition).toBe(String.raw`($a or $b) /* } and ignored { */ and (6 \ 2 == 3)`);
    expect(new Map(first.rule.meta)).toEqual(new Map([
      ["note", "第一行 {\nrule inside_metadata { condition: false }\nlast line }"],
      ["quoted", 'condition: "quoted" and }'],
      ["escaped", "A\nB"],
      ["binary", String.raw`\xFF`]
    ]));
    const range = first.rule.sourceRange!;
    expect(source.slice(range.start, range.end)).toMatch(/^global private rule active_source[\s\S]+\}$/);
    expect(result.results[1]).toMatchObject({
      condition: "filesize == 99", score: "—", hits: [],
      rule: { tags: ["review"], meta: [["rank", "-7"], ["size", "2KB"], ["enabled", "false"]] }
    });
  });

  it("keeps regex flags, escapes and hex comments with their declared patterns", () => {
    const source = String.raw`rule formats {
      strings: $re = /X[}\/]\{1,2\}/is wide
               $flat = /M[0-9]{2}\//i
               $hex = { 4D /* } */ ( 41 | 42 ) [1-2] 5A }
               $xor = "HELLO" xor(0x01-0x02)
      condition: any of them and "r}text" matches /r\}text/i
    }`;
    const result = scan(source, new TextEncoder().encode("M12/ MA1Z"));
    expect(result.results[0].rule.strings).toMatchObject([
      { id: "$re", kind: "regex", pattern: String.raw`X[}\/]\{1,2\}`, regexFlags: "is", modifiers: ["wide"] },
      { id: "$flat", kind: "regex", pattern: String.raw`M[0-9]{2}\/`, regexFlags: "i", modifiers: [] },
      { id: "$hex", kind: "hex", pattern: "4D /* } */ ( 41 | 42 ) [1-2] 5A" },
      { id: "$xor", kind: "text", modifiers: ["xor(0x01-0x02)"] }
    ]);
    expect(result.results[0].hits.map(hit => hit.pattern)).toEqual([
      String.raw`/M[0-9]{2}\//i`, "{ 4D /* } */ ( 41 | 42 ) [1-2] 5A }"
    ]);
  });

  it("uses engine occurrences without guessing which anonymous declaration produced a partial set", () => {
    const source = 'rule local { strings: $ = "ALPHA" $ = "BETA" $which = "GAMMA" condition: any of them }';
    const partial = scan(source, new TextEncoder().encode("BETA GAMMA"));
    expect(partial.results[0].rule.strings.map(item => item.pattern)).toEqual(["ALPHA", "BETA", "GAMMA"]);
    expect(partial.results[0].hits.map(item => [item.pattern, item.offsets])).toEqual([["$", [0]], ["GAMMA", [5]]]);
    const both = scan(source, new TextEncoder().encode("ALPHA BETA"));
    expect(both.results[0].hits.map(item => [item.pattern, item.offsets])).toEqual([["ALPHA", [0]], ["BETA", [6]]]);
  });

  it("matches the compiler's treatment of CRLF and a carriage return inside a line comment", () => {
    const source = '// ignored\rrule ghost { condition: true }\r\nrule real_rule { condition: true }';
    const result = scan(source, new Uint8Array());
    expect(result.results.map(({ rule }) => rule.name)).toEqual(["real_rule"]);
    expect(readYaraRuleDefinitions(source)[0].sourceRange?.start).toBe(source.indexOf("rule real_rule"));
  });

  it("reports engine failures instead of treating them as negative scan results", () => {
    expect(() => normalizeYaraXScan("rule local { condition: true }", new Uint8Array(), "sample.bin", {
      valid: false, errors: ["Failed to evaluate the sample"], matches: []
    })).toThrow("Failed to evaluate the sample");
  });
});
