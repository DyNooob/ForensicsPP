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

import { appendReplacement, prepareReplacement, ReplacementOutput } from "./replacement";

export const MAX_REGEX_SOURCE_CHARS = 16 * 1024 * 1024;
export const MAX_REGEX_OUTPUT_CHARS = MAX_REGEX_SOURCE_CHARS;
export const MAX_REGEX_RESULTS = 1_000;
const previewChars = 512;

export type RegexRange = [number, number];
type Indices = Array<RegexRange | undefined> & { groups?: Record<string, RegexRange | undefined> };

export type RegexMatch = {
  order: number;
  index: number;
  end: number;
  line: number;
  column: number;
  length: number;
  value: string;
  groups: Array<string | null>;
  namedGroups: Record<string, string | null>;
  groupRanges?: Array<RegexRange | null>;
  namedGroupRanges?: Record<string, RegexRange | null>;
  capturesTruncated: boolean;
  context: string;
};

export type RegexAnalysis = {
  matches: RegexMatch[];
  totalMatches: number;
  replaced: string;
  replacementLimited: boolean;
  error: string;
  flags: string;
  truncated: boolean;
};

const supportsIndices = (() => {
  try { return new RegExp("", "d").flags.includes("d"); } catch { return false; }
})();

function preview(text: string) {
  return text.length <= previewChars ? text : text.slice(0, previewChars - 1) + "…";
}

export function regexMatchValue(match: RegexMatch, source: string) {
  return source.slice(match.index, match.end);
}

function describeMatch(match: RegExpExecArray & { indices?: Indices }, order: number, line: number, lineStart: number, source: string): RegexMatch {
  const index = match.index;
  const length = match[0].length;
  const end = index + length;
  const groupValues = match.slice(1) as Array<string | undefined>;
  const namedValues = Object.entries(match.groups ?? {});
  let captureBudget = 4096;
  let capturesTruncated = false;
  const capturePreview = (value: string | undefined) => {
    if (value === undefined) return null;
    const size = Math.min(captureBudget, previewChars);
    captureBudget -= Math.min(size, value.length);
    if (value.length <= size) return value;
    capturesTruncated = true;
    return size > 1 ? value.slice(0, size - 1) + "…" : "…";
  };
  const groups = groupValues.map(capturePreview);
  const namedGroups = Object.fromEntries(namedValues.map(([name, value]) => [name, capturePreview(value)]));
  return {
    order, index, end, line, column: index - lineStart + 1, length, value: preview(match[0]),
    groups, namedGroups,
    ...(match.indices ? { groupRanges: match.indices.slice(1).map((range) => range ?? null) } : {}),
    ...(match.indices?.groups ? {
      namedGroupRanges: Object.fromEntries(Object.entries(match.indices.groups).map(([name, range]) => [name, range ?? null]))
    } : {}),
    capturesTruncated,
    context: source.slice(Math.max(0, index - 80), Math.min(source.length, index + Math.min(length, 512) + 80))
  };
}

export function regexFailure(error: string, replaced = ""): RegexAnalysis {
  return { matches: [], totalMatches: 0, replaced, replacementLimited: false, error, flags: "", truncated: false };
}

export function analyzeRegex(pattern: string, flags: string, source: string, replacement: string, outputLimit = MAX_REGEX_OUTPUT_CHARS): RegexAnalysis {
  if (source.length > MAX_REGEX_SOURCE_CHARS) return regexFailure("REGEX_SOURCE_LIMIT");
  if (!pattern) return regexFailure("", source);
  try {
    const originalFlags = flags.trim();
    const addIndices = supportsIndices && !originalFlags.includes("d");
    let expression = new RegExp(pattern, addIndices ? originalFlags + "d" : originalFlags);
    const normalizedFlags = addIndices ? expression.flags.replace("d", "") : expression.flags;
    const fullUnicode = expression.unicode || normalizedFlags.includes("v");
    const output = new ReplacementOutput(outputLimit);
    const matches: RegexMatch[] = [];
    let totalMatches = 0;
    let previousEnd = 0;
    let parts: ReturnType<typeof prepareReplacement> | undefined;
    const breaks = /\r\n|[\r\n\u2028\u2029]/g;
    let nextBreak: RegExpExecArray | null | undefined;
    let line = 1;
    let lineStart = 0;
    for (let match = expression.exec(source); match; match = expression.exec(source)) {
      totalMatches += 1;
      if (matches.length < MAX_REGEX_RESULTS) {
        if (nextBreak === undefined) nextBreak = breaks.exec(source);
        while (nextBreak && nextBreak.index + nextBreak[0].length <= match.index) {
          lineStart = nextBreak.index + nextBreak[0].length;
          line += 1;
          nextBreak = breaks.exec(source);
        }
        matches.push(describeMatch(match, totalMatches, line, lineStart, source));
      }
      if (!output.limited) {
        output.write(source, previousEnd, match.index);
        parts ??= prepareReplacement(replacement, match.length - 1, match.groups !== undefined);
        appendReplacement(output, parts(), match, source);
      }
      previousEnd = match.index + match[0].length;
      if (!expression.global) break;
      if (match[0].length === 0) {
        const next = source.codePointAt(expression.lastIndex);
        expression.lastIndex += fullUnicode && next !== undefined && next > 0xffff ? 2 : 1;
      }
      if (addIndices && totalMatches === MAX_REGEX_RESULTS) {
        const continuation = new RegExp(pattern, originalFlags);
        continuation.lastIndex = expression.lastIndex;
        expression = continuation;
      }
    }
    output.write(source, previousEnd);
    return {
      matches, totalMatches, replaced: output.finish(), replacementLimited: output.limited, error: "",
      flags: normalizedFlags, truncated: totalMatches > matches.length
    };
  } catch (error) {
    return regexFailure(error instanceof Error ? error.message : String(error), source);
  }
}

export function regexMatchesToCsv(matches: RegexMatch[], source: string) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  };
  const spreadsheetText = (text: string) => /^\s*[=+@-]/.test(text) ? "'" + text : text;
  return [
    "order,line,start,end,length,value,groups,named_groups,context,column,group_ranges,named_group_ranges,captures_truncated",
    ...matches.map((match) => [
      match.order, match.line, match.index, match.end, match.length, spreadsheetText(regexMatchValue(match, source)),
      JSON.stringify(match.groups), JSON.stringify(match.namedGroups), spreadsheetText(match.context), match.column,
      match.groupRanges ? JSON.stringify(match.groupRanges) : "", match.namedGroupRanges ? JSON.stringify(match.namedGroupRanges) : "",
      String(match.capturesTruncated)
    ].map(escape).join(","))
  ].join("\n");
}
