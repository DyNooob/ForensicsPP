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

import { spreadsheetCsvCell } from "../../utils/csv";
import { appendReplacement, prepareReplacement, ReplacementOutput } from "./replacement";

export const MAX_REGEX_SOURCE_CHARS = 16 * 1024 * 1024;
export const MAX_REGEX_OUTPUT_CHARS = MAX_REGEX_SOURCE_CHARS;
export const MAX_REGEX_RESULTS = 1_000;
const previewChars = 512;

export type RegexRange = [number, number];
type Indices = Array<RegexRange | undefined> & { groups?: Record<string, RegexRange | undefined> };
type IndexedMatch = RegExpExecArray & { indices?: Indices };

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
  matchingCount: number;
  replaced: string;
  replacementLimited: boolean;
  error: string;
  flags: string;
  truncated: boolean;
  reviewSignature?: string;
};

const supportsIndices = (() => {
  try { return new RegExp("", "d").flags.includes("d"); } catch { return false; }
})();

function preview(text: string) {
  return text.length <= previewChars ? text : text.slice(0, previewChars - 1) + "…";
}

function matchContext(source: string, index: number, length: number) {
  return source.slice(Math.max(0, index - 80), Math.min(source.length, index + Math.min(length, previewChars) + 80));
}

function includesMatchText(match: RegExpExecArray, source: string, query: string) {
  if (match.some((value) => value?.toLowerCase().includes(query))) return true;
  if (match.groups && Object.keys(match.groups).some((name) => name.toLowerCase().includes(query))) return true;
  return matchContext(source, match.index, match[0].length).toLowerCase().includes(query);
}

export function regexMatchValue(match: RegexMatch, source: string) {
  return source.slice(match.index, match.end);
}

function describeMatch(match: IndexedMatch, order: number, line: number, lineStart: number, source: string, exact = false): RegexMatch {
  const index = match.index;
  const length = match[0].length;
  const end = index + length;
  const groupValues = match.slice(1) as Array<string | undefined>;
  const namedValues = Object.entries(match.groups ?? {});
  let captureBudget = 4096;
  let capturesTruncated = false;
  const capturePreview = (value: string | undefined) => {
    if (value === undefined) return null;
    if (exact) return value;
    const size = Math.min(captureBudget, previewChars);
    captureBudget -= Math.min(size, value.length);
    if (value.length <= size) return value;
    capturesTruncated = true;
    return size > 1 ? value.slice(0, size - 1) + "…" : "…";
  };
  const groups = groupValues.map(capturePreview);
  const namedGroups = Object.fromEntries(namedValues.map(([name, value]) => [name, capturePreview(value)]));
  return {
    order, index, end, line, column: index - lineStart + 1, length, value: exact ? match[0] : preview(match[0]),
    groups, namedGroups,
    ...(match.indices ? { groupRanges: match.indices.slice(1).map((range) => range ?? null) } : {}),
    ...(match.indices?.groups ? {
      namedGroupRanges: Object.fromEntries(Object.entries(match.indices.groups).map(([name, range]) => [name, range ?? null]))
    } : {}),
    capturesTruncated,
    context: matchContext(source, index, length)
  };
}

export function regexFailure(error: string, replaced = ""): RegexAnalysis {
  return { matches: [], totalMatches: 0, matchingCount: 0, replaced, replacementLimited: false, error, flags: "", truncated: false };
}

type RegexScanOptions =
  | { kind: "analysis" | "replacement"; replacement: string; outputLimit: number }
  | { kind: "filter"; query: string; offset?: number }
  | { kind: "locate"; query: string; order: number; found: (position: number) => void }
  | { kind: "export"; query: string; offset: number; limit: number; ranges: boolean;
    write: (match: IndexedMatch, order: number, line: number, lineStart: number) => boolean };

function scanRegex(pattern: string, flags: string, source: string, options: RegexScanOptions): RegexAnalysis {
  if (source.length > MAX_REGEX_SOURCE_CHARS) return regexFailure("REGEX_SOURCE_LIMIT");
  if (!pattern) return regexFailure("", source);
  try {
    const originalFlags = flags.trim();
    const indexMatches = options.kind === "analysis" || options.kind === "filter";
    const writeExport = options.kind === "export" ? options : null;
    const locate = options.kind === "locate" ? options : null;
    const offset = options.kind === "filter" || options.kind === "export" ? options.offset ?? 0 : 0;
    const canAddIndices = (indexMatches || writeExport?.ranges) && supportsIndices && !originalFlags.includes("d");
    let addIndices = Boolean(canAddIndices && offset === 0);
    let expression = new RegExp(pattern, addIndices ? originalFlags + "d" : originalFlags);
    const normalizedFlags = addIndices ? expression.flags.replace("d", "") : expression.flags;
    const fullUnicode = expression.unicode || normalizedFlags.includes("v");
    const query = "query" in options ? options.query.trim().toLowerCase() : "";
    const searchPosition = /^\d+$/.test(query);
    const replace = options.kind === "analysis" || options.kind === "replacement" ? options : null;
    const output = replace ? new ReplacementOutput(replace.outputLimit) : null;
    const matches: RegexMatch[] = [];
    let totalMatches = 0;
    let matchingCount = 0;
    let previousEnd = 0;
    let parts: ReturnType<typeof prepareReplacement> | undefined;
    const breaks = /\r\n|[\r\n\u2028\u2029]/g;
    let nextBreak: RegExpExecArray | null | undefined;
    let line = 1;
    let lineStart = 0;
    const advanceLine = (index: number) => {
      if (nextBreak === undefined) nextBreak = breaks.exec(source);
      while (nextBreak && nextBreak.index + nextBreak[0].length <= index) {
        lineStart = nextBreak.index + nextBreak[0].length;
        line += 1;
        nextBreak = breaks.exec(source);
      }
    };
    for (let match = expression.exec(source); match; match = expression.exec(source)) {
      totalMatches += 1;
      if (searchPosition) advanceLine(match.index);
      if (!query || includesMatchText(match, source, query)
        || (searchPosition && (String(line).includes(query) || String(match.index).includes(query) || String(totalMatches).includes(query)))) {
        matchingCount += 1;
        if (locate?.order === totalMatches) locate.found(matchingCount - 1);
        if (matchingCount > offset && indexMatches && matches.length < MAX_REGEX_RESULTS) {
          advanceLine(match.index);
          matches.push(describeMatch(match, totalMatches, line, lineStart, source));
          if (offset > 0 && matches.length === MAX_REGEX_RESULTS) break;
        }
        if (writeExport && matchingCount > offset) {
          if (writeExport.ranges) advanceLine(match.index);
          if (!writeExport.write(match, totalMatches, line, lineStart) || matchingCount - offset >= writeExport.limit) break;
        }
      }
      if (replace && output && !output.limited) {
        output.write(source, previousEnd, match.index);
        parts ??= prepareReplacement(replace.replacement, match.length - 1, match.groups !== undefined);
        appendReplacement(output, parts(), match, source);
      }
      previousEnd = match.index + match[0].length;
      if (!expression.global || locate?.order === totalMatches) break;
      if (match[0].length === 0) {
        const next = source.codePointAt(expression.lastIndex);
        expression.lastIndex += fullUnicode && next !== undefined && next > 0xffff ? 2 : 1;
      }
      const nextHasIndices = Boolean(canAddIndices && matchingCount >= offset && (!indexMatches || matches.length < MAX_REGEX_RESULTS));
      if (nextHasIndices !== addIndices) {
        const continuation = new RegExp(pattern, nextHasIndices ? originalFlags + "d" : originalFlags);
        continuation.lastIndex = expression.lastIndex;
        expression = continuation;
        addIndices = nextHasIndices;
      }
    }
    output?.write(source, previousEnd);
    return {
      matches, totalMatches, matchingCount, replaced: output?.finish() ?? "", replacementLimited: output?.limited ?? false, error: "",
      flags: normalizedFlags, truncated: indexMatches && matchingCount > matches.length
    };
  } catch (error) {
    return regexFailure(error instanceof Error ? error.message : String(error), source);
  }
}

export function analyzeRegex(pattern: string, flags: string, source: string, replacement: string, outputLimit = MAX_REGEX_OUTPUT_CHARS) {
  return scanRegex(pattern, flags, source, { kind: "analysis", replacement, outputLimit });
}

export function filterRegexMatches(pattern: string, flags: string, source: string, query: string) {
  return scanRegex(pattern, flags, source, { kind: "filter", query });
}

export function browseRegexMatches(pattern: string, flags: string, source: string, query: string, offset: number) {
  const { matches, error } = scanRegex(pattern, flags, source, { kind: "filter", query, offset });
  return { matches, error };
}

export type RegexMatchLocation = { position: number | null; error: string };

export function locateRegexMatch(pattern: string, flags: string, source: string, query: string, order: number): RegexMatchLocation {
  if (!Number.isSafeInteger(order) || order < 1) return { position: null, error: "" };
  let position: number | null = null;
  const { error } = scanRegex(pattern, flags, source, { kind: "locate", query, order, found: index => { position = index; } });
  return { position, error };
}

export function replaceRegex(pattern: string, flags: string, source: string, replacement: string) {
  return scanRegex(pattern, flags, source, { kind: "replacement", replacement, outputLimit: MAX_REGEX_OUTPUT_CHARS });
}

const csvHeader = "order,line,start,end,length,value,groups,named_groups,context,column,group_ranges,named_group_ranges,captures_truncated";

function csvMatch(match: RegexMatch) {
  return [
    match.order, match.line, match.index, match.end, match.length, match.value,
    JSON.stringify(match.groups), JSON.stringify(match.namedGroups), match.context, match.column,
    match.groupRanges ? JSON.stringify(match.groupRanges) : "", match.namedGroupRanges ? JSON.stringify(match.namedGroupRanges) : "",
    String(match.capturesTruncated)
  ].map(spreadsheetCsvCell).join(",");
}

export type RegexExportFormat = "csv" | "json" | "text";
export type RegexExportResult = { error: string; blob?: Blob; text?: string; count: number };

export function exportRegexMatches(pattern: string, flags: string, source: string, query: string, format: RegexExportFormat, {
  offset = 0, limit = Infinity, outputLimit = MAX_REGEX_OUTPUT_CHARS,
}: { offset?: number; limit?: number; outputLimit?: number } = {}): RegexExportResult {
  const output = new ReplacementOutput(outputLimit);
  let tooLarge = false;
  let count = 0;
  if (format === "csv") output.write(csvHeader);
  if (format === "json") output.write("[");
  const { error } = scanRegex(pattern, flags, source, { kind: "export", query, offset, limit, ranges: format !== "text",
    write(match, order, line, lineStart) {
      if (output.limited) return false;
      if (format === "text") {
        if (count) output.write("\n");
        output.write(match[0]);
      } else {
        // Overlapping groups can repeat the same large source span many times.
        let units = 0;
        for (const value of match) units += value?.length ?? 0;
        for (const name of Object.keys(match.groups ?? {})) units += name.length + (match.groups?.[name]?.length ?? 0);
        if (units > output.remaining) {
          tooLarge = true;
          return false;
        }
        const row = describeMatch(match, order, line, lineStart, source, true);
        if (format === "csv") output.write("\n" + csvMatch(row));
        else output.write((count ? ",\n" : "\n") + JSON.stringify(row));
      }
      if (output.limited) return false;
      count += 1;
      return true;
    },
  });
  if (format === "json") output.write(count ? "\n]" : "]");
  if (error || tooLarge || output.limited) return { error: error || "REGEX_EXPORT_LIMIT", count: 0 };
  const text = output.finish();
  if (format === "text") return { error: "", text, count };
  const type = format === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8";
  return { error: "", blob: new Blob([text], { type }), count };
}
