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

export const MAX_JSON_PATHS = 5000;
export const MAX_JSON_PRETTY_CHARS = 32 * 1024 * 1024;
const MAX_PREVIEW = 512;
const MAX_PATH_CHARS = 1024;
export const MAX_JSON_DEPTH = 16_384;

type Container = "object" | "array";
export const jsonValueTypes = ["array", "boolean", "null", "number", "object", "string"] as const;
export type JsonValueType = typeof jsonValueTypes[number];
export type JsonPathRow = {
  path: string;
  type: JsonValueType;
  value: string;
  length: number;
  start: number;
  end: number;
  occurrence?: number;
  pathTruncated?: boolean;
  synthetic?: boolean;
};

class JsonText {
  private chunks: string[] = [];
  private pending = "";
  private length = 0;
  overflow = false;

  constructor(private limit = Infinity) {}

  write(text: string) {
    if (this.overflow) return;
    if (this.length + text.length > this.limit) {
      this.overflow = true;
      this.chunks = [];
      this.pending = "";
      return;
    }
    this.length += text.length;
    this.pending += text;
    if (this.pending.length >= 8192) {
      this.chunks.push(this.pending);
      this.pending = "";
    }
  }

  indent(depth: number) {
    if (this.overflow) return;
    if (this.length + 1 + depth * 2 > this.limit) {
      this.overflow = true;
      this.chunks = [];
      this.pending = "";
    } else {
      this.write("\n" + "  ".repeat(depth));
    }
  }

  finish() {
    if (this.overflow) return "";
    this.chunks.push(this.pending);
    return this.chunks.join("");
  }
}

class JsonSyntax extends Error {
  constructor(message: string, readonly offset: number) {
    super(message);
  }
}

const whitespace = /[\t\n\r ]*/y;
const numberToken = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const stringSpecial = /["\\\u0000-\u001f]/g;
const hexEscape = /^[0-9a-f]{4}$/i;

function skipSpace(source: string, position: number, end: number) {
  whitespace.lastIndex = position;
  whitespace.exec(source);
  return Math.min(whitespace.lastIndex, end);
}

function stringEnd(source: string, start: number, end: number): number {
  stringSpecial.lastIndex = start + 1;
  for (let match = stringSpecial.exec(source); match && match.index < end; match = stringSpecial.exec(source)) {
    if (match[0] === '"') return match.index + 1;
    if (match[0] !== "\\") throw new JsonSyntax("Unescaped control character in string", match.index);
    const escapeAt = match.index + 1;
    const escape = source[escapeAt];
    if (escapeAt >= end || !escape) break;
    if (escape === "u") {
      if (escapeAt + 5 > end || !hexEscape.test(source.slice(escapeAt + 1, escapeAt + 5))) {
        throw new JsonSyntax("Invalid Unicode escape", escapeAt);
      }
      stringSpecial.lastIndex = escapeAt + 5;
    } else if ('"\\/bfnrt'.includes(escape)) {
      stringSpecial.lastIndex = escapeAt + 1;
    } else {
      throw new JsonSyntax("Invalid string escape", escapeAt);
    }
  }
  throw new JsonSyntax("Unterminated string", end);
}

export type JsonPathMatchMode = "text" | "exact";
type JsonPathStep = string | number;
type ValuePath = { path: string; truncated?: boolean; exactDepth?: number };
type KeyOccurrence = { count: number; first?: JsonPathRow };
type Frame = {
  kind: Container;
  count: number;
  location?: ValuePath;
  row?: JsonPathRow;
  seen?: Map<string, KeyOccurrence>;
};
type PathToken = { location: ValuePath; type: JsonValueType; key: string; token: string; start: number };
type PathReader = {
  start: (token: PathToken) => JsonPathRow | undefined;
  finish?: (row: JsonPathRow) => void;
  change?: (row: JsonPathRow) => void;
};

function describePath({ location, type, token, start }: PathToken): JsonPathRow {
  const decoded = type === "string" && token.length <= MAX_PREVIEW ? JSON.parse(token) as string : token;
  const value = decoded.length <= MAX_PREVIEW ? decoded : decoded.slice(0, MAX_PREVIEW - 1) + "…";
  return { path: location.path, type, value, length: token.length, start, end: start + token.length,
    ...(location.truncated ? { pathTruncated: true } : {}) };
}

function childLocation(parent: ValuePath | undefined, step: JsonPathStep, exactPath?: readonly JsonPathStep[]): ValuePath | undefined {
  if (!parent) return undefined;
  const depth = parent.exactDepth ?? 0;
  if (exactPath && exactPath[depth] !== step) return undefined;
  const match = exactPath ? { exactDepth: depth + 1 } : undefined;
  if (parent.truncated) return match ? { ...parent, ...match } : parent;
  const key = typeof step === "string" ? step.slice(0, MAX_PATH_CHARS) : null;
  const part = key === null ? "[" + step + "]"
    : /^[A-Za-z_$][\w$]*$/.test(key) ? "." + key : "[" + JSON.stringify(key) + "]";
  const path = parent.path + part;
  return path.length <= MAX_PATH_CHARS
    ? { path, ...match }
    : { path: path.slice(0, MAX_PATH_CHARS - 1) + "…", truncated: true, ...match };
}

// The workbench path syntax addresses object keys and array indices, including quoted keys.
export function parseExactJsonPath(value: string): JsonPathStep[] | null {
  const path = value.trim();
  if (path[0] !== "$") return null;
  const identifier = /[A-Za-z_$][\w$]*/y;
  const index = /(?:0|[1-9][0-9]*)/y;
  const steps: JsonPathStep[] = [];
  let pos = 1;
  try {
    while (pos < path.length) {
      const separator = path[pos++];
      if (separator === ".") {
        identifier.lastIndex = pos;
        const found = identifier.exec(path);
        if (!found) return null;
        steps.push(found[0]);
        pos = identifier.lastIndex;
        continue;
      }
      if (separator !== "[") return null;
      if (path[pos] === '"') {
        const stop = stringEnd(path, pos, path.length);
        steps.push(JSON.parse(path.slice(pos, stop)) as string);
        pos = stop;
      } else {
        index.lastIndex = pos;
        const found = index.exec(path);
        if (!found || !Number.isSafeInteger(Number(found[0]))) return null;
        steps.push(Number(found[0]));
        pos = index.lastIndex;
      }
      if (path[pos++] !== "]") return null;
    }
  } catch {
    return null;
  }
  return steps;
}

class JsonPathQuery {
  readonly query: string;
  readonly countQuery: boolean;

  constructor(query: string, readonly type: JsonValueType | "", sourceLength: number) {
    this.query = query.trim().toLowerCase();
    const countSubstring = /^(?:\d+\)?|\)|[a-z]*\(\d*\)?)$/.test(this.query);
    const digits = this.query.match(/\d+/)?.[0].length ?? 0;
    this.countQuery = countSubstring && digits <= String(sourceLength).length && (!type || type === "array" || type === "object");
  }

  allows(type: JsonValueType) {
    return !this.type || type === this.type;
  }

  matches({ type, location, key, token }: PathToken) {
    if (!this.allows(type)) return false;
    if (this.contains(location.path) || this.contains(key) || this.contains(type)) return true;
    if (type === "array" || type === "object") return false;
    const value = type === "string" ? (token.includes("\\") ? JSON.parse(token) as string : token.slice(1, -1)) : token;
    return this.contains(value);
  }

  contains(text: string) {
    return !this.query || text.toLowerCase().includes(this.query);
  }
}

class JsonOutput {
  minified = new JsonText();
  pretty = new JsonText(MAX_JSON_PRETTY_CHARS);
  arrayLines?: JsonText;
  rows: JsonPathRow[] = [];
  totalPaths = 0;
  duplicateCount = 0;

  constructor(readonly reader?: PathReader, readonly exactPath?: readonly JsonPathStep[]) {}

  get wantsPath() {
    return Boolean(this.reader) || this.rows.length < MAX_JSON_PATHS;
  }
}

function readDocument(source: string, start: number, end: number, output: JsonOutput, location: ValuePath | undefined, indentOffset: number, expandArray: boolean) {
  let pos = skipSpace(source, start, end);
  const rootStart = pos;
  const stack: Frame[] = [];
  const arrayLines = expandArray && source[pos] === "[" ? new JsonText() : undefined;
  if (arrayLines) output.arrayLines = arrayLines;
  const reader = output.reader;

  const emit = (text: string, rootArrayBoundary = false, arraySeparator = false) => {
    if (reader) return;
    output.minified.write(text);
    output.pretty.write(text);
    if (!rootArrayBoundary) arrayLines?.write(arraySeparator ? "\n" : text);
  };

  const readValue = (location: ValuePath | undefined, key = "") => {
    const tokenStart = pos;
    const char = source[pos];
    let type: JsonValueType;
    if (pos >= end) throw new JsonSyntax("Expected a JSON value", pos);
    if (char === "{" || char === "[") {
      type = char === "{" ? "object" : "array";
      pos += 1;
    } else if (char === '"') {
      type = "string";
      pos = stringEnd(source, pos, end);
    } else if ((char === "t" && source.startsWith("true", pos)) || (char === "f" && source.startsWith("false", pos))) {
      type = "boolean";
      pos += char === "t" ? 4 : 5;
    } else if (char === "n" && source.startsWith("null", pos)) {
      type = "null";
      pos += 4;
    } else {
      numberToken.lastIndex = pos;
      const token = numberToken.exec(source);
      if (!token || numberToken.lastIndex > end) throw new JsonSyntax("Expected a JSON value", pos);
      type = "number";
      pos = numberToken.lastIndex;
    }
    if (pos > end) throw new JsonSyntax("Expected a JSON value", end);
    const token = source.slice(tokenStart, pos);
    emit(token, !!arrayLines && tokenStart === rootStart);
    output.totalPaths += 1;
    const container = type === "object" || type === "array" ? type : null;
    let row: JsonPathRow | undefined;
    if (location && output.wantsPath) {
      const item = { location, type, key, token, start: tokenStart };
      if (reader) row = reader.start(item);
      else {
        row = describePath(item);
        output.rows.push(row);
      }
    }

    if (container) {
      if (stack.length === MAX_JSON_DEPTH) throw new JsonSyntax("JSON exceeds the maximum nesting depth of " + MAX_JSON_DEPTH, tokenStart);
      stack.push({ kind: container, count: 0, location, row });
    }
    return { type, row, start: tokenStart };
  };

  const root = readValue(location);
  while (stack.length) {
    const frame = stack[stack.length - 1];
    pos = skipSpace(source, pos, end);
    const closer = frame.kind === "object" ? "}" : "]";
    if (pos < end && source[pos] === closer) {
      if (!reader && frame.count) output.pretty.indent(stack.length - 1 + indentOffset);
      emit(closer, !!arrayLines && stack.length === 1);
      pos += 1;
      if (frame.row) {
        frame.row.end = pos;
        frame.row.length = pos - frame.row.start;
        frame.row.value = (frame.kind === "object" ? "Object" : "Array") + "(" + frame.count + ")";
        reader?.finish?.(frame.row);
      }
      stack.pop();
      continue;
    }
    if (frame.count) {
      if (pos >= end || source[pos] !== ",") throw new JsonSyntax("Expected a comma or closing bracket", pos);
      emit(",", false, !!arrayLines && stack.length === 1);
      pos = skipSpace(source, pos + 1, end);
    }
    if (!reader) output.pretty.indent(stack.length + indentOffset);
    let occurrence: KeyOccurrence | undefined;
    let child: ValuePath | undefined;
    let memberName = "";
    if (frame.kind === "object") {
      if (pos >= end || source[pos] !== '"') throw new JsonSyntax("Expected an object member name", pos);
      const stop = stringEnd(source, pos, end);
      const spelling = source.slice(pos, stop);
      const key = JSON.parse(spelling) as string;
      memberName = key;
      frame.seen ??= new Map();
      occurrence = frame.seen.get(key);
      if (occurrence) {
        occurrence.count += 1;
        output.duplicateCount += 1;
        if (occurrence.first && occurrence.first.occurrence !== 1) {
          occurrence.first.occurrence = 1;
          reader?.change?.(occurrence.first);
        }
      } else {
        occurrence = { count: 1 };
        frame.seen.set(key, occurrence);
      }
      if (output.wantsPath) child = childLocation(frame.location, key, output.exactPath);
      emit(spelling);
      pos = skipSpace(source, stop, end);
      if (pos >= end || source[pos] !== ":") throw new JsonSyntax("Expected a colon after the member name", pos);
      emit(":");
      if (!reader) output.pretty.write(" ");
      pos = skipSpace(source, pos + 1, end);
    } else if (output.wantsPath) {
      child = childLocation(frame.location, frame.count, output.exactPath);
    }
    frame.count += 1;
    const item = readValue(child, memberName);
    if (occurrence && item.row) {
      if (occurrence.count === 1) occurrence.first = item.row;
      else {
        item.row.occurrence = occurrence.count;
        reader?.change?.(item.row);
      }
    }
  }
  return { start: root.start, end: pos, type: root.type };
}

function errorAt(error: JsonSyntax, source: string) {
  let line = 1;
  let start = 0;
  for (const match of source.slice(0, error.offset).matchAll(/\r\n|[\r\n]/g)) {
    line += 1;
    start = (match.index ?? 0) + match[0].length;
  }
  return error.message + " (line " + line + ", column " + (error.offset - start + 1) + ")";
}

function finish(output: JsonOutput, kind: "JSON" | "JSONL", jsonl?: string, stringValue?: string) {
  const minified = output.minified.finish();
  return {
    kind, minified, normalized: output.pretty.finish(), jsonl: jsonl ?? output.arrayLines?.finish() ?? minified,
    prettyTruncated: output.pretty.overflow, duplicateCount: output.duplicateCount,
    totalPaths: output.totalPaths, paths: output.rows, stringValue
  };
}

function* recordRanges(source: string, start: number) {
  for (const match of source.matchAll(/[^\r\n]+/g)) {
    const from = Math.max(start, match.index ?? 0);
    const to = (match.index ?? 0) + match[0].length;
    if (skipSpace(source, from, to) !== to) yield { from, to };
  }
}

function linesRoot(source: string, start: number): JsonPathRow {
  return { path: "$", type: "array", value: "", length: source.length - start, start, end: source.length, synthetic: true };
}

function readRecord(source: string, from: number, to: number, index: number, output: JsonOutput) {
  const result = readDocument(source, from, to, output, childLocation({ path: "$" }, index, output.exactPath), 1, false);
  const remainder = skipSpace(source, result.end, to);
  if (remainder !== to) throw new JsonSyntax("Expected one JSON value per line", remainder);
}

function readLines(source: string, start: number) {
  const output = new JsonOutput();
  const lines = new JsonText();
  output.minified.write("[");
  output.pretty.write("[");
  output.totalPaths = 1;
  const root = linesRoot(source, start);
  output.rows.push(root);
  let count = 0;
  for (const { from, to } of recordRanges(source, start)) {
    const record = new JsonOutput();
    // Share bounded path storage and exact output counters across records.
    record.rows = output.rows;
    readRecord(source, from, to, count, record);
    if (count++) {
      output.minified.write(",");
      output.pretty.write(",");
      lines.write("\n");
    }
    const minified = record.minified.finish();
    output.minified.write(minified);
    lines.write(minified);
    if (record.pretty.overflow) {
      output.pretty.indent(MAX_JSON_PRETTY_CHARS);
    } else {
      output.pretty.indent(1);
      output.pretty.write(record.pretty.finish());
    }
    output.totalPaths += record.totalPaths;
    output.duplicateCount += record.duplicateCount;
  }
  root.value = "Array(" + count + ")";
  output.minified.write("]");
  output.pretty.write("\n]");
  return finish(output, "JSONL", lines.finish());
}

type JsonDocumentKind = "JSON" | "JSONL";

function readPathSource(source: string, start: number, kind: JsonDocumentKind, reader: PathReader, exactPath?: readonly JsonPathStep[]) {
  const output = new JsonOutput(reader, exactPath);
  if (kind === "JSONL") {
    let count = 0;
    for (const { from, to } of recordRanges(source, start)) readRecord(source, from, to, count++, output);
  } else {
    const root = readDocument(source, start, source.length, output, { path: "$", exactDepth: 0 }, 0, false);
    const trailing = skipSpace(source, root.end, source.length);
    if (trailing !== source.length) throw new JsonSyntax("Unexpected content after the JSON value", trailing);
  }
}

export function visitJsonPaths(source: string, kind: JsonDocumentKind, text: string, type: JsonValueType | "", {
  offset, limit, matchMode = "text",
}: { offset: number; limit: number; matchMode?: JsonPathMatchMode }, visitor: { add: (row: JsonPathRow) => void; change?: (row: JsonPathRow) => void }) {
  const exactPath = matchMode === "exact" && text.trim() ? parseExactJsonPath(text) : undefined;
  if (exactPath === null) throw new RangeError("Invalid exact JSON path");
  const query = new JsonPathQuery(text, type, source.length);
  const start = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  // A container's count is known at its closing bracket. Mark matching
  // offsets first for count queries so every page still uses source order.
  let matchesToken = (item: PathToken) => exactPath
    ? item.location.exactDepth === exactPath.length && query.allows(item.type)
    : query.matches(item);
  if (!exactPath && query.countQuery) {
    const offsets = new Uint8Array(Math.ceil(source.length / 8));
    const mark = (position: number) => { offsets[position >>> 3] |= 1 << (position & 7); };
    readPathSource(source, start, kind, {
      start(item) {
        if (query.matches(item)) mark(item.start);
        else if ((item.type === "array" || item.type === "object") && query.allows(item.type)) return describePath(item);
      },
      finish(row) {
        if (query.contains(row.value)) mark(row.start);
      },
    });
    matchesToken = (item) => Boolean(offsets[item.start >>> 3] & (1 << (item.start & 7)));
  }

  let totalMatches = 0;
  const inWindow = () => {
    const ordinal = totalMatches++;
    return ordinal >= offset && ordinal - offset < limit;
  };
  if (kind === "JSONL" && query.allows("array") && (!exactPath || !exactPath.length)) {
    const root = linesRoot(source, start);
    let count = 0;
    for (const _ of recordRanges(source, start)) count += 1;
    root.value = "Array(" + count + ")";
    if ((exactPath || query.contains(root.path) || query.contains(root.value)) && inWindow()) visitor.add(root);
  }
  readPathSource(source, start, kind, {
    start(item) {
      if (!matchesToken(item) || !inWindow()) return;
      const row = describePath(item);
      visitor.add(row);
      return row;
    },
    finish: visitor.change,
    change: visitor.change,
  }, exactPath);
  return totalMatches;
}

export function searchJsonPaths(source: string, kind: JsonDocumentKind, query: string, type: JsonValueType | "",
  offset = 0, limit = MAX_JSON_PATHS, matchMode: JsonPathMatchMode = "text") {
  const paths: JsonPathRow[] = [];
  const totalMatches = visitJsonPaths(source, kind, query, type, { offset, limit, matchMode }, {
    add: (row) => { paths.push(row); },
  });
  return { paths, totalMatches };
}

export function readLosslessJson(source: string) {
  const start = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  if (skipSpace(source, start, source.length) === source.length) return { error: "" } as const;
  try {
    const output = new JsonOutput();
    const root = readDocument(source, start, source.length, output, { path: "$" }, 0, true);
    const trailing = skipSpace(source, root.end, source.length);
    if (trailing !== source.length) {
      const between = source.slice(root.end, trailing);
      if (/[\r\n]/.test(between) && !/[\r\n]/.test(source.slice(root.start, root.end))) return readLines(source, start);
      throw new JsonSyntax("Unexpected content after the JSON value", trailing);
    }
    const stringValue = root.type === "string" ? JSON.parse(source.slice(root.start, root.end)) as string : undefined;
    return finish(output, "JSON", undefined, stringValue);
  } catch (error) {
    if (error instanceof JsonSyntax) return { error: errorAt(error, source) } as const;
    throw error;
  }
}
