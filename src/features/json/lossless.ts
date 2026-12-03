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
export type JsonValueType = Container | "string" | "number" | "boolean" | "null";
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

type ValuePath = { path: string; truncated?: boolean };
type KeyOccurrence = { count: number; first?: JsonPathRow };
type Frame = {
  kind: Container;
  count: number;
  location?: ValuePath;
  row?: JsonPathRow;
  seen?: Map<string, KeyOccurrence>;
};

function childLocation(parent: ValuePath | undefined, part: string): ValuePath | undefined {
  if (!parent || parent.truncated) return parent;
  return parent.path.length + part.length <= MAX_PATH_CHARS
    ? { path: parent.path + part }
    : { path: (parent.path + part.slice(0, MAX_PATH_CHARS)).slice(0, MAX_PATH_CHARS - 1) + "…", truncated: true };
}

function objectChildLocation(parent: ValuePath | undefined, key: string) {
  if (!parent || parent.truncated) return parent;
  const abbreviated = key.length > MAX_PATH_CHARS ? key.slice(0, MAX_PATH_CHARS) : key;
  const part = /^[A-Za-z_$][\w$]*$/.test(abbreviated) ? "." + abbreviated : "[" + JSON.stringify(abbreviated) + "]";
  return childLocation(parent, part);
}

class JsonOutput {
  minified = new JsonText();
  pretty = new JsonText(MAX_JSON_PRETTY_CHARS);
  arrayLines?: JsonText;
  rows: JsonPathRow[] = [];
  totalPaths = 0;
  duplicateCount = 0;
}

function readDocument(source: string, start: number, end: number, output: JsonOutput, location: ValuePath, indentOffset: number, expandArray: boolean) {
  let pos = skipSpace(source, start, end);
  const rootStart = pos;
  const stack: Frame[] = [];
  const arrayLines = expandArray && source[pos] === "[" ? new JsonText() : undefined;
  if (arrayLines) output.arrayLines = arrayLines;

  const emit = (text: string, rootArrayBoundary = false, arraySeparator = false) => {
    output.minified.write(text);
    output.pretty.write(text);
    if (!rootArrayBoundary) arrayLines?.write(arraySeparator ? "\n" : text);
  };

  const readValue = (location: ValuePath | undefined) => {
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
    let row: JsonPathRow | undefined;
    if (location && output.rows.length < MAX_JSON_PATHS) {
      // Decode only small previews. The original offsets provide the full value on demand.
      const decoded = type === "string" && token.length <= MAX_PREVIEW ? JSON.parse(token) as string : token;
      const value = decoded.length <= MAX_PREVIEW ? decoded : decoded.slice(0, MAX_PREVIEW - 1) + "…";
      row = { path: location.path, type, value, length: token.length, start: tokenStart, end: pos,
        ...(location.truncated ? { pathTruncated: true } : {}) };
      output.rows.push(row);
    }

    if (type === "object" || type === "array") {
      if (stack.length === MAX_JSON_DEPTH) throw new JsonSyntax("JSON exceeds the maximum nesting depth of " + MAX_JSON_DEPTH, tokenStart);
      stack.push({ kind: type, count: 0, location, row });
    }
    return { type, row, start: tokenStart };
  };

  const root = readValue(location);
  while (stack.length) {
    const frame = stack[stack.length - 1];
    pos = skipSpace(source, pos, end);
    const closer = frame.kind === "object" ? "}" : "]";
    if (pos < end && source[pos] === closer) {
      if (frame.count) output.pretty.indent(stack.length - 1 + indentOffset);
      emit(closer, !!arrayLines && stack.length === 1);
      pos += 1;
      if (frame.row) {
        frame.row.end = pos;
        frame.row.length = pos - frame.row.start;
        frame.row.value = (frame.kind === "object" ? "Object" : "Array") + "(" + frame.count + ")";
      }
      stack.pop();
      continue;
    }
    if (frame.count) {
      if (pos >= end || source[pos] !== ",") throw new JsonSyntax("Expected a comma or closing bracket", pos);
      emit(",", false, !!arrayLines && stack.length === 1);
      pos = skipSpace(source, pos + 1, end);
    }
    output.pretty.indent(stack.length + indentOffset);
    let occurrence: KeyOccurrence | undefined;
    let child: ValuePath | undefined;
    if (frame.kind === "object") {
      if (pos >= end || source[pos] !== '"') throw new JsonSyntax("Expected an object member name", pos);
      const stop = stringEnd(source, pos, end);
      const spelling = source.slice(pos, stop);
      const key = JSON.parse(spelling) as string;
      frame.seen ??= new Map();
      occurrence = frame.seen.get(key);
      if (occurrence) {
        occurrence.count += 1;
        output.duplicateCount += 1;
        if (occurrence.first) occurrence.first.occurrence = 1;
      } else {
        occurrence = { count: 1 };
        frame.seen.set(key, occurrence);
      }
      if (output.rows.length < MAX_JSON_PATHS) child = objectChildLocation(frame.location, key);
      emit(spelling);
      pos = skipSpace(source, stop, end);
      if (pos >= end || source[pos] !== ":") throw new JsonSyntax("Expected a colon after the member name", pos);
      emit(":");
      output.pretty.write(" ");
      pos = skipSpace(source, pos + 1, end);
    } else if (output.rows.length < MAX_JSON_PATHS) {
      child = childLocation(frame.location, "[" + frame.count + "]");
    }
    frame.count += 1;
    const item = readValue(child);
    if (occurrence && item.row) {
      if (occurrence.count === 1) occurrence.first = item.row;
      else item.row.occurrence = occurrence.count;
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

function readLines(source: string, start: number) {
  const output = new JsonOutput();
  const lines = new JsonText();
  output.minified.write("[");
  output.pretty.write("[");
  output.totalPaths = 1;
  const root: JsonPathRow = { path: "$", type: "array", value: "", length: source.length - start, start, end: source.length, synthetic: true };
  output.rows.push(root);
  let count = 0;
  for (const match of source.matchAll(/[^\r\n]+/g)) {
    const from = Math.max(start, match.index ?? 0);
    const to = (match.index ?? 0) + match[0].length;
    if (skipSpace(source, from, to) === to) continue;
    const record = new JsonOutput();
    // Share bounded path storage and exact output counters across records.
    record.rows = output.rows;
    const result = readDocument(source, from, to, record, { path: "$[" + count + "]" }, 1, false);
    const remainder = skipSpace(source, result.end, to);
    if (remainder !== to) throw new JsonSyntax("Expected one JSON value per line", remainder);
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
