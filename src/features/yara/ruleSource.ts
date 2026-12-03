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

import type { YaraRuleDef, YaraStringDef } from "../../models";

type TokenKind = "word" | "pattern" | "number" | "text" | "raw" | "regex" | "punctuation";
type Token = { kind: TokenKind; text: string; start: number; end: number };

// YARA uses a backslash for division, leaving an unescaped forward slash for regex or comment delimiters.
const tokenPattern = /(\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("""[\s\S]*?""")|("(?:\\[\s\S]|[^"\\])*")|(\/(?:\\[\s\S]|[^/\\\r\n])*\/[is]*)|(\$\w*)|([A-Za-z_]\w*)|(-?(?:0x[0-9a-fA-F]+|0o[0-7]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?:[KM]B)?)|([\s\S])/gy;
const tokenKinds: TokenKind[] = ["raw", "text", "regex", "pattern", "word", "number", "punctuation"];

function tokenizeYara(source: string) {
  const tokens: Token[] = [];
  for (const match of source.matchAll(tokenPattern)) {
    if (match[1] !== undefined) continue;
    const index = tokenKinds.findIndex((_, index) => match[index + 2] !== undefined);
    const text = match[0];
    tokens.push({ kind: tokenKinds[index], text, start: match.index, end: match.index + text.length });
  }
  return tokens;
}

function closingBrace(tokens: Token[], start: number, limit = tokens.length) {
  let depth = 0;
  for (let index = start; index < limit; index += 1) {
    if (tokens[index].text === "{") depth += 1;
    else if (tokens[index].text === "}" && --depth === 0) return index;
  }
  return -1;
}

function unquote(token: Token) {
  if (token.kind === "raw") return token.text.slice(3, -3);
  if (token.kind === "text") return token.text.slice(1, -1).replace(/\\"/g, '"');
  return token.text;
}

function readMeta(tokens: Token[], start: number, end: number): YaraRuleDef["meta"] {
  const result: YaraRuleDef["meta"] = [];
  let index = start;
  while (index + 2 < end) {
    const name = tokens[index++];
    const equals = tokens[index++];
    if (name.kind !== "word" || equals.text !== "=") break;
    const sign = tokens[index].text === "-" ? tokens[index++].text : "";
    if (index >= end) break;
    result.push([name.text, sign + unquote(tokens[index++])]);
  }
  return result;
}

function isPatternAssignment(tokens: Token[], index: number) {
  return tokens[index]?.kind === "pattern" && tokens[index + 1]?.text === "=";
}

function readPatterns(source: string, tokens: Token[], start: number, end: number): YaraStringDef[] {
  const patterns: YaraStringDef[] = [];
  let index = start;
  while (index + 2 < end && isPatternAssignment(tokens, index)) {
    const id = tokens[index].text;
    const literal = tokens[index + 2];
    let last = index + 2;
    let definition: Omit<YaraStringDef, "modifiers">;
    if (literal.text === "{") {
      last = closingBrace(tokens, last, end);
      if (last < 0) break;
      definition = { id, kind: "hex", pattern: source.slice(literal.end, tokens[last].start).trim() };
    } else if (literal.kind === "regex") {
      const slash = literal.text.lastIndexOf("/");
      const flags = literal.text.slice(slash + 1);
      definition = {
        id, kind: "regex", pattern: literal.text.slice(1, slash),
        ...(flags ? { regexFlags: flags } : {})
      };
    } else if (literal.kind === "text" || literal.kind === "raw") {
      definition = { id, kind: "text", pattern: unquote(literal) };
    } else {
      break;
    }

    const modifiers: string[] = [];
    index = last + 1;
    while (index < end && !isPatternAssignment(tokens, index)) {
      const name = tokens[index++];
      if (tokens[index]?.text === "(") {
        index += 1;
        while (index < end && tokens[index].text !== ")") index += 1;
        if (index < end) index += 1;
      }
      modifiers.push(source.slice(name.start, tokens[index - 1].end));
    }
    patterns.push({ ...definition, modifiers });
  }
  return patterns;
}

/** Reads display metadata from source already accepted by YARA-X. Rule decisions come from the scanner. */
export function readYaraRuleDefinitions(source: string): YaraRuleDef[] {
  const tokens = tokenizeYara(source);
  const definitions: YaraRuleDef[] = [];
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index].text !== "rule" || tokens[index + 1]?.kind !== "word") continue;
    const name = tokens[index + 1].text;
    let start = index;
    while (start > 0 && (tokens[start - 1].text === "global" || tokens[start - 1].text === "private")) start -= 1;
    const qualifiers = tokens.slice(start, index).map(token => token.text);
    let body = index + 2;
    const tags: string[] = [];
    if (tokens[body]?.text === ":") {
      body += 1;
      while (tokens[body]?.kind === "word") tags.push(tokens[body++].text);
    }
    if (tokens[body]?.text !== "{") continue;
    const close = closingBrace(tokens, body);
    if (close < 0) break;

    let section = "";
    let sectionStart = body + 1;
    let meta: YaraRuleDef["meta"] = [];
    let strings: YaraStringDef[] = [];
    let condition = "";
    for (let cursor = body + 1; cursor < close; cursor += 1) {
      if (tokens[cursor].text === "{") {
        cursor = closingBrace(tokens, cursor, close);
        if (cursor < 0) break;
        continue;
      }
      const label = tokens[cursor].text;
      if (tokens[cursor + 1]?.text !== ":" || !["meta", "strings", "condition"].includes(label)) continue;
      if (section === "meta") meta = readMeta(tokens, sectionStart, cursor);
      if (section === "strings") strings = readPatterns(source, tokens, sectionStart, cursor);
      if (label === "condition") {
        condition = source.slice(tokens[cursor + 1].end, tokens[close].start).trim();
        break;
      }
      section = label;
      sectionStart = cursor + 2;
      cursor += 1;
    }
    definitions.push({
      name, namespace: "default", tags, meta, strings, condition, errors: [],
      ...(qualifiers.includes("private") ? { isPrivate: true } : {}),
      ...(qualifiers.includes("global") ? { isGlobal: true } : {}),
      sourceRange: { start: tokens[start].start, end: tokens[close].end }
    });
    index = close;
  }
  return definitions;
}
