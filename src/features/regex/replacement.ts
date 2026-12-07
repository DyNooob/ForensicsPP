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

export class ReplacementOutput {
  private length = 0;
  private pending = "";
  private parts: string[] = [];
  limited = false;

  constructor(private readonly limit: number) {}

  get remaining() {
    return this.limit - this.length;
  }

  write(text: string, start = 0, end = text.length) {
    if (this.limited) return;
    const length = end - start;
    if (this.length + length > this.limit) {
      this.limited = true;
      this.pending = "";
      this.parts = [];
      return;
    }
    this.length += length;
    this.pending += start === 0 && end === text.length ? text : text.slice(start, end);
    if (this.pending.length >= 8192) {
      this.parts.push(this.pending);
      this.pending = "";
    }
  }

  finish() {
    return this.limited ? "" : this.parts.join("") + this.pending;
  }
}

type Segment =
  | { type: "literal" | "named"; text: string }
  | { type: "number"; group: number }
  | { type: "match" | "before" | "after" };

function* replacementSegments(template: string, captures: number, named: boolean): Generator<Segment> {
  const tokens = /\$([$&`']|[0-9]{1,2}|<)/g;
  let from = 0;
  let mayHaveGroupEnd = named;
  for (let token = tokens.exec(template); token; token = tokens.exec(template)) {
    const offset = token.index;
    if (offset > from) yield { type: "literal", text: template.slice(from, offset) };
    const item = token[1];
    if (item === "<") {
      const groupEnd = mayHaveGroupEnd ? template.indexOf(">", tokens.lastIndex) : -1;
      if (groupEnd < 0) {
        mayHaveGroupEnd = false;
        yield { type: "literal", text: "$<" };
      } else {
        yield { type: "named", text: template.slice(tokens.lastIndex, groupEnd) };
        tokens.lastIndex = groupEnd + 1;
      }
    } else if (item === "$") yield { type: "literal", text: "$" };
    else if (item === "&") yield { type: "match" };
    else if (item === "`") yield { type: "before" };
    else if (item === "'") yield { type: "after" };
    else {
      const number = Number(item);
      const first = Number(item[0]);
      if (number > 0 && number <= captures) yield { type: "number", group: number };
      else if (item.length === 2 && first > 0 && first <= captures) {
        yield { type: "number", group: first };
        yield { type: "literal", text: item[1] };
      } else yield { type: "literal", text: token[0] };
    }
    from = tokens.lastIndex;
  }
  if (from < template.length) yield { type: "literal", text: template.slice(from) };
}

export function prepareReplacement(template: string, captures: number, named: boolean): () => Iterable<Segment> {
  const read = () => replacementSegments(template, captures, named);
  if (template.length > 65_536) return read;
  const parts = [...read()];
  return () => parts;
}

export function appendReplacement(output: ReplacementOutput, parts: Iterable<Segment>, match: RegExpExecArray, source: string) {
  for (const part of parts) {
    if (output.limited) break;
    switch (part.type) {
      case "literal": output.write(part.text); break;
      case "match": output.write(match[0]); break;
      case "before": output.write(source, 0, match.index); break;
      case "after": output.write(source, match.index + match[0].length); break;
      case "named": output.write(match.groups?.[part.text] ?? ""); break;
      case "number": output.write(match[part.group] ?? ""); break;
    }
  }
}
