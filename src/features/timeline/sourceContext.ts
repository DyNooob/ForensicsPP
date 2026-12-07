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

import { beforeSurrogatePair } from "../../utils/textEncoding";

const NEIGHBOR_COUNT = 2;
const NEIGHBOR_PREVIEW_CHARS = 400;

export type TimelineSourceLocation = { line: number; column: number; raw: string };
type TextRange = { start: number; end: number };
type NeighborLine = { number: number; text: string; truncated: boolean };
export type TimelineSourceContext = { lineText: string; before: NeighborLine[]; after: NeighborLine[]; keyword?: TextRange };

function originalSearchOffset(text: string, foldedOffset: number) {
  // Lowercasing can expand a character. Locate its original UTF-16 position.
  let start = 0;
  let end = Math.min(text.length, foldedOffset + 1);
  while (start + 1 < end) {
    const middle = Math.floor((start + end) / 2);
    if (text.slice(0, middle).toLowerCase().length <= foldedOffset) start = middle;
    else end = middle;
  }
  return start;
}

export function findTimelineKeyword(text: string, foldedKeyword: string): TextRange | undefined {
  if (!foldedKeyword) return;
  const folded = text.toLowerCase();
  let start = folded.indexOf(foldedKeyword);
  if (start < 0) return;
  let end = start + foldedKeyword.length;
  if (folded.length !== text.length) {
    start = originalSearchOffset(text, start);
    end = originalSearchOffset(text, end - 1) + 1;
  }
  return { start: beforeSurrogatePair(text, start), end: end === beforeSurrogatePair(text, end) ? end : end + 1 };
}

export function readTimelineSourceContext(text: string, location: TimelineSourceLocation, query?: string): TimelineSourceContext | null {
  const { line, column, raw } = location;
  if (!Number.isSafeInteger(line) || line < 1 || !Number.isSafeInteger(column) || column < 1 || !raw) return null;
  const before: NeighborLine[] = [];
  const after: NeighborLine[] = [];
  let lineText: string | null = null;
  let start = 0;
  let number = 0;
  // Use the same line endings as timestamp extraction, including empty lines.
  for (const end of text.matchAll(/\r\n|[\n\r]|$/g)) {
    number++;
    if (number >= line - NEIGHBOR_COUNT) {
      const length = end.index - start;
      if (number === line) {
        const matchStart = start + column - 1;
        if (matchStart + raw.length > end.index || !text.startsWith(raw, matchStart)) return null;
        lineText = text.slice(start, end.index);
      } else {
        const truncated = length > NEIGHBOR_PREVIEW_CHARS;
        const previewEnd = truncated ? beforeSurrogatePair(text, start + NEIGHBOR_PREVIEW_CHARS) : end.index;
        (number < line ? before : after).push({ number, text: text.slice(start, previewEnd), truncated });
      }
      if (number >= line + NEIGHBOR_COUNT) break;
    }
    start = end.index + end[0].length;
  }
  if (lineText === null) return null;
  const keyword = findTimelineKeyword(lineText, query?.trim().toLowerCase() ?? "");
  return { lineText, before, after, ...(keyword && { keyword }) };
}
