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

export type CharacterKind = "zeroWidth" | "bidi" | "spaces" | "controls" | "formatting";
export type CharacterOccurrence = { code: string; name?: string; kind: CharacterKind; offset: number; textareaOffset: number; line: number; column: number; units: number };
type Cursor = { offset: number; textareaOffset: number; line: number; column: number };
type Counts = Record<CharacterKind, number>;
type Checkpoint = Cursor & { total: number; counts: Counts };
const BLOCK_UNITS = 2048;

const characterNames: Partial<Record<string, string>> = {
  "\u00a0": "NBSP",
  "\u00ad": "SHY",
  "\u034f": "CGJ",
  "\u061c": "ALM",
  "\u200b": "ZWSP",
  "\u200c": "ZWNJ",
  "\u200d": "ZWJ",
  "\u200e": "LRM",
  "\u200f": "RLM",
  "\u202a": "LRE",
  "\u202b": "RLE",
  "\u202c": "PDF",
  "\u202d": "LRO",
  "\u202e": "RLO",
  "\u202f": "NNBSP",
  "\u2060": "WJ",
  "\u2066": "LRI",
  "\u2067": "RLI",
  "\u2068": "FSI",
  "\u2069": "PDI",
  "\u3000": "IDEOGRAPHIC SPACE",
  "\ufeff": "BOM / ZWNBSP",
  "\ufffd": "REPLACEMENT CHARACTER",
};

function characterKind(character: string): CharacterKind | undefined {
  if ((character >= " " && character <= "~") || character === "\t" || character === "\r" || character === "\n") return;
  if (/\p{Bidi_Control}/u.test(character)) return "bidi";
  if (/[\u200b-\u200d\u2060\ufeff]/u.test(character)) return "zeroWidth";
  if (/\p{White_Space}/u.test(character)) return "spaces";
  if (/[\p{Cc}\p{Cs}\ufffd]/u.test(character)) return "controls";
  if (/[\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(character)) return "formatting";
}

function codePointLabel(character: string) {
  return "U+" + character.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0");
}

export function markCodecCharacters(input: string) {
  return input.replace(/[^\x20-\x7e]/gu, (character) => characterKind(character) ? `[${codePointLabel(character)}]` : character);
}

function advance(cursor: Cursor, input: string, character: string) {
  // Native textarea values collapse CRLF into one UTF-16 code unit.
  const pairedLF = character === "\n" && input[cursor.offset - 1] === "\r";
  if (character === "\r" || character === "\n" || character === "\u2028" || character === "\u2029") {
    if (!pairedLF) cursor.line++;
    cursor.column = 1;
  } else {
    cursor.column++;
  }
  cursor.offset += character.length;
  if (!pairedLF) cursor.textareaOffset += character.length;
}

export function inspectCodecText(input: string) {
  const counts: Counts = { zeroWidth: 0, bidi: 0, spaces: 0, controls: 0, formatting: 0 };
  const checkpoints: Checkpoint[] = [];
  const cursor: Cursor = { offset: 0, textareaOffset: 0, line: 1, column: 1 };
  const frequencies = new Map<string, number>();
  let points = 0;
  let total = 0;
  let nextBlock = 0;
  for (const character of input) {
    if (cursor.offset >= nextBlock) {
      checkpoints.push({ ...cursor, total, counts: { ...counts } });
      nextBlock = cursor.offset + BLOCK_UNITS;
    }
    const kind = characterKind(character);
    if (kind) {
      counts[kind]++;
      total++;
    } else if (character !== "\r" && character !== "\n" && character !== "\t" && character !== " ") {
      frequencies.set(character, (frequencies.get(character) ?? 0) + 1);
    }
    points++;
    advance(cursor, input, character);
  }
  const frequency = [...frequencies].sort((left, right) => right[1] - left[1]).slice(0, 24)
    .map(([character, count]) => ({ character, count, code: codePointLabel(character) }));
  return { counts, checkpoints, points, lines: cursor.line, total, frequency, bytes: new TextEncoder().encode(input).byteLength };
}

export type CodecTextInspection = ReturnType<typeof inspectCodecText>;

/** Find the page by occurrence number, then decode only blocks containing visible rows. */
export function readCharacterLocations(input: string, result: CodecTextInspection, first: number, limit: number, filter?: CharacterKind) {
  const rows: CharacterOccurrence[] = [];
  const total = filter ? result.counts[filter] : result.total;
  const { checkpoints } = result;
  if (!Number.isSafeInteger(first) || first < 0 || !Number.isSafeInteger(limit) || limit <= 0) return rows;
  let target = first;
  while (target < total && rows.length < limit) {
    let low = 0;
    let high = checkpoints.length;
    while (low + 1 < high) {
      const mid = Math.floor((low + high) / 2);
      const before = filter ? checkpoints[mid].counts[filter] : checkpoints[mid].total;
      if (before <= target) low = mid;
      else high = mid;
    }
    const targetAtStart = target;
    const block = checkpoints[low];
    const end = checkpoints[low + 1]?.offset ?? input.length;
    const cursor: Cursor = { offset: block.offset, line: block.line, column: block.column, textareaOffset: block.textareaOffset };
    let ordinal = filter ? block.counts[filter] : block.total;
    for (const character of input.slice(block.offset, end)) {
      const kind = characterKind(character);
      if (kind && (!filter || filter === kind)) {
        if (ordinal === target) {
          rows.push({ ...cursor, code: codePointLabel(character), units: character.length, name: characterNames[character], kind });
          target++;
          if (rows.length === limit) break;
        }
        ordinal++;
      }
      advance(cursor, input, character);
    }
    // A caller replacing the source must discard its index.
    if (target === targetAtStart) break;
  }
  return rows;
}
