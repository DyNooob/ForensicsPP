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

import type { ExtractedStringRow, IocRecord, TimelineEvent } from "../../models";
import { analyzeIocs } from "../ioc/analyzer";
import { parseTimestampCandidates } from "../timestamp/analyzer";
import { scanBinaryStringRows } from "./analyzer";

const MAX_RETAINED_CHARACTERS = 4 * 1024 * 1024;
const MAX_EVIDENCE_CHARACTERS = 256 * 1024;
const MAX_EVIDENCE_ROWS = 1000;

type StringLocation = { stringId: string; offset: number; encoding: ExtractedStringRow["encoding"] };
type BinaryIoc = IocRecord & { sourceStrings?: StringLocation[] };
type BinaryTimestamp = TimelineEvent & { byteOffset?: number; sourceString?: StringLocation };

export type BinaryStringsData = {
  items: ExtractedStringRow[];
  iocs: BinaryIoc[];
  timeline: BinaryTimestamp[];
};

export type BinaryStringsCoverage = {
  bytesScanned: number;
  minimumLength: number;
  stringsFound: number;
  stringsRetained: number;
  retainedCharacters: number;
  evidenceStringsInspected: number;
  evidenceCharactersInspected: number;
  iocsFound: number;
  timelineTruncated: boolean;
};

export type BinaryStringsResult = BinaryStringsData & { coverage: BinaryStringsCoverage };

function origin(item: ExtractedStringRow): StringLocation {
  return { stringId: item.id, offset: item.offset, encoding: item.encoding };
}

export function analyzeBinaryStrings(bytes: Uint8Array, minLength: number, source: string): BinaryStringsResult {
  const minimumLength = Number.isSafeInteger(minLength) && minLength >= 3 && minLength <= 128 ? minLength : 5;
  const { items, stringsFound, retainedCharacters } = scanBinaryStringRows(bytes, minimumLength, MAX_RETAINED_CHARACTERS);
  const evidenceRows: ExtractedStringRow[] = [];
  let evidenceCharactersInspected = 0;
  for (const item of items) {
    if (evidenceCharactersInspected + item.length > MAX_EVIDENCE_CHARACTERS) break;
    evidenceRows.push(item);
    evidenceCharactersInspected += item.length;
  }

  // Printable runs contain no newlines. Each parser line maps to a byte span in the original source.
  const text = evidenceRows.map(item => item.value).join("\n");
  const indicatorRecords = text ? analyzeIocs(text, source).records : [];
  const timestamps = text ? parseTimestampCandidates(text, source, MAX_EVIDENCE_ROWS + 1) : [];
  const iocs: BinaryIoc[] = indicatorRecords.slice(0, MAX_EVIDENCE_ROWS).map(record => ({
    ...record,
    context: record.context.slice(0, 512),
    contexts: record.contexts.map(value => value.slice(0, 512)),
    sourceStrings: record.lines.map(line => origin(evidenceRows[line - 1]))
  }));
  const timeline: BinaryTimestamp[] = timestamps.slice(0, MAX_EVIDENCE_ROWS).map(event => {
    const item = evidenceRows[event.line - 1];
    const characterOffset = item.value.indexOf(event.raw);
    return {
      ...event,
      context: event.context.slice(0, 512),
      sourceString: origin(item),
      ...(characterOffset < 0 ? {} : { byteOffset: item.offset + characterOffset * (item.encoding === "UTF-16LE" ? 2 : 1) })
    };
  });
  return {
    items,
    iocs,
    timeline,
    coverage: {
      bytesScanned: bytes.length,
      minimumLength,
      stringsFound,
      stringsRetained: items.length,
      retainedCharacters,
      evidenceStringsInspected: evidenceRows.length,
      evidenceCharactersInspected,
      iocsFound: indicatorRecords.length,
      timelineTruncated: timestamps.length > MAX_EVIDENCE_ROWS
    }
  };
}
