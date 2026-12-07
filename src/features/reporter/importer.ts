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

import type { CaseEvidenceFile, CaseNote, CaseReportMeta, CaseTimelineEvent, TimelineTimeBasis } from "../../models";
import { isResolvedEvidenceId } from "../../core/evidence/identity";
import type { AnalysisArtifact, AnalysisCoverage, AnalysisFinding, AnalysisIndicator, AnalysisLimitation } from "../analysis/result";
import { assertCaseBundleCounts, MAX_CASE_BUNDLE_BYTES } from "./caseLimits";

const MAX_IMPORTED_EVENTS = 5_000;
const MAX_IMPORTED_FILES = 500;
const SHA256_PATTERN = /^[a-f0-9]{64}$/i;

export type ImportedCaseBundle = {
  notes: CaseNote[];
  meta: CaseReportMeta;
  analysisResults?: unknown[];
};

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function stringValue(value: unknown, fallback = "", max = 5000) {
  return typeof value === "string" ? value.slice(0, max) : fallback;
}

function requiredString(value: unknown, field: string, index: number, max = 5000) {
  const result = stringValue(value).trim();
  if (!result) throw new Error(`Invalid ${field} in report item ${index + 1}.`);
  return result.slice(0, max);
}

const ALLOWED_EVIDENCE_SOURCES = ["upload", "handoff", "carve", "case-import", "case-package", "unknown"] as const;
const ALLOWED_EVIDENCE_VERIFICATION = ["match", "mismatch", "missing", "unverified"] as const;

function normalizeEvidenceFiles(value: unknown): CaseEvidenceFile[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, MAX_IMPORTED_FILES).flatMap((item) => {
    const source = record(item);
    if (!source) return [];
    const name = stringValue(source.name, "", 4096);
    const size = typeof source.size === "number" && Number.isSafeInteger(source.size) && source.size >= 0 ? source.size : null;
    if (!name.trim() || size == null) return [];
    const sha256 = stringValue(source.sha256).trim();
    const id = stringValue(source.id).trim();
    const sourceKind = stringValue(source.source).trim();
    const verification = stringValue(source.verification).trim();
    const lineage = record(source.lineage);
    const originEvidenceId = lineage ? stringValue(lineage.originEvidenceId).trim() : "";
    return [{
      name,
      size,
      type: stringValue(source.type, "application/octet-stream", 300),
      ...(stringValue(source.lastModified).trim() ? { lastModified: stringValue(source.lastModified).trim().slice(0, 80) } : {}),
      ...(SHA256_PATTERN.test(sha256) ? { sha256: sha256.toLowerCase() } : {}),
      ...(id ? { id: id.slice(0, 200) } : {}),
      ...(ALLOWED_EVIDENCE_SOURCES.includes(sourceKind as (typeof ALLOWED_EVIDENCE_SOURCES)[number])
        ? { source: sourceKind as CaseEvidenceFile["source"] }
        : {}),
      ...(ALLOWED_EVIDENCE_VERIFICATION.includes(verification as (typeof ALLOWED_EVIDENCE_VERIFICATION)[number])
        ? { verification: verification as CaseEvidenceFile["verification"] }
        : {}),
      ...(originEvidenceId
        ? {
          lineage: {
            originEvidenceId: originEvidenceId.slice(0, 200),
            ...(lineage && stringValue(lineage.originRunId).trim() ? { originRunId: stringValue(lineage.originRunId).trim().slice(0, 200) } : {}),
            ...(lineage && stringValue(lineage.originResultId).trim() ? { originResultId: stringValue(lineage.originResultId).trim().slice(0, 200) } : {}),
            ...(lineage && stringValue(lineage.originArtifactId).trim() ? { originArtifactId: stringValue(lineage.originArtifactId).trim().slice(0, 200) } : {})
          }
        }
        : {})
    }];
  });
}

function normalizeTimeBasis(value: unknown): TimelineTimeBasis | undefined {
  const basis = record(value);
  if (!basis) return;
  const { kind, zone, offsetMinutes, alternatives, assumedYear } = basis;
  if (kind === "inferred" && typeof alternatives === "number" && Number.isSafeInteger(alternatives) && alternatives >= 2) {
    return { kind, alternatives };
  }
  if ((kind === "explicit" || kind === "assumed" || kind === "date-only") && typeof zone === "string"
    && /^[a-z\d+_:/-]{1,100}$/i.test(zone) && typeof offsetMinutes === "number"
    && Number.isInteger(offsetMinutes) && Math.abs(offsetMinutes) < 1_440) {
    if (kind === "assumed" && typeof assumedYear === "number" && Number.isInteger(assumedYear) && assumedYear > 0 && assumedYear <= 9999) {
      return { kind, zone, offsetMinutes, assumedYear };
    }
    return { kind, zone, offsetMinutes };
  }
}

function normalizeTimelineEvents(value: unknown): CaseTimelineEvent[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, MAX_IMPORTED_EVENTS).flatMap((item) => {
    const source = record(item);
    if (!source) return [];
    const iso = stringValue(source.iso).trim();
    if (!iso || Number.isNaN(Date.parse(iso))) return [];
    const line = typeof source.line === "number" && Number.isFinite(source.line) ? Math.max(0, Math.floor(source.line)) : 0;
    const column = typeof source.column === "number" && Number.isSafeInteger(source.column) && source.column > 0
      ? source.column : undefined;
    const sourceId = typeof source.sourceId === "string" && isResolvedEvidenceId(source.sourceId) ? source.sourceId : undefined;
    const epochMs = typeof source.epochMs === "number" && Number.isFinite(source.epochMs) ? source.epochMs : undefined;
    const timeBasis = normalizeTimeBasis(source.timeBasis);
    const excerpt = record(source.matchingContext);
    const matchingContext = excerpt && typeof excerpt.text === "string" && excerpt.text.length > 0
      && typeof excerpt.column === "number" && Number.isSafeInteger(excerpt.column) && excerpt.column > 0
      ? { text: excerpt.text.slice(0, 4000), column: excerpt.column } : undefined;
    return [{
      iso: iso.slice(0, 100),
      local: stringValue(source.local, iso, 100),
      raw: stringValue(source.raw, iso, 500),
      format: stringValue(source.format, "Unknown", 100),
      line,
      ...(column == null ? {} : { column }),
      source: stringValue(source.source, "Imported report", 1000),
      ...(sourceId ? { sourceId } : {}),
      context: stringValue(source.context, iso, 4000),
      ...(source.contextTruncated === true || (typeof source.context === "string" && source.context.length > 4000)
        ? { contextTruncated: true } : {}),
      ...(matchingContext ? { matchingContext } : {}),
      ...(timeBasis ? { timeBasis } : {}),
      ...(epochMs == null ? {} : { epochMs })
    }];
  });
}

function normalizeMeta(value: unknown): CaseReportMeta {
  const source = record(value);
  return {
    caseName: stringValue(source?.caseName).trim(),
    examiner: stringValue(source?.examiner).trim(),
    organization: stringValue(source?.organization).trim(),
    evidenceId: stringValue(source?.evidenceId).trim(),
    timezone: stringValue(source?.timezone).trim(),
    classification: stringValue(source?.classification).trim(),
    remarks: stringValue(source?.remarks, "", 20_000)
  };
}

function normalizeCoverage(value: unknown): AnalysisCoverage | undefined {
  const source = record(value);
  if (!source || (source.status !== "complete" && source.status !== "partial" && source.status !== "structural")) return;
  const bytesProcessed = typeof source.bytesProcessed === "number" && Number.isSafeInteger(source.bytesProcessed) && source.bytesProcessed >= 0
    ? source.bytesProcessed : undefined;
  const totalBytes = typeof source.totalBytes === "number" && Number.isSafeInteger(source.totalBytes) && source.totalBytes >= (bytesProcessed ?? 0)
    ? source.totalBytes : undefined;
  return { status: source.status, ...(bytesProcessed == null ? {} : { bytesProcessed }), ...(totalBytes == null ? {} : { totalBytes }) };
}

function withRequiredStrings<T>(value: unknown, keys: readonly string[]) {
  if (!Array.isArray(value)) return undefined;
  const valid = value.filter((entry) => {
    const source = record(entry);
    return source && keys.every((key) => typeof source[key] === "string");
  }) as T[];
  return valid.length ? valid : undefined;
}

function normalizeIndicators(value: unknown) {
  return withRequiredStrings<AnalysisIndicator>(value, ["type", "value"])?.map(({ type, value, normalized, source, context }) => ({
    type, value,
    ...(typeof normalized === "string" ? { normalized } : {}),
    ...(typeof source === "string" ? { source } : {}),
    ...(typeof context === "string" ? { context } : {}),
  }));
}

function normalizeNote(value: unknown, index: number, restoreLocal = false): CaseNote {
  const source = record(value);
  if (!source) throw new Error(`Invalid report item ${index + 1}.`);
  const content = typeof source.content === "string" && (source.content.trim() || typeof source.markdown !== "string")
    ? source.content : source.markdown;
  if (typeof content !== "string") throw new Error(`Report item ${index + 1} has no content.`);
  const createdAt = requiredString(source.createdAt, "created_at", index, 100);
  if (Number.isNaN(Date.parse(createdAt))) throw new Error(`Invalid created_at in report item ${index + 1}.`);
  const id = requiredString(source.id, "id", index, 200);
  const tool = requiredString(source.tool, "tool", index, 300);
  const title = typeof source.title === "string" ? source.title.slice(0, 500)
    : restoreLocal ? tool : requiredString(source.title, "title", index, 500);
  const markdown = typeof source.markdown === "string" ? source.markdown : content;
  const summary = typeof source.summary === "string" ? source.summary.slice(0, 420)
    : content.replace(/\s+/g, " ").slice(0, 420);
  const evidenceFiles = normalizeEvidenceFiles(source.evidenceFiles);
  const timelineEvents = normalizeTimelineEvents(source.timelineEvents);
  const coverage = normalizeCoverage(source.coverage);
  const limitations = withRequiredStrings<AnalysisLimitation>(source.limitations, ["code", "detail"]);
  const findings = withRequiredStrings<AnalysisFinding>(source.findings, ["title", "detail", "level"]);
  const indicators = normalizeIndicators(source.indicators);
  const artifacts = withRequiredStrings<AnalysisArtifact>(source.artifacts, ["id", "label", "kind"]);
  return {
    id,
    tool,
    title,
    content,
    ...(summary ? { summary } : {}),
    ...(markdown ? { markdown } : {}),
    ...(stringValue(source.description).trim() ? { description: stringValue(source.description).trim().slice(0, 2000) } : {}),
    ...(stringValue(source.route).trim() ? { route: stringValue(source.route).trim().slice(0, 300) } : {}),
    ...(stringValue(source.sourceUrl).trim() ? { sourceUrl: stringValue(source.sourceUrl).trim().slice(0, 2000) } : {}),
    ...(SHA256_PATTERN.test(stringValue(source.contentSha256).trim()) ? { contentSha256: stringValue(source.contentSha256).trim().toLowerCase() } : {}),
    ...(evidenceFiles.length ? { evidenceFiles } : {}),
    ...(timelineEvents.length ? { timelineEvents } : {}),
    ...(coverage ? { coverage } : {}),
    ...(limitations ? { limitations } : {}),
    ...(findings ? { findings } : {}),
    ...(indicators ? { indicators } : {}),
    ...(artifacts ? { artifacts } : {}),
    ...(typeof source.analysisRunId === "string" ? { analysisRunId: source.analysisRunId } : {}),
    ...(typeof source.analysisResultId === "string" ? { analysisResultId: source.analysisResultId } : {}),
    createdAt
  };
}

function uniqueNote(note: CaseNote, usedIds: Set<string>) {
  let { id } = note;
  let suffix = 2;
  while (usedIds.has(id)) id = `${note.id}-${suffix++}`;
  usedIds.add(id);
  return id === note.id ? note : { ...note, id };
}

const recoveredNotes = new WeakMap<object, CaseNote>();

/** Recover usable notes independently of a damaged record in an older local workspace. */
export function recoverStoredCaseNotes(value: readonly unknown[]) {
  const usedIds = new Set<string>();
  const notes: CaseNote[] = [];
  const unreadable: unknown[] = [];
  for (const [index, item] of value.entries()) {
    const source = record(item);
    if (!source) {
      unreadable.push(item);
      continue;
    }
    try {
      const normalized = recoveredNotes.get(source) ?? normalizeNote(source, index, true);
      recoveredNotes.set(source, normalized);
      recoveredNotes.set(normalized, normalized);
      const note = uniqueNote(normalized, usedIds);
      recoveredNotes.set(note, note);
      notes.push(note);
    } catch {
      unreadable.push(item);
    }
  }
  return { notes, unreadable };
}

export function normalizeCaseBundle(value: unknown): ImportedCaseBundle {
  const source = record(value);
  if (!source || !Array.isArray(source.notes)) throw new Error("This file is not a Forensics++ report Bundle JSON.");
  const analysisResults = Array.isArray(source.analysisResults) ? source.analysisResults : undefined;
  assertCaseBundleCounts(source.notes.length, analysisResults?.length ?? 0);
  const usedIds = new Set<string>();
  return {
    notes: source.notes.map((item, index) => uniqueNote(normalizeNote(item, index), usedIds)),
    meta: normalizeMeta(source.meta),
    ...(analysisResults ? { analysisResults } : {})
  };
}

export async function readCaseBundleFile(file: File) {
  if (file.size > MAX_CASE_BUNDLE_BYTES) throw new Error("The report Bundle JSON exceeds the 32 MiB limit.");
  const raw = await file.text();
  try {
    return normalizeCaseBundle(JSON.parse(raw));
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error("The selected file is not valid JSON.");
    throw error;
  }
}
