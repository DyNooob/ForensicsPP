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

import type { AnalysisEnvelope } from "./result";

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasStrings<K extends string>(value: unknown, fields: readonly K[]): value is Record<string, unknown> & Record<K, string> {
  return record(value) && fields.every(field => typeof value[field] === "string");
}

function isByteCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function validRows<K extends string>(
  value: unknown, fields: readonly K[],
  validOptional?: (row: Record<string, unknown> & Record<K, string>) => boolean,
) {
  return Array.isArray(value) && value.every(row => hasStrings(row, fields) && (!validOptional || validOptional(row)));
}

function validOptionalFields(
  value: Record<string, unknown>,
  fields: readonly string[],
  isValid: (field: unknown) => boolean,
) {
  return fields.every(field => value[field] === undefined || isValid(value[field]));
}

const isString = (value: unknown): value is string => typeof value === "string";
const isDigest = (value: unknown) => isString(value) && /^[a-f\d]{64}$/i.test(value);
const validDate = (value: unknown) => isString(value) && Number.isFinite(Date.parse(value));

/** Validate the envelope structure used by the workbench. Analyzer-specific data stays opaque. */
export function isAnalysisSnapshot(value: unknown): value is AnalysisEnvelope {
  if (!record(value) || value.schemaVersion !== "1" || !isString(value.id) || !value.id.trim()) return false;
  const { analyzer, run, summary, source, findings, artifacts, indicators, timeline, limitations, coverage } = value;
  if (!hasStrings(analyzer, ["id", "version"]) || !analyzer.id ||
      !record(run) || !validDate(run.startedAt) || !validDate(run.completedAt) ||
      (run.runId !== undefined && (!isString(run.runId) || !run.runId.trim())) ||
      (run.sequence !== undefined && (!isByteCount(run.sequence) || run.sequence === 0)) ||
      (run.parameters !== undefined && !record(run.parameters)) ||
      !record(summary) || !hasStrings(summary, ["title", "text"]) ||
      (summary.metrics !== undefined && !validRows(summary.metrics, ["label", "value"]))) return false;

  if (!validRows(source, ["name", "type"], entry => Boolean(entry.name.trim()) && isByteCount(entry.size) &&
      validOptionalFields(entry, ["id", "lastModified"], isString) &&
      (entry.sha256 === undefined || isDigest(entry.sha256)))) return false;
  if (!validRows(findings, ["level", "title", "detail"], entry =>
      validOptionalFields(entry, ["id", "code", "category"], isString) &&
      (entry.review === undefined || typeof entry.review === "boolean"))) return false;
  if (!validRows(artifacts, ["id", "label", "kind"], entry =>
      validOptionalFields(entry, ["offset", "streamOffset", "size", "depth", "entryNumber"], isByteCount) &&
      validOptionalFields(entry, ["path"], isString))) return false;
  if (!validRows(indicators, ["type", "value"], entry =>
      validOptionalFields(entry, ["source", "normalized", "context"], isString))) return false;
  if (!validRows(timeline, ["iso", "local", "raw", "format", "source", "context"], entry =>
      validDate(entry.iso) && isByteCount(entry.line))) return false;
  if (!validRows(limitations, ["code", "detail"])) return false;

  if (coverage !== undefined) {
    if (!record(coverage) || (coverage.status !== "complete" && coverage.status !== "partial" && coverage.status !== "structural") ||
        !validOptionalFields(coverage, ["bytesProcessed", "totalBytes"], isByteCount)) return false;
    if (isByteCount(coverage.bytesProcessed) && isByteCount(coverage.totalBytes) &&
        coverage.bytesProcessed > coverage.totalBytes) return false;
  }
  return true;
}

function caseSafeValue(value: unknown, depth = 0): unknown {
  if (depth > 10) return "[depth-limit]";
  if (value == null || typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string") return value.length > 200_000 ? `${value.slice(0, 200_000)}…[truncated]` : value;
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
    return { type: value.constructor.name, byteLength: value.byteLength, retained: false };
  }
  if (typeof Blob !== "undefined" && value instanceof Blob) {
    return { type: "Blob", byteLength: value.size, retained: false };
  }
  if (Array.isArray(value)) return value.slice(0, 10_000).map(item => caseSafeValue(item, depth + 1));
  if (typeof value === "object") {
    const output: Record<string, unknown> = Object.create(null);
    let count = 0;
    for (const [key, item] of Object.entries(value)) {
      if (count >= 2_000) { output.__truncated__ = true; break; }
      if (typeof item === "function" || typeof item === "symbol" || typeof item === "undefined") continue;
      output[key] = caseSafeValue(item, depth + 1);
      count += 1;
    }
    return output;
  }
  return String(value);
}

export function serializeAnalysisSnapshot(result: AnalysisEnvelope): AnalysisEnvelope {
  return caseSafeValue(result) as AnalysisEnvelope;
}

export function analysisSummaryForExport(result: AnalysisEnvelope): Omit<AnalysisEnvelope, "data"> {
  const { data: _data, ...summary } = result;
  return caseSafeValue(summary) as Omit<AnalysisEnvelope, "data">;
}
