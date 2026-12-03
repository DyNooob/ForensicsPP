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

import type { CaseEvidenceFile, FileAnalysis } from "../../models";

export const MAX_BINARY_BYTES = 128 * 1024 * 1024;
export const MAX_PERSISTED_BINARY_BYTES = 8 * 1024 * 1024;

export type BinaryWorkspace = {
  analysis: FileAnalysis;
  bytes: Uint8Array;
  fileName: string;
  offsetInput: string;
  viewLength: number;
  source?: CaseEvidenceFile;
};

const record = (value: unknown): value is Record<string, unknown> =>
  Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype);
const string = (value: unknown): value is string => typeof value === "string";
const count = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const optionalString = (value: unknown) => value === undefined || string(value);
const list = (value: unknown, check: (item: unknown) => boolean) => Array.isArray(value) && value.every(check);
const rows = (value: unknown) => list(value, row => Array.isArray(row) && row.length === 2 && row.every(string));

function isSource(value: unknown, size: number) {
  if (!record(value) || value.size !== size || !string(value.name) || !string(value.type)) return false;
  if (![value.id, value.sha256, value.lastModified].every(optionalString)) return false;
  if (value.source !== undefined && !["upload", "handoff", "carve", "case-import", "case-package", "unknown"].some(source => source === value.source)) return false;
  if (value.verification !== undefined && !["match", "mismatch", "missing", "unverified"].some(status => status === value.verification)) return false;
  const lineage = value.lineage;
  return lineage === undefined || (record(lineage) && string(lineage.originEvidenceId) &&
    [lineage.originRunId, lineage.originResultId, lineage.originArtifactId].every(optionalString));
}

function isEmbeddedItem(value: unknown) {
  return record(value) && count(value.offset) && count(value.size) &&
    [value.label, value.sha256, value.extension, value.mime, value.preview].every(string) &&
    [value.origin, value.virtualPath, value.detail, value.repairNote, value.extent, value.confidence, value.objectKey, value.parentKey].every(optionalString) &&
    (value.sourceOffset === null || value.sourceOffset === undefined || count(value.sourceOffset)) &&
    list(value.risk, string) && value.bytes instanceof Uint8Array && value.bytes.byteLength === 0;
}

function isFinding(value: unknown) {
  return record(value) && [value.level, value.title, value.detail].every(string);
}

function isStringsSummary(value: unknown) {
  return record(value) && rows(value.rows) && rows(value.typeRows) &&
    string(value.asciiText) && string(value.utf16Text) && list(value.findings, isFinding) &&
    list(value.items, item => record(item) && count(item.offset) &&
      [item.value, item.encoding, item.detectedType].every(string)) &&
    list(value.iocs, item => record(item) && [item.id, item.type, item.value, item.normalized, item.context].every(string)) &&
    Array.isArray(value.timeline);
}

export function isBinaryWorkspace(value: unknown): value is BinaryWorkspace {
  if (!record(value) || !record(value.analysis) || !(value.bytes instanceof Uint8Array)) return false;
  const { analysis, bytes, source } = value;
  if (!count(analysis.size) || analysis.size > MAX_BINARY_BYTES ||
      (bytes.byteLength !== 0 && (bytes.byteLength > MAX_PERSISTED_BINARY_BYTES || bytes.byteLength !== analysis.size))) return false;
  return string(value.fileName) && string(value.offsetInput) &&
    typeof value.viewLength === "number" && Number.isFinite(value.viewLength) && value.viewLength >= 16 && value.viewLength <= 4096 &&
    (source === undefined || isSource(source, analysis.size)) &&
    rows(analysis.rows) && rows(analysis.binaryRows) && rows(analysis.trailerRows) &&
    [analysis.sideEvidenceScope, analysis.hexPreview, analysis.asciiPreview, analysis.trailerPreview].every(string) &&
    analysis.trailerBytes instanceof Uint8Array && analysis.trailerBytes.byteLength === 0 &&
    list(analysis.signatures, item => record(item) && string(item.label) && string(item.signature) &&
      count(item.offset) && list(item.extensions, string)) &&
    list(analysis.embeddedSignatures, isEmbeddedItem) && isStringsSummary(analysis.stringAnalysis) &&
    list(analysis.findings, isFinding) && list(analysis.sections, section => record(section) && Object.values(section).every(string));
}

export function persistableBinaryAnalysis(analysis: FileAnalysis): FileAnalysis {
  const emptyBytes = new Uint8Array();
  return {
    ...analysis,
    embeddedSignatures: analysis.embeddedSignatures.map(payload => ({ ...payload, bytes: emptyBytes })),
    trailerBytes: emptyBytes
  };
}
