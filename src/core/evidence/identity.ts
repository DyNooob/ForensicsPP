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

import type { CaseEvidenceFile } from "../../models";
import { fileDisplayPath } from "../../utils/filePaths";

/**
 * Forensic verification state for a piece of evidence.
 *
 * Mirrors the four-state model required by the beta.6 plan (P0-3): a metadata
 * match (same name/size/mtime) is NOT a final hash identity.
 */
export type EvidenceVerificationStatus = "match" | "mismatch" | "missing" | "unverified";

/**
 * Where an evidence file entered the workbench. Used to attribute identity
 * provenance and to decide whether a SHA-256 fingerprint can be trusted.
 */
export type EvidenceSource = "upload" | "handoff" | "carve" | "case-import" | "case-package" | "unknown";

const EVID_RE = /^evid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Stable object identity for a piece of evidence, assigned at acquisition.
 *
 * Deliberately NOT derived from the content SHA-256: two logically distinct
 * evidence items can share bytes yet carry different provenance, and a large
 * evidence file must be able to enter analysis before its hash is computed.
 * The caller is responsible for retaining this identity across re-runs so that
 * repeated analysis of the same file groups under one evidence key.
 */
export function deriveEvidenceId(_file: { name: string; size: number; sha256?: string }): string {
  if (typeof crypto.randomUUID === "function") return `evid:${crypto.randomUUID()}`;
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `evid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

const fileIds = new WeakMap<File, string>();

/** Reuse an acquisition identity only when the workbench still has the same File object. */
export function evidenceIdForFile(file: File): string {
  const existing = fileIds.get(file);
  if (existing) return existing;
  const id = deriveEvidenceId(file);
  fileIds.set(file, id);
  return id;
}

export function describeEvidenceFile(file: File): CaseEvidenceFile {
  const modified = new Date(file.lastModified);
  return {
    id: evidenceIdForFile(file),
    name: fileDisplayPath(file),
    size: file.size,
    type: file.type || "application/octet-stream",
    lastModified: file.lastModified && Number.isFinite(modified.getTime()) ? modified.toISOString() : ""
  };
}

/** True only for a workbench-assigned object identity (`evid:<uuid>`). */
export function isResolvedEvidenceId(id: string | undefined): boolean {
  return typeof id === "string" && EVID_RE.test(id);
}

/**
 * Augment a (possibly metadata-only) evidence record with a proper forensic
 * identity: an acquisition `id`, an explicit `source`, and a `verification`
 * status. Never mutates the input.
 */
export function buildEvidenceIdentity(
  file: CaseEvidenceFile,
  options: { source?: EvidenceSource; verification?: EvidenceVerificationStatus } = {}
): CaseEvidenceFile {
  return {
    ...file,
    id: deriveEvidenceId(file),
    ...(file.sha256 ? { sha256: file.sha256.toLowerCase() } : {}),
    source: options.source ?? file.source ?? "unknown",
    verification: options.verification ?? file.verification ?? "unverified"
  };
}

/**
 * Stable store key for an analysis result, derived from its evidence sources.
 *
 * Each source contributes its acquisition id, SHA-256 or legacy metadata.
 * Keep the original key shape when all sources have the same identity type.
 */
export function evidenceKeyFromSources(sources: CaseEvidenceFile[]): string {
  if (!sources.length) return "__unkeyed__";
  const parts = sources.map((source) => {
    if (source.id && isResolvedEvidenceId(source.id)) return ["id", source.id];
    if (source.sha256) return ["sha256", `sha256:${source.sha256.toLowerCase()}`];
    return ["metadata", `${source.name}:${source.size}:${source.lastModified ?? ""}`];
  });
  return parts.every(([type]) => type === parts[0][0])
    ? parts.map(([, value]) => value).join("|")
    : `sources:${JSON.stringify(parts)}`;
}
