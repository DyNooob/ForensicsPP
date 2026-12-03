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

import type { ToolId } from "../config/app";
import type { CaseEvidenceFile } from "../models";
import { buildEvidenceIdentity, describeEvidenceFile } from "./evidence/identity";

/**
 * Minimal, stable provenance carried with a handoff so the receiving tool can
 * register the delivered file as a Derived Artifact that traces back to its
 * origin Evidence / Analysis Run / Artifact. Intentionally flat — no DAG.
 */
export type ToolHandoffLineage = {
  /** Identity of the Source Evidence the handed-off file was derived from. */
  sourceEvidenceId: string;
  /** Run id of the analysis that produced the derived artifact. */
  sourceRunId?: string;
  /** Result (envelope) id of the analysis that produced the derived artifact. */
  sourceResultId?: string;
  /** Artifact id within the source result (e.g. `embedded-0-<offset>`). */
  artifactId?: string;
  /** Kind of the derived artifact (e.g. `embedded-file`, `attachment`). */
  artifactType?: string;
  /** Human label for the derived artifact. */
  artifactLabel?: string;
};

export type ToolHandoff = {
  id: string;
  sourceTool: ToolId | "evidence-inbox";
  targetTool: ToolId;
  file: File;
  companionFiles?: File[];
  label: string;
  createdAt: number;
  /** Optional provenance so the target can register a Derived Artifact with lineage. */
  lineage?: ToolHandoffLineage;
};

type Listener = () => void;
const MAX_HANDOFF_AGE_MS = 5 * 60 * 1000;
const MAX_PENDING_PER_TOOL = 8;
const pending = new Map<ToolId, ToolHandoff[]>();
const expiryTimers = new Map<ToolId, ReturnType<typeof setTimeout>>();
const listeners = new Map<ToolId, Set<Listener>>();

function liveHandoffs(toolId: ToolId) {
  const now = Date.now();
  return (pending.get(toolId) ?? []).filter((item) => now - item.createdAt <= MAX_HANDOFF_AGE_MS);
}

function saveQueue(toolId: ToolId, queue: ToolHandoff[]) {
  const previousTimer = expiryTimers.get(toolId);
  if (previousTimer !== undefined) clearTimeout(previousTimer);
  if (!queue.length) {
    pending.delete(toolId);
    expiryTimers.delete(toolId);
    return;
  }
  pending.set(toolId, queue);
  // The timer is bound to the oldest item so idle tools also release their File references.
  const delay = Math.max(1, queue[0].createdAt + MAX_HANDOFF_AGE_MS + 1 - Date.now());
  expiryTimers.set(toolId, setTimeout(() => saveQueue(toolId, liveHandoffs(toolId)), delay));
}

export function dispatchToolHandoff(input: Omit<ToolHandoff, "id" | "createdAt">) {
  const createdAt = Date.now();
  const handoff: ToolHandoff = {
    ...input,
    id: `handoff-${createdAt}-${Math.random().toString(36).slice(2, 9)}`,
    createdAt
  };
  const queue = liveHandoffs(input.targetTool);
  queue.push(handoff);
  saveQueue(input.targetTool, queue.slice(-MAX_PENDING_PER_TOOL));
  listeners.get(input.targetTool)?.forEach((listener) => listener());
  return handoff;
}

export function takeToolHandoff(toolId: ToolId) {
  const queue = liveHandoffs(toolId);
  const handoff = queue.shift() ?? null;
  saveQueue(toolId, queue);
  return handoff;
}

export function pendingToolHandoffCount(toolId: ToolId) {
  const queued = pending.get(toolId);
  if (!queued) return 0;
  const live = liveHandoffs(toolId);
  if (live.length !== queued.length) saveQueue(toolId, live);
  return live.length;
}

export function subscribeToolHandoff(toolId: ToolId, listener: Listener) {
  const bucket = listeners.get(toolId) ?? new Set<Listener>();
  bucket.add(listener);
  listeners.set(toolId, bucket);
  return () => {
    bucket.delete(listener);
    if (!bucket.size && listeners.get(toolId) === bucket) listeners.delete(toolId);
  };
}

export function clearToolHandoff(toolId: ToolId) {
  saveQueue(toolId, []);
}

export function clearToolHandoffs() {
  for (const toolId of pending.keys()) clearToolHandoff(toolId);
}

/**
 * Build a Derived Artifact evidence record for a file delivered via handoff.
 * The returned `CaseEvidenceFile` carries a fresh stable object identity
 * (`evid:<uuid>`), `source: "handoff"`, and a `lineage` block tracing back to
 * the origin Evidence / Run / Artifact named in `handoff.lineage`. This is what
 * lets the receiving tool answer "this result came from which Source Evidence?"
 * after a Case export/import round-trip.
 */
export function buildDerivedEvidenceFile(handoff: ToolHandoff, file: File): CaseEvidenceFile {
  const base = buildEvidenceIdentity(describeEvidenceFile(file), { source: "handoff" });
  const lineage = handoff.lineage;
  if (!lineage) return base;
  return {
    ...base,
    lineage: {
      originEvidenceId: lineage.sourceEvidenceId,
      ...(lineage.sourceRunId ? { originRunId: lineage.sourceRunId } : {}),
      ...(lineage.sourceResultId ? { originResultId: lineage.sourceResultId } : {}),
      ...(lineage.artifactId ? { originArtifactId: lineage.artifactId } : {})
    }
  };
}
