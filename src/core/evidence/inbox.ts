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

import type { ToolId } from "../../config/app";
import { fingerprintEvidenceFile } from "../../features/reporter/evidence";
import { filesForSqliteGroup, groupSqliteInputFiles, type SqliteInputGroup } from "../../features/sqlite/inputFiles";
import { dispatchToolHandoff, type ToolHandoff } from "../toolHandoff";
import { analyzerForFile } from "../analyzerRouting";
import { evidenceIdForFile } from "./identity";
import { fileDisplayPath } from "../../utils/filePaths";

/**
 * A single piece of evidence acquired this session, tracked centrally so the
 * workbench can present "what did I load, and which tools touched it" instead
 * of 38 isolated file inputs.
 *
 * The `file` reference is kept in memory only (never serialized) so it can be
 * re-dispatched to another tool via handoff. The key follows that acquisition
 * when the same File object is passed between tools.
 */
export type EvidenceInboxItem = {
  key: string;
  id: string;
  number: number;
  batch: number;
  batchSize: number;
  name: string;
  size: number;
  type: string;
  sha256?: string;
  hashing: boolean;
  acquiredAt: number;
  usedByTools: ToolId[];
  source: "upload" | "drop" | "paste";
  file: File;
};

export type EvidenceInput = { file: File; companionFiles?: File[] };

const items = new Map<string, EvidenceInboxItem>();
const listeners = new Set<() => void>();
const pendingFingerprints = new Map<string, File>();
const maxActiveFingerprints = 2;
let activeFingerprints = 0;
let acquisitionNumber = 0;
let batchNumber = 0;
let publishTimer: ReturnType<typeof setTimeout> | undefined;
let cachedSnapshot: EvidenceInboxItem[] = [];
let fingerprintController = new AbortController();
let sqliteGroups = new WeakMap<File, SqliteInputGroup>();

function notify() {
  if (publishTimer !== undefined) {
    clearTimeout(publishTimer);
    publishTimer = undefined;
  }
  cachedSnapshot = Array.from(items.values()).reverse();
  listeners.forEach((listener) => listener());
}

/**
 * Record each acquisition immediately and fingerprint its own File in the
 * background. A handoff of the same object extends the existing tool trail.
 */
export function captureEvidence(files: FileList | File[], source: "upload" | "drop" | "paste", toolId?: ToolId) {
  let changed = false;
  const arrivals: Array<{ key: string; file: File }> = [];
  for (const file of new Set(Array.from(files))) {
    const key = evidenceIdForFile(file);
    const existing = items.get(key);
    if (existing) {
      if (toolId && addUsedTool(existing, toolId)) changed = true;
      continue;
    }
    arrivals.push({ key, file });
  }
  if (arrivals.length) {
    const acquiredAt = Date.now();
    const batch = ++batchNumber;
    if (arrivals.length > 1) {
      for (const [file, group] of groupSqliteInputFiles(arrivals.map(({ file }) => file))) sqliteGroups.set(file, group);
    }
    for (const { key, file } of arrivals) {
      items.set(key, {
        key,
        id: key,
        number: ++acquisitionNumber,
        batch,
        batchSize: arrivals.length,
        name: fileDisplayPath(file),
        size: file.size,
        type: file.type || "application/octet-stream",
        hashing: true,
        acquiredAt,
        usedByTools: toolId ? [toolId] : [],
        source,
        file
      });
      pendingFingerprints.set(key, file);
    }
    changed = true;
  }
  if (changed) notify();
  startQueuedFingerprints();
}

function startQueuedFingerprints() {
  for (const [key, file] of pendingFingerprints) {
    if (activeFingerprints >= maxActiveFingerprints) return;
    pendingFingerprints.delete(key);
    activeFingerprints += 1;
    void fingerprintAndUpdate(key, file, fingerprintController.signal).finally(() => {
      activeFingerprints -= 1;
      startQueuedFingerprints();
    });
  }
}

async function fingerprintAndUpdate(key: string, file: File, signal: AbortSignal) {
  const evidence = await fingerprintEvidenceFile(file, { signal }).catch(() => undefined);
  if (signal.aborted) return;
  const item = items.get(key);
  if (item) {
    const sha256 = evidence?.sha256;
    items.set(key, { ...item, hashing: false, ...(sha256 ? { sha256 } : {}) });
    // A burst of small digests should publish one snapshot, not copy the inbox per file.
    publishTimer ??= setTimeout(notify, 32);
  }
}

function addUsedTool(item: EvidenceInboxItem, toolId: ToolId) {
  if (item.usedByTools.includes(toolId)) return false;
  items.set(item.key, { ...item, usedByTools: [...item.usedByTools, toolId] });
  return true;
}

export function getEvidenceInboxSnapshot(): EvidenceInboxItem[] {
  return cachedSnapshot;
}

export function getEvidenceInboxCount() {
  return items.size;
}

export function subscribeEvidenceInbox(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function clearEvidenceInbox() {
  if (!items.size) return;
  fingerprintController.abort();
  fingerprintController = new AbortController();
  pendingFingerprints.clear();
  sqliteGroups = new WeakMap();
  items.clear();
  notify();
}

/**
 * Record that an item was handed off to another tool from the inbox (without a
 * fresh file load). Keeps the "used by" trail accurate when the user uses the
 * inbox's "open with" action, which delivers the file via handoff rather than a
 * DOM file input.
 */
export function noteEvidenceUsed(key: string, toolId: ToolId) {
  const item = items.get(key);
  if (item && addUsedTool(item, toolId)) notify();
}

function inputForSqliteGroup(group: SqliteInputGroup): EvidenceInput {
  const [file, ...companionFiles] = filesForSqliteGroup(group);
  return { file, companionFiles };
}

/** A general import can open one file or one complete SQLite group immediately. */
export function evidenceInputForSelection(files: readonly File[]): EvidenceInput | null {
  const distinct = [...new Set(files)];
  if (distinct.length === 1) return { file: distinct[0] };
  const group = groupSqliteInputFiles(distinct).get(distinct[0]);
  if (!group) return null;
  const input = inputForSqliteGroup(group);
  return input.companionFiles?.length === distinct.length - 1 ? input : null;
}

export function evidenceInputFromAcquisition(file: File): EvidenceInput {
  const group = sqliteGroups.get(file);
  return group ? inputForSqliteGroup(group) : { file };
}

export function handoffEvidenceInput({ file, companionFiles }: EvidenceInput, sourceTool: ToolHandoff["sourceTool"], targetTool: ToolId) {
  let changed = false;
  for (const input of [file, ...(companionFiles ?? [])]) {
    const item = items.get(evidenceIdForFile(input));
    if (item && addUsedTool(item, targetTool)) changed = true;
  }
  if (changed) notify();
  dispatchToolHandoff({
    sourceTool, targetTool, file, label: fileDisplayPath(file),
    ...(companionFiles?.length ? { companionFiles } : {})
  });
}

export async function analyzerForEvidenceInput({ file, companionFiles }: EvidenceInput) {
  const result = await analyzerForFile(file);
  if (result.target === "browserartifacts" && result.fromContent && companionFiles?.length) {
    return { ...result, target: "sqlite" as const };
  }
  return result;
}

export async function resolveEvidenceAcquisition(file: File) {
  const input = evidenceInputFromAcquisition(file);
  const route = await analyzerForEvidenceInput(input);
  if (route.target === "sqlite") return { ...route, input };
  const original: EvidenceInput = { file };
  return { ...(input.file === file ? route : await analyzerForEvidenceInput(original)), input: original };
}
