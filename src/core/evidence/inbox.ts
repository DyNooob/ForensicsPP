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

const items = new Map<string, EvidenceInboxItem>();
const listeners = new Set<() => void>();
let cachedSnapshot: EvidenceInboxItem[] = [];
let fingerprintController = new AbortController();
let sqliteGroups = new WeakMap<File, SqliteInputGroup>();

function notify() {
  cachedSnapshot = Array.from(items.values()).reverse();
  listeners.forEach((listener) => listener());
}

/**
 * Record each acquisition immediately and fingerprint its own File in the
 * background. A handoff of the same object extends the existing tool trail.
 */
export function captureEvidence(files: FileList | File[], source: "upload" | "drop" | "paste", toolId: ToolId) {
  const acquired: EvidenceInboxItem[] = [];
  let changed = false;
  const batch = Array.from(files);
  if (batch.length > 1) {
    for (const file of batch) sqliteGroups.delete(file);
    for (const [file, group] of groupSqliteInputFiles(batch)) sqliteGroups.set(file, group);
  }
  for (const file of batch) {
    const key = evidenceIdForFile(file);
    const existing = items.get(key);
    if (existing) {
      if (addUsedTool(existing, toolId)) changed = true;
      continue;
    }
    const item: EvidenceInboxItem = {
      key,
      id: key,
      name: file.webkitRelativePath || file.name,
      size: file.size,
      type: file.type || "application/octet-stream",
      hashing: true,
      acquiredAt: Date.now(),
      usedByTools: [toolId],
      source,
      file
    };
    items.set(key, item);
    acquired.push(item);
    changed = true;
  }
  const { signal } = fingerprintController;
  if (changed) notify();
  if (acquired.length) void fingerprintAndUpdate(acquired, signal);
}

async function fingerprintAndUpdate(acquired: EvidenceInboxItem[], signal: AbortSignal) {
  for (const { key, file } of acquired) {
    let sha256: string | undefined;
    try {
      ({ sha256 } = await fingerprintEvidenceFile(file, { signal }));
    } catch {
      if (signal.aborted) return;
    }
    if (signal.aborted) return;
    const item = items.get(key);
    if (item) {
      items.set(key, { ...item, hashing: false, ...(sha256 ? { sha256 } : {}) });
      notify();
    }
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

export function handoffCapturedEvidence(file: File, sourceTool: ToolHandoff["sourceTool"], targetTool: ToolId) {
  const group = targetTool === "sqlite" ? sqliteGroups.get(file) : undefined;
  const [primary, ...companionFiles] = group ? filesForSqliteGroup(group) : [file];
  for (const input of [primary, ...companionFiles]) noteEvidenceUsed(evidenceIdForFile(input), targetTool);
  dispatchToolHandoff({
    sourceTool, targetTool, file: primary, label: primary.webkitRelativePath || primary.name,
    ...(companionFiles.length ? { companionFiles } : {})
  });
}

export async function analyzerForCapturedFile(file: File) {
  const result = await analyzerForFile(file);
  if (result.target === "browserartifacts" && result.fromContent && sqliteGroups.get(file)?.wal) {
    return { ...result, target: "sqlite" as const };
  }
  return result;
}
