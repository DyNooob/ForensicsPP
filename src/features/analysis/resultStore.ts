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

import { isToolId, type ToolId } from "../../config/app";
import { describeEvidenceFile, evidenceKeyFromSources } from "../../core/evidence/identity";
import { fileDisplayPath } from "../../utils/filePaths";
import { MAX_CASE_RUNS } from "../reporter/caseLimits";
import type { AnalysisEnvelope } from "./result";
import { isAnalysisSnapshot, serializeAnalysisSnapshot } from "./snapshot";

const MAX_HISTORY_PER_TOOL = 8;

type AnalysisOrigin = "workspace" | "archive";
type ResultOrigin = AnalysisOrigin | "clear";
type StoredRun = { result: AnalysisEnvelope; origin: AnalysisOrigin };
type StoredHistory = { lastSequence: number; lastWorkspaceSequence: number; runs: StoredRun[] };
type ResultListener = (toolId: ToolId, origin: ResultOrigin) => void;

// History is indexed by evidence and tool. Only the active workspace holds raw File references.
const store = new Map<string, Map<ToolId, StoredHistory>>();
const latestLiveByTool = new Map<ToolId, AnalysisEnvelope>();
const latestArchivedByTool = new Map<ToolId, AnalysisEnvelope>();
const workspaceByTool = new Map<ToolId, { result: AnalysisEnvelope; files: (File | undefined)[] }>();
const listeners = new Map<ToolId | "*", Set<ResultListener>>();

function notify(toolId: ToolId, origin: ResultOrigin) {
  listeners.get(toolId)?.forEach(listener => listener(toolId, origin));
  listeners.get("*")?.forEach(listener => listener(toolId, origin));
}

function compareByCompletion(a: AnalysisEnvelope, b: AnalysisEnvelope) {
  const completion = (Date.parse(b.run.completedAt) || 0) - (Date.parse(a.run.completedAt) || 0);
  return completion || (b.run.sequence ?? 0) - (a.run.sequence ?? 0);
}

/** File-backed publishers may supply the exact input for each source, in envelope order. */
export function publishAnalysisResult(toolId: ToolId, result: AnalysisEnvelope, sourceFiles: readonly (File | undefined)[] = []) {
  const files = result.source.map((source, index) => {
    const file = sourceFiles[index];
    return file && source.size === file.size && (source.name === file.name || source.name === fileDisplayPath(file))
      ? file : undefined;
  });
  const source = result.source.map((entry, index) => {
    const file = files[index];
    if (!file) return entry;
    const metadata = describeEvidenceFile(file);
    return { ...entry, id: entry.id || metadata.id, name: metadata.name, lastModified: entry.lastModified || metadata.lastModified };
  });
  const stamped = storeRun(toolId, { ...result, source }, "workspace");
  if (!stamped) return;
  latestLiveByTool.set(toolId, stamped);
  workspaceByTool.set(toolId, { result: stamped, files });
  notify(toolId, "workspace");
}

function storeRun(toolId: ToolId, result: AnalysisEnvelope, origin: AnalysisOrigin) {
  const key = evidenceKeyFromSources(result.source);
  const bucket = store.get(key) ?? new Map<ToolId, StoredHistory>();
  const history = bucket.get(toolId) ?? { lastSequence: 0, lastWorkspaceSequence: 0, runs: [] };
  if (origin === "archive" && history.runs.some(({ result: stored }) =>
    stored.id === result.id && (!result.run.runId || stored.run.runId === result.run.runId))) return null;

  const sequence = result.run.sequence ?? history.lastSequence + 1;
  const runId = result.run.runId ?? `${key}/${toolId}#${sequence}`;
  const stamped: AnalysisEnvelope = { ...result, run: { ...result.run, sequence, runId } };

  history.lastSequence = Math.max(sequence, history.lastSequence);
  if (origin === "workspace") history.lastWorkspaceSequence = Math.max(sequence, history.lastWorkspaceSequence);
  // Apply retention after ordering: archives arrive in either chronological order.
  const candidates = [{ result: stamped, origin }, ...history.runs.filter(({ result: stored }) =>
    stored.id !== stamped.id || stored.run.runId !== runId)]
    .sort((a, b) => (b.result.run.sequence ?? 0) - (a.result.run.sequence ?? 0) || compareByCompletion(a.result, b.result));
  const workspace = candidates.filter(entry => entry.origin === "workspace").slice(0, MAX_HISTORY_PER_TOOL);
  const archive = candidates.filter(entry => entry.origin === "archive").slice(0, MAX_HISTORY_PER_TOOL);
  history.runs = [...workspace, ...archive];
  bucket.set(toolId, history);
  store.set(key, bucket);
  if (origin === "archive" && !history.runs.some(entry => entry.result === stamped)) return null;
  return stamped;
}

export function clearAnalysisResult(toolId: ToolId) {
  latestLiveByTool.delete(toolId);
  latestArchivedByTool.delete(toolId);
  workspaceByTool.delete(toolId);
  notify(toolId, "clear");
}

export function clearWorkspaceAnalysisResult(toolId: ToolId) {
  if (workspaceByTool.delete(toolId)) notify(toolId, "clear");
}

export function currentWorkspaceAnalysisResult(toolId: ToolId) {
  return workspaceByTool.get(toolId)?.result ?? null;
}

export function currentAnalysisResult(toolId: ToolId) {
  return latestLiveByTool.get(toolId) ?? latestArchivedByTool.get(toolId) ?? null;
}

/** Raw files are available only while their producing workspace is mounted. */
export function currentAnalysisSourceFiles(toolId: ToolId, result: AnalysisEnvelope): readonly (File | undefined)[] {
  const workspace = workspaceByTool.get(toolId);
  return workspace?.result === result ? workspace.files : [];
}

export function analysisResultHistory(toolId: ToolId) {
  const results: AnalysisEnvelope[] = [];
  for (const bucket of store.values()) {
    const history = bucket.get(toolId);
    if (history) for (const { result } of history.runs) results.push(result);
  }
  return results.sort(compareByCompletion).slice(0, MAX_HISTORY_PER_TOOL);
}

export function currentAnalysisResults() {
  const results = new Map(latestArchivedByTool);
  for (const [toolId, result] of latestLiveByTool) results.set(toolId, result);
  return Array.from(results, ([toolId, result]) => ({ toolId, result }));
}

/** Export retained runs from all evidence buckets, including past runs for the same tool. */
export function analysisResultSnapshots() {
  const all: Array<{ toolId: ToolId; result: AnalysisEnvelope }> = [];
  for (const bucket of store.values()) {
    for (const [toolId, history] of bucket) {
      for (const { result } of history.runs) all.push({ toolId, result: serializeAnalysisSnapshot(result) });
    }
  }
  return all;
}

export function restoreAnalysisResultSnapshots(value: unknown, { replaceArchive = false } = {}) {
  if (!Array.isArray(value)) return 0;
  const cleared = new Set<ToolId>();
  if (replaceArchive) {
    for (const [key, bucket] of store) {
      for (const [toolId, history] of bucket) {
        const retained = history.runs.filter(run => run.origin === "workspace");
        if (retained.length !== history.runs.length) {
          history.runs = retained;
          cleared.add(toolId);
        }
        history.lastSequence = history.lastWorkspaceSequence;
        if (!history.lastSequence) bucket.delete(toolId);
      }
      if (!bucket.size) store.delete(key);
    }
    for (const toolId of latestArchivedByTool.keys()) cleared.add(toolId);
    latestArchivedByTool.clear();
  }

  const loaded = new Set<ToolId>();
  const imported = new Set<AnalysisEnvelope>();
  for (const item of value.slice(0, MAX_CASE_RUNS)) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    if (typeof row.toolId !== "string" || !isToolId(row.toolId) || !isAnalysisSnapshot(row.result)) continue;
    const stamped = storeRun(row.toolId, row.result, "archive");
    if (!stamped) continue;
    const previous = latestArchivedByTool.get(row.toolId);
    if (!previous || compareByCompletion(stamped, previous) < 0) latestArchivedByTool.set(row.toolId, stamped);
    loaded.add(row.toolId);
    imported.add(stamped);
  }
  let restored = 0;
  if (imported.size) {
    for (const bucket of store.values()) {
      for (const history of bucket.values()) {
        for (const { result } of history.runs) if (imported.has(result)) restored++;
      }
    }
  }
  for (const toolId of loaded) notify(toolId, "archive");
  for (const toolId of cleared) if (!loaded.has(toolId)) notify(toolId, "clear");
  return restored;
}

export function subscribeAnalysisResult(toolId: ToolId | "*", listener: ResultListener) {
  const bucket = listeners.get(toolId) ?? new Set<ResultListener>();
  bucket.add(listener);
  listeners.set(toolId, bucket);
  return () => {
    bucket.delete(listener);
    if (!bucket.size && listeners.get(toolId) === bucket) listeners.delete(toolId);
  };
}

export function clearAnalysisResults() {
  const affected = new Set([...latestLiveByTool.keys(), ...latestArchivedByTool.keys(), ...workspaceByTool.keys()]);
  store.clear();
  latestLiveByTool.clear();
  latestArchivedByTool.clear();
  workspaceByTool.clear();
  for (const toolId of affected) notify(toolId, "clear");
}

export function clearAnalysisHistory(toolId?: ToolId) {
  for (const bucket of store.values()) {
    for (const [id, history] of bucket) {
      if (!toolId || id === toolId) history.runs = [];
    }
  }
}
