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

import { createContext, useContext, useEffect, useLayoutEffect } from "react";
import type { Translation } from "../../i18n";

export type WorkspaceActivity =
  | { state: "running"; cancel: () => void; count?: number }
  | { state: "ready" | "failed" | "cancelled" };

export const WorkspaceActivityContext = createContext<(activity: WorkspaceActivity | null, task?: symbol) => void>(() => {});
export const WorkspaceRetentionContext = createContext<(retain: boolean) => void>(() => {});

/** Keep a mounted workspace while it has work that a remount cannot fully restore. */
export function useWorkspaceSessionData(retain: boolean) {
  const setRetention = useContext(WorkspaceRetentionContext);
  useLayoutEffect(() => {
    if (!retain) return;
    setRetention(true);
    return () => setRetention(false);
  }, [retain, setRetention]);
}

export function summarizeWorkspaceTasks(tasks: ReadonlyMap<symbol, WorkspaceActivity>) {
  const activities = [...tasks.values()];
  const running = activities.filter(task => task.state === "running");
  if (running.length === 0) return activities.find(task => task.state === "failed") ?? activities.at(-1);
  if (running.length === 1) return running[0];
  return { state: "running" as const, count: running.length, cancel: () => running.forEach(task => task.cancel()) };
}

export type BackgroundWorkspaceActivity = { count: number; state: WorkspaceActivity["state"]; description: string };

export function describeBackgroundWorkspaces(activities: readonly WorkspaceActivity[], t: Translation): BackgroundWorkspaceActivity | null {
  const counts = { failed: 0, running: 0, ready: 0, cancelled: 0 };
  for (const activity of activities) counts[activity.state]++;
  const states = (["failed", "running", "ready", "cancelled"] as const).filter(state => counts[state] > 0);
  if (!states.length) return null;
  const labels = {
    failed: t.workspaceBackgroundFailed,
    running: t.workspaceBackgroundRunning,
    ready: t.workspaceBackgroundReady,
    cancelled: t.workspaceBackgroundStopped,
  };
  return {
    count: activities.length,
    state: states[0],
    description: t.workspaceBackgroundSummary.replace("{status}",
      states.map(state => labels[state].replace("{count}", counts[state].toLocaleString())).join(" · ")),
  };
}

export type WorkspaceUnsavedChanges = "draft" | "unexported";

export function useWorkspaceDirtyState(dirty: boolean, onDirtyChange?: (dirty: boolean) => void) {
  useEffect(() => { onDirtyChange?.(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange]);
}

export function workspaceUnsavedLabel(changes: WorkspaceUnsavedChanges | undefined, t: Translation, short = false) {
  switch (changes) {
    case "draft": return short ? t.workspaceDraftShort : t.workspaceDraft;
    case "unexported": return short ? t.workspaceUnexportedShort : t.workspaceUnexported;
    default: return "";
  }
}

export function workspaceActivityLabel(activity: WorkspaceActivity | undefined, t: Translation) {
  switch (activity?.state) {
    case "running": return activity.count ? t.workspaceTasksRunning.replace("{count}", String(activity.count)) : t.workspaceTaskRunning;
    case "ready": return t.workspaceResultReady;
    case "failed": return t.workspaceTaskFailed;
    case "cancelled": return t.workspaceTaskCancelled;
    default: return "";
  }
}
