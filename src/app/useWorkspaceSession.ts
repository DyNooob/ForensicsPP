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

import React from "react";
import { canonicalToolId, isToolId, storagePrefix, visibleTools, type ToolId } from "../config/app";
import { storageClearedEvent } from "../utils/storage";
import { clearWorkspaceReviews, forgetWorkspaceReview } from "./useWorkspaceReview";

const sessionKey = `${storagePrefix}workspace-tabs.v1`;
const visibleIds = new Set(visibleTools.map(tool => tool.id));
type Tabs = { order: ToolId[]; recent: ToolId[] };
type Positions = Partial<Record<ToolId, number>>;

function openToolIds(value: unknown): ToolId[] {
  if (!Array.isArray(value)) return [];
  const tools = new Set<ToolId>();
  for (const item of value) {
    if (typeof item !== "string" || !isToolId(item)) continue;
    const tool = canonicalToolId(item);
    if (tool !== "home" && visibleIds.has(tool)) tools.add(tool);
  }
  return [...tools];
}

export function parseWorkspaceSession(value: unknown): { tabs: Tabs; positions: Positions } {
  const saved = value && typeof value === "object" ? value as Record<string, unknown> : {};
  const order = openToolIds(saved.order);
  const recent = openToolIds(saved.recent).filter(tool => order.includes(tool));
  const offsets = saved.positions && typeof saved.positions === "object" ? saved.positions as Record<string, unknown> : {};
  const positions: Positions = {};
  for (const tool of ["home" as const, ...order]) {
    const top = offsets[tool];
    if (typeof top === "number" && top >= 0 && Number.isSafeInteger(Math.ceil(top))) positions[tool] = top;
  }
  return { tabs: { order, recent: [...order.filter(tool => !recent.includes(tool)), ...recent] }, positions };
}

function readWorkspaceSession() {
  try {
    return parseWorkspaceSession(JSON.parse(window.sessionStorage.getItem(sessionKey) ?? "null"));
  } catch {
    return parseWorkspaceSession(null);
  }
}

function activateTab(tabs: Tabs, tool: ToolId | null): Tabs {
  if (!tool || tool === "home" || !visibleIds.has(tool) || tabs.recent.at(-1) === tool) return tabs;
  return { order: tabs.order.includes(tool) ? tabs.order : [...tabs.order, tool],
    recent: [...tabs.recent.filter(id => id !== tool), tool] };
}

export function useWorkspaceSession(activeWorkspace: ToolId | null, bodyRef: React.RefObject<HTMLElement | null>) {
  const [initial] = React.useState(readWorkspaceSession);
  const [tabs, setTabs] = React.useState(() => activateTab(initial.tabs, activeWorkspace));
  const currentTabs = React.useRef(tabs);
  const positions = React.useRef<Positions>(initial.positions);
  const displayedWorkspace = React.useRef<ToolId | null>(null);
  const pendingRestore = React.useRef<ToolId | null>(null);
  const writable = React.useRef(true);

  const persist = React.useCallback(() => {
    if (!writable.current) return;
    try {
      window.sessionStorage.setItem(sessionKey, JSON.stringify({ ...currentTabs.current, positions: positions.current }));
    } catch {
      // The tab strip and in-memory scroll restoration also work without storage.
    }
  }, []);

  const capture = React.useCallback(() => {
    const tool = displayedWorkspace.current;
    const body = bodyRef.current;
    if (tool && body && pendingRestore.current !== tool && (tool === "home" || currentTabs.current.order.includes(tool))) {
      positions.current[tool] = Math.max(0, body.scrollTop);
    }
  }, [bodyRef]);

  const switchWorkspace = React.useCallback((tool: ToolId | null) => {
    if (displayedWorkspace.current !== tool) capture();
    const next = activateTab(currentTabs.current, tool);
    if (next !== currentTabs.current) {
      currentTabs.current = next;
      setTabs(next);
    }
    persist();
  }, [capture, persist]);

  const forgetWorkspaces = React.useCallback((closing: readonly ToolId[]) => {
    const next = { order: currentTabs.current.order.filter(tool => !closing.includes(tool)),
      recent: currentTabs.current.recent.filter(tool => !closing.includes(tool)) };
    currentTabs.current = next;
    setTabs(next);
    for (const tool of closing) {
      delete positions.current[tool];
      forgetWorkspaceReview(tool);
    }
    persist();
  }, [persist]);

  React.useLayoutEffect(() => {
    displayedWorkspace.current = activeWorkspace;
    const body = bodyRef.current;
    if (!body) return;
    const target = activeWorkspace ? positions.current[activeWorkspace] ?? 0 : 0;
    body.scrollTop = target;
    if (!activeWorkspace || Math.abs(body.scrollTop - target) <= 1) return;

    // A lazy mount or an analysis can temporarily shorten the view. Retry until
    // the saved position fits or the user starts interacting with the workspace.
    pendingRestore.current = activeWorkspace;
    const observer = new ResizeObserver(() => {
      body.scrollTop = target;
      if (Math.abs(body.scrollTop - target) <= 1) finish();
    });
    const finish = () => {
      pendingRestore.current = null;
      observer.disconnect();
      body.removeEventListener("wheel", finish);
      body.removeEventListener("pointerdown", finish);
      body.removeEventListener("keydown", finish);
      body.removeEventListener("input", finish);
    };
    body.addEventListener("wheel", finish, { passive: true });
    body.addEventListener("pointerdown", finish);
    body.addEventListener("keydown", finish);
    body.addEventListener("input", finish);
    const view = body.querySelector(`[data-tool-id="${activeWorkspace}"]`);
    observer.observe(body);
    if (view) observer.observe(view);
    return finish;
  }, [activeWorkspace, bodyRef]);

  React.useEffect(() => {
    const flush = () => { capture(); persist(); };
    const flushWhenHidden = () => { if (document.visibilityState === "hidden") flush(); };
    const clear = () => {
      writable.current = false;
      try { window.sessionStorage.removeItem(sessionKey); } catch { /* Optional browser storage. */ }
      clearWorkspaceReviews();
    };
    persist();
    window.addEventListener("pagehide", flush);
    window.addEventListener(storageClearedEvent, clear);
    document.addEventListener("visibilitychange", flushWhenHidden);
    return () => {
      window.removeEventListener("pagehide", flush);
      window.removeEventListener(storageClearedEvent, clear);
      document.removeEventListener("visibilitychange", flushWhenHidden);
    };
  }, [capture, persist]);

  return { displayedWorkspace, openToolOrder: tabs.order, openToolRecency: tabs.recent, switchWorkspace, forgetWorkspaces };
}
