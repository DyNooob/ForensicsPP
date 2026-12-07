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
import {
  canonicalToolId,
  getToolTitle as resolveToolTitle,
  maxMountedTools,
  maxRecentTools,
  tools,
  visibleTools,
} from "../config/app";
import { searchTools } from "../utils/toolSearch";
import { resolveCurrentRoute, routeToolOrHome, writeRoute } from "../core/routeAdapter";
import type { ToolCategory, ToolDefinition, ToolId } from "../config/app";
import { resolveRetainedTools } from "../core/runtime";
import { useStoredState } from "../utils/storage";
import { isToolIdArrayValue } from "../utils/appGuards";
import { copy } from "../i18n";
import type { Lang } from "../models";
import type { ToolGroup as SidebarToolGroup } from "../components/Sidebar";
import { summarizeWorkspaceTasks, type WorkspaceActivity } from "../core/runtime/workspaceActivity";
import { useWorkspaceSession } from "./useWorkspaceSession";
import { canRestoreFocus, restoreWorkbenchFocus } from "./useCommandPalette";

const visibleToolIds = new Set(visibleTools.map((tool) => tool.id));
const standaloneTask = Symbol();
const MAX_WORKSPACE_ORIGINS = 24;

export type ToolNavigationOptions = { replaceHash?: boolean; sourceTrigger?: HTMLElement | null; resumeFrom?: HTMLElement };
type WorkspaceOrigin = { source: ToolId; target: ToolId; sourceUrl: string; trigger: HTMLElement | null; launcher?: string };

function canFocusWorkspaceControl(element: HTMLElement) {
  return element.matches("button, a[href], input:not([type='hidden']), select, textarea, summary, iframe, [tabindex], [contenteditable]:not([contenteditable='false'])")
    && !element.matches(":disabled, [aria-disabled='true']") && !element.closest("[hidden], [inert], [aria-hidden='true']");
}

function isVisibleWorkspaceControl(element: HTMLElement, body: HTMLElement) {
  if (!element.getClientRects().length || getComputedStyle(element).visibility !== "visible") return false;
  const bounds = element.getBoundingClientRect();
  let left = Math.max(0, bounds.left);
  let right = Math.min(window.innerWidth, bounds.right);
  let top = Math.max(0, bounds.top);
  let bottom = Math.min(window.innerHeight, bounds.bottom);
  for (let region = element.parentElement; region && left < right && top < bottom; region = region.parentElement) {
    const { overflowX, overflowY } = getComputedStyle(region);
    const area = region.getBoundingClientRect();
    if (region === body || overflowX !== "visible" && region.getClientRects().length) {
      left = Math.max(left, area.left + region.clientLeft);
      right = Math.min(right, area.left + region.clientLeft + region.clientWidth);
    }
    if (region === body || overflowY !== "visible" && region.getClientRects().length) {
      top = Math.max(top, area.top + region.clientTop);
      bottom = Math.min(bottom, area.top + region.clientTop + region.clientHeight);
    }
    if (region === body) break;
  }
  return left < right && top < bottom;
}

function normalizeSavedTools(items: ToolId[]) {
  return Array.from(new Set(items.map(canonicalToolId).filter((id) => id !== "home" && visibleToolIds.has(id))));
}

export function useToolNavigation({
  isNarrowShell,
  setSidebarCollapsed,
  query,
  lang,
  confirmedClearReload,
}: {
  isNarrowShell: boolean;
  setSidebarCollapsed: React.Dispatch<React.SetStateAction<boolean>>;
  query: string;
  lang: Lang;
  confirmedClearReload: React.RefObject<boolean>;
}) {
  const [initialRoute] = React.useState(resolveCurrentRoute);
  const [routeTool, setRouteTool] = React.useState<ToolId | null>(initialRoute.toolId);
  const [routeUnknown, setRouteUnknown] = React.useState<boolean>(initialRoute.unknown);
  const [recentTools, setRecentTools] = useStoredState<ToolId[]>("app.recentTools", [], isToolIdArrayValue);
  const [favoriteTools, setFavoriteTools] = useStoredState<ToolId[]>("app.favoriteTools", [], isToolIdArrayValue);
  const activeTool = routeToolOrHome(routeTool);
  const activeWorkspace = routeUnknown ? null : activeTool;
  const [mountedTools, setMountedTools] = React.useState<ToolId[]>(() => activeWorkspace ? [activeWorkspace] : []);
  const [dirtyTools, setDirtyTools] = React.useState<ToolId[]>([]);
  const [sessionDataTools, setSessionDataTools] = React.useState<ToolId[]>([]);
  const [workspaceTasks, setActivity] = React.useState<ReadonlyMap<ToolId, ReadonlyMap<symbol, WorkspaceActivity>>>(() => new Map());
  const workspaceActivity = React.useMemo(() => {
    const activity = new Map<ToolId, WorkspaceActivity>();
    for (const [tool, tasks] of workspaceTasks) {
      const summary = summarizeWorkspaceTasks(tasks);
      if (summary) activity.set(tool, summary);
    }
    return activity;
  }, [workspaceTasks]);
  const [pendingToolClose, setPendingToolClose] = React.useState<{
    tools: ToolId[]; returnTo?: ToolId; dirty: ToolId[]; running: ToolId[];
  } | null>(null);
  const toolBodyRef = React.useRef<HTMLElement>(null);
  const { displayedWorkspace, openToolOrder, openToolRecency, switchWorkspace, forgetWorkspaces } =
    useWorkspaceSession(activeWorkspace, toolBodyRef);
  const workspaceFocus = React.useRef(new Map<ToolId, HTMLElement>());
  const historyFocus = React.useRef<ToolId | null>(null);
  const tabFocus = React.useRef<{ tool: ToolId; trigger: HTMLElement } | null>(null);
  const historyOrigins = React.useRef(new Map<string, WorkspaceOrigin>());
  const currentOrigin = React.useRef<WorkspaceOrigin | null>(null);
  const sourceToFocus = React.useRef<WorkspaceOrigin | null>(null);
  const [workspaceOrigin, setWorkspaceOrigin] = React.useState<WorkspaceOrigin | null>(null);
  const protectedTools = React.useMemo(() => [...dirtyTools, ...workspaceActivity.keys(), ...sessionDataTools],
    [dirtyTools, workspaceActivity, sessionDataTools]);
  const retainedTools = React.useMemo(
    () => resolveRetainedTools(activeWorkspace, mountedTools, maxMountedTools, protectedTools),
    [activeWorkspace, mountedTools, protectedTools]
  );
  const setWorkspaceActivity = React.useCallback((tool: ToolId, activity: WorkspaceActivity | null, task = standaloneTask) => {
    setActivity(current => {
      const tasks = current.get(tool);
      if ((tasks?.get(task) ?? null) === activity) return current;
      const updated = new Map(tasks);
      updated.delete(task);
      if (activity) updated.set(task, activity);
      const next = new Map(current);
      if (updated.size) next.set(tool, updated);
      else next.delete(tool);
      return next;
    });
  }, []);
  React.useEffect(() => {
    if (!activeWorkspace) return;
    const tasks = workspaceTasks.get(activeWorkspace);
    if (!tasks) return;
    const running = new Map([...tasks].filter(([, task]) => task.state === "running"));
    if (running.size === tasks.size) return;
    setActivity(current => {
      if (current.get(activeWorkspace) !== tasks) return current;
      const next = new Map(current);
      if (running.size) next.set(activeWorkspace, running);
      else next.delete(activeWorkspace);
      return next;
    });
  }, [activeWorkspace, workspaceTasks]);
  const rememberWorkspaceFocus: React.FocusEventHandler<HTMLElement> = (event) => {
    const control = event.target;
    if (!activeWorkspace || !(control instanceof HTMLElement) || !event.currentTarget.contains(control)) return;
    if (control.closest<HTMLElement>("[data-tool-id]")?.dataset.toolId !== activeWorkspace) return;
    if (canFocusWorkspaceControl(control)) workspaceFocus.current.set(activeWorkspace, control);
  };
  const getWorkspaceFocus = React.useCallback((tool: ToolId) => {
    const control = workspaceFocus.current.get(tool);
    const body = toolBodyRef.current;
    if (!control || !body?.contains(control) || displayedWorkspace.current !== tool || !canFocusWorkspaceControl(control)) return null;
    return isVisibleWorkspaceControl(control, body) ? control : null;
  }, [displayedWorkspace]);
  React.useLayoutEffect(() => {
    for (const [tool, control] of workspaceFocus.current) {
      if (!retainedTools.includes(tool) || !control.isConnected) workspaceFocus.current.delete(tool);
    }
    for (const origin of historyOrigins.current.values()) {
      if (origin.trigger && !origin.trigger.isConnected) origin.trigger = null;
    }
  }, [retainedTools]);
  React.useLayoutEffect(() => {
    const source = sourceToFocus.current;
    const revisit = historyFocus.current;
    const resume = tabFocus.current;
    sourceToFocus.current = null;
    historyFocus.current = null;
    tabFocus.current = null;
    if (source?.source === activeWorkspace) {
      const frame = requestAnimationFrame(() => {
        const trigger = source.trigger;
        if (trigger && canRestoreFocus(trigger)) {
          if (toolBodyRef.current?.contains(trigger)) trigger.scrollIntoView({ block: "nearest", inline: "nearest" });
          restoreWorkbenchFocus(trigger);
        } else if (source.launcher) {
          restoreWorkbenchFocus(null, [source.launcher, "toolbar-more", "search"]);
        } else {
          const tab = document.querySelector<HTMLElement>(`[data-workspace-link="${source.source}"]`);
          restoreWorkbenchFocus(getWorkspaceFocus(source.source) ?? tab);
        }
      });
      return () => cancelAnimationFrame(frame);
    }
    if (workspaceOrigin?.target === activeWorkspace) {
      restoreWorkbenchFocus(document.querySelector<HTMLElement>("[data-workspace-return]"), ["workspace-return", "toolbar-more"]);
    } else if (resume?.tool === activeWorkspace) {
      const frame = requestAnimationFrame(() => {
        if (document.activeElement === resume.trigger) getWorkspaceFocus(resume.tool)?.focus({ preventScroll: true });
      });
      return () => cancelAnimationFrame(frame);
    } else if (revisit && revisit === activeWorkspace) {
      const frame = requestAnimationFrame(() => {
        const body = toolBodyRef.current;
        const main = body?.closest("main");
        const focused = document.activeElement;
        if (!main || main.inert || (focused && focused !== document.body && focused !== main
          && !focused.closest("[data-tool-id][hidden]"))) return;
        (getWorkspaceFocus(revisit) ?? main).focus({ preventScroll: true });
      });
      return () => cancelAnimationFrame(frame);
    }
  }, [activeWorkspace, getWorkspaceFocus, workspaceOrigin]);
  React.useEffect(() => {
    setMountedTools((current) => {
      const next = resolveRetainedTools(activeWorkspace, current, maxMountedTools, protectedTools);
      return next.length === current.length && next.every((tool, index) => tool === current[index]) ? current : next;
    });
  }, [activeWorkspace, protectedTools]);
  const rememberToolUse = (tool: ToolId) => {
    if (tool === "home") return;
    const canonical = canonicalToolId(tool);
    setRecentTools((items) => [canonical, ...normalizeSavedTools(items).filter((item) => item !== canonical)].slice(0, maxRecentTools));
  };
  const syncWorkspaceOrigin = React.useCallback((workspace: ToolId | null) => {
    const key = window.history.state?.workspaceOrigin;
    const entry = typeof key === "string" ? historyOrigins.current.get(key) : undefined;
    const origin = entry && entry.target === workspace ? entry : null;
    currentOrigin.current = origin;
    setWorkspaceOrigin(origin);
  }, []);
  const setActiveTool = (tool: ToolId, options?: ToolNavigationOptions) => {
    const canonical = canonicalToolId(tool);
    const source = displayedWorkspace.current;
    const sourceTrigger = options?.sourceTrigger;
    const resumeFrom = options?.resumeFrom;
    if (resumeFrom && document.activeElement === resumeFrom) {
      if (source === canonical) getWorkspaceFocus(canonical)?.focus({ preventScroll: true });
      else tabFocus.current = { tool: canonical, trigger: resumeFrom };
    } else {
      tabFocus.current = null;
    }
    let originKey: string | undefined;
    if (!options?.replaceHash && source && source !== canonical && sourceTrigger !== undefined) {
      const owner = sourceTrigger?.closest<HTMLElement>("[data-tool-id]:not([hidden])");
      const shellControl = sourceTrigger?.closest(".tool-topbar, .tool-sidebar");
      const trigger = owner?.dataset.toolId === source || shellControl ? sourceTrigger : getWorkspaceFocus(source);
      originKey = window.crypto.randomUUID?.() ?? `${Date.now()}-${Math.random()}`;
      const origins = historyOrigins.current;
      origins.set(originKey, { source, target: canonical, sourceUrl: window.location.href, trigger, launcher: trigger?.dataset.workbenchLauncher });
      if (origins.size > MAX_WORKSPACE_ORIGINS) {
        const oldest = origins.keys().next();
        if (!oldest.done) origins.delete(oldest.value);
      }
    }
    switchWorkspace(canonical);
    setRouteTool(canonical);
    setRouteUnknown(false);
    rememberToolUse(canonical);
    writeRoute(canonical, { replace: options?.replaceHash, workspaceOrigin: originKey });
    syncWorkspaceOrigin(canonical);
    if (isNarrowShell) setSidebarCollapsed(true);
  };
  const setToolDirty = React.useCallback((tool: ToolId, dirty: boolean) => {
    setDirtyTools((current) => {
      if (dirty === current.includes(tool)) return current;
      return dirty ? [...current, tool] : current.filter((item) => item !== tool);
    });
  }, []);
  const setWorkspaceRetention = React.useCallback((tool: ToolId, retain: boolean) => {
    setSessionDataTools(current => retain === current.includes(tool) ? current
      : retain ? [...current, tool] : current.filter(id => id !== tool));
  }, []);
  const closeToolsNow = (closing: ToolId[], returnTo: ToolId = "home") => {
    if (!closing.length) return;
    if (closing.includes(activeTool)) setActiveTool(openToolOrder.includes(returnTo) && !closing.includes(returnTo) ? returnTo : "home");
    forgetWorkspaces(closing);
    for (const [key, origin] of historyOrigins.current) {
      if (closing.includes(origin.source) || closing.includes(origin.target)) historyOrigins.current.delete(key);
    }
    const origin = currentOrigin.current;
    if (origin && (closing.includes(origin.source) || closing.includes(origin.target))) {
      currentOrigin.current = null;
      setWorkspaceOrigin(null);
    }
    setMountedTools((current) => current.filter((item) => !closing.includes(item)));
    setDirtyTools((current) => current.filter((item) => !closing.includes(item)));
    setSessionDataTools(current => current.filter(tool => !closing.includes(tool)));
    setActivity(current => {
      if (!closing.some(tool => current.has(tool))) return current;
      const next = new Map(current);
      for (const tool of closing) next.delete(tool);
      return next;
    });
  };
  const requestClose = (tools: ToolId[], returnTo?: ToolId) => {
    const dirty = tools.filter(tool => dirtyTools.includes(tool));
    const running = tools.filter(tool => workspaceActivity.get(tool)?.state === "running");
    if (dirty.length || running.length) {
      setPendingToolClose({ tools, returnTo, dirty, running });
      return true;
    }
    closeToolsNow(tools, returnTo);
    return false;
  };
  const closeWorkspace = (tool: ToolId, returnTo?: ToolId) => {
    if (tool === "home") return false;
    const index = openToolOrder.indexOf(tool);
    return requestClose([tool], returnTo ?? openToolOrder[index + 1] ?? openToolOrder[index - 1] ?? "home");
  };
  const closeAllWorkspaces = () => requestClose(openToolOrder);
  const warnOnUnload = dirtyTools.length > 0 || [...workspaceActivity.values()].some(activity => activity.state === "running");
  React.useEffect(() => {
    if (!warnOnUnload) return;
    const warnBeforeUnload = (event: BeforeUnloadEvent) => {
      if (confirmedClearReload.current) {
        confirmedClearReload.current = false;
        return;
      }
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => window.removeEventListener("beforeunload", warnBeforeUnload);
  }, [confirmedClearReload, warnOnUnload]);
  const active = tools.find((tool) => tool.id === activeTool) ?? tools[0];
  const toolTitle = React.useCallback((tool: ToolDefinition) => resolveToolTitle(tool, lang, copy[lang]), [lang]);
  const favoriteOrder = normalizeSavedTools(favoriteTools);
  const favoriteIds = new Set(favoriteOrder);
  const activeIsFavorite = favoriteIds.has(activeTool);
  const toggleFavoriteTool = (tool: ToolId) => {
    const canonical = canonicalToolId(tool);
    if (canonical === "home") return;
    setFavoriteTools((items) => {
      const normalized = normalizeSavedTools(items);
      return normalized.includes(canonical) ? normalized.filter((item) => item !== canonical) : [canonical, ...normalized].slice(0, maxRecentTools);
    });
  };
  const searchResults = React.useMemo(() => searchTools(visibleTools, query), [query]);
  const favoriteNavTools = favoriteOrder
    .map((id) => visibleTools.find((tool) => tool.id === id))
    .filter((tool): tool is ToolDefinition => Boolean(tool));
  const domainOrder: ToolCategory[] = ["analysis", "transform", "network"];
  const featuredItems = visibleTools.filter((tool) => tool.featured === true && !favoriteIds.has(tool.id));
  const domainGroups: SidebarToolGroup[] = domainOrder
    .map((category) => ({
      category,
      items: visibleTools.filter((tool) => tool.category === category && !tool.featured && !favoriteIds.has(tool.id))
    }))
    .filter((group) => group.items.length);
  const groupedTools: SidebarToolGroup[] = [
    ...(featuredItems.length ? [{ category: "featured" as const, items: featuredItems }] : []),
    ...domainGroups
  ];
  React.useEffect(() => {
    const onNavigate = (event: Event) => {
      const r = resolveCurrentRoute();
      const nextWorkspace = r.unknown ? null : routeToolOrHome(r.toolId);
      const leaving = currentOrigin.current;
      if (leaving?.source === nextWorkspace && leaving.sourceUrl === window.location.href) sourceToFocus.current = leaving;
      const focused = document.activeElement;
      const body = toolBodyRef.current;
      if (event.type === "popstate" && nextWorkspace !== displayedWorkspace.current
        && (focused === document.body || focused === body?.closest("main") || body?.contains(focused))) historyFocus.current = nextWorkspace;
      syncWorkspaceOrigin(nextWorkspace);
      if (isNarrowShell && displayedWorkspace.current !== nextWorkspace) setSidebarCollapsed(true);
      switchWorkspace(nextWorkspace);
      setRouteUnknown(r.unknown);
      setRouteTool(r.toolId);
      if (r.toolId) {
        rememberToolUse(r.toolId);
      }
    };
    window.addEventListener("popstate", onNavigate);
    window.addEventListener("hashchange", onNavigate);
    return () => {
      window.removeEventListener("popstate", onNavigate);
      window.removeEventListener("hashchange", onNavigate);
    };
  }, [displayedWorkspace, isNarrowShell, setSidebarCollapsed, switchWorkspace, syncWorkspaceOrigin]);

  return {
    activeTool,
    active,
    routeUnknown,
    toolBodyRef,
    rememberWorkspaceFocus,
    getWorkspaceFocus,
    toolTitle,
    recentTools,
    retainedTools,
    openToolOrder,
    openToolRecency,
    returnWorkspace: workspaceOrigin?.source ?? null,
    returnFromWorkspace: workspaceOrigin ? () => window.history.back() : undefined,
    dirtyTools,
    sessionDataTools,
    setWorkspaceRetention,
    workspaceActivity,
    setWorkspaceActivity,
    pendingToolClose,
    setPendingToolClose,
    setActiveTool,
    setToolDirty,
    closeWorkspace,
    closeAllWorkspaces,
    closeToolsNow,
    toggleFavoriteTool,
    activeIsFavorite,
    favoriteNavTools,
    groupedTools,
    searchResults,
  };
}
