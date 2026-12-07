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
import { ArrowLeftOutlined, CloseOutlined, HomeOutlined, SwitcherOutlined } from "@ant-design/icons";
import type { ToolId } from "../config/app";
import type { Translation } from "../i18n";
import type { OpenWorkspace } from "../models";
import { isPlainNavigationClick, toolToNavigationHref } from "../core/routeAdapter";
import { canRestoreFocus, restoreWorkbenchFocus } from "../app/useCommandPalette";
import { narrowShellMedia } from "../app/useShellLayout";
import { workspaceActivityLabel, workspaceUnsavedLabel } from "../core/runtime/workspaceActivity";
import { WorkspaceActivityBadge, type WorkspaceActivityIndicator } from "./WorkspaceActivityBadge";

const hiddenTabStripMedia = "(max-height: 240px)";
const workspaceLaunchers = ["workspaces", "toolbar-more"];
const tabNavigationKeys = new Set(["ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown", "Delete"]);
const returnControl = '[data-workbench-launcher="workspace-return"], [data-workbench-launcher="evidence-return"]';

export function focusWorkspaceTab(tool: ToolId | null) {
  const link = tool ? document.querySelector<HTMLElement>(`[data-workspace-link="${tool}"]`) : null;
  if (link?.getClientRects().length && !link.closest("[inert]")) link.focus();
  else restoreWorkbenchFocus(null, tool && document.querySelector(".workspace-tab-nav") ? workspaceLaunchers : []);
}

function revealTab(strip: HTMLElement, tab: Element) {
  const frame = strip.getBoundingClientRect();
  const bounds = tab.getBoundingClientRect();
  if (bounds.left < frame.left) strip.scrollLeft += bounds.left - frame.left;
  else if (bounds.right > frame.right) strip.scrollLeft += bounds.right - frame.right;
}

export function WorkspaceTabs({ workspaces, activeTool, t, backgroundActivity, returnToOrigin, onSelect, onClose, onOpenWorkspaces }: {
  workspaces: readonly OpenWorkspace[];
  activeTool: ToolId | null;
  t: Translation;
  backgroundActivity?: WorkspaceActivityIndicator | null;
  returnToOrigin?: { label: string; text?: string; launcher?: string; onReturn: (trigger: HTMLButtonElement) => void };
  onSelect: (tool: ToolId, resumeFrom?: HTMLAnchorElement) => void;
  onClose: (tool: ToolId, returnTo: ToolId, trigger: HTMLElement) => void;
  onOpenWorkspaces: (trigger: HTMLElement) => void;
}) {
  const scroller = React.useRef<HTMLUListElement>(null);
  const navigation = React.useRef<HTMLElement>(null);
  const count = workspaces.length;
  const hasWorkspaces = count > 0;

  React.useLayoutEffect(() => {
    const strip = scroller.current;
    const tab = strip?.querySelector<HTMLElement>(".workspace-tab.is-active");
    if (!strip || !tab) return;
    const showActive = () => {
      if (!strip.clientWidth) return;
      const focusedTab = strip.contains(document.activeElement) ? document.activeElement?.closest(".workspace-tab") : null;
      revealTab(strip, focusedTab ?? tab);
    };
    revealTab(strip, tab);
    const resize = new ResizeObserver(showActive);
    resize.observe(strip);
    resize.observe(tab);
    return () => resize.disconnect();
  }, [activeTool, t, count]);

  React.useEffect(() => {
    if (!hasWorkspaces) return;
    const media = window.matchMedia(hiddenTabStripMedia);
    const narrow = window.matchMedia(narrowShellMedia);
    let lastTabControl: HTMLElement | null = null;
    let fallback: Element | null = null;
    let frame = 0;
    const rememberFocus = (event: FocusEvent) => {
      if (!(event.target instanceof HTMLElement) || event.target === document.body) return;
      if (navigation.current?.contains(event.target) || event.target.matches(returnControl)) lastTabControl = event.target;
      else if (event.target !== fallback) lastTabControl = null;
    };
    const clearOnPointer = (event: PointerEvent) => {
      if (event.target instanceof Element && !navigation.current?.contains(event.target) && !event.target.closest(returnControl)) lastTabControl = null;
    };
    const syncVisibility = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const nav = navigation.current;
        const focused = document.activeElement;
        if (!nav || nav.closest("[inert]")) return;
        if (lastTabControl?.matches(returnControl) && (focused === lastTabControl || focused === document.body)
          && !canRestoreFocus(lastTabControl)) {
          restoreWorkbenchFocus(lastTabControl, workspaceLaunchers);
          return;
        }
        if (media.matches && (nav.contains(focused) || (lastTabControl && focused === document.body))) {
          const previous = lastTabControl ?? (focused instanceof HTMLElement ? focused : null);
          restoreWorkbenchFocus(null, workspaceLaunchers);
          fallback = document.activeElement;
          lastTabControl = previous;
        } else if (!media.matches && fallback && !fallback.getClientRects().length
          && (focused === fallback || focused === document.body)) {
          restoreWorkbenchFocus(lastTabControl?.isConnected ? lastTabControl : nav.querySelector<HTMLElement>(".workspace-picker-toggle"));
          const restoredTab = document.activeElement?.closest(".workspace-tab");
          if (restoredTab && scroller.current?.contains(restoredTab)) revealTab(scroller.current, restoredTab);
          fallback = null;
        }
      });
    };
    document.addEventListener("focusin", rememberFocus);
    document.addEventListener("pointerdown", clearOnPointer);
    media.addEventListener("change", syncVisibility);
    narrow.addEventListener("change", syncVisibility);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener("focusin", rememberFocus);
      document.removeEventListener("pointerdown", clearOnPointer);
      media.removeEventListener("change", syncVisibility);
      narrow.removeEventListener("change", syncVisibility);
    };
  }, [hasWorkspaces]);

  if (!hasWorkspaces) return null;
  const tabs: OpenWorkspace[] = [{ id: "home", title: t.home }, ...workspaces];
  return <nav className="workspace-tab-nav" ref={navigation} aria-label={t.openWorkspaces}>
    <div className="workspace-tab-frame">
    {returnToOrigin && <button className="top-action-icon workspace-return" type="button" data-workspace-return data-workbench-launcher={returnToOrigin.launcher}
      aria-label={returnToOrigin.label} title={returnToOrigin.label} aria-haspopup={returnToOrigin.launcher === "evidence-return" ? "dialog" : undefined}
      onClick={event => returnToOrigin.onReturn(event.currentTarget)}>
      <ArrowLeftOutlined aria-hidden="true" /><span>{returnToOrigin.text ?? t.workspaceReturn}</span>
    </button>}
    <ul className="workspace-tabs" ref={scroller} onKeyDown={(event) => {
      if (!(event.target instanceof HTMLAnchorElement) || !tabNavigationKeys.has(event.key)
        || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.nativeEvent.isComposing) return;
      if (event.key === "Delete") {
        const close = event.target.closest(".workspace-tab")?.querySelector<HTMLButtonElement>(".workspace-tab-close");
        if (close) {
          event.preventDefault();
          if (!event.repeat) close.click();
        }
        return;
      }
      const links = [...event.currentTarget.querySelectorAll<HTMLAnchorElement>(".workspace-tab-link")];
      const index = links.indexOf(event.target);
      if (index < 0) return;
      let next = index;
      if (event.key === "Home") next = 0;
      else if (event.key === "End") next = links.length - 1;
      else {
        const direction = event.key === "ArrowLeft" || event.key === "PageUp" ? -1 : 1;
        next = Math.max(0, Math.min(links.length - 1, index + direction));
        if (event.key === "PageUp" || event.key === "PageDown") {
          const start = event.target.getBoundingClientRect().left;
          const limit = event.currentTarget.clientWidth;
          while (links[next + direction] && Math.abs(links[next + direction].getBoundingClientRect().left - start) <= limit) {
            next += direction;
          }
        }
      }
      event.preventDefault();
      const target = links[next];
      target.focus({ preventScroll: true });
      revealTab(event.currentTarget, target.closest(".workspace-tab") ?? target);
    }}>
      {tabs.map(({ id, title, unsaved, activity, sessionData }, index) => {
        const current = id === activeTool;
        const returnTo = tabs[index + 1]?.id ?? tabs[index - 1]?.id ?? "home";
        const status = workspaceActivityLabel(activity, t);
        const fullTitle = [title, workspaceUnsavedLabel(unsaved, t), status, sessionData && t.workspaceSessionData].filter(Boolean).join(" · ");
        const closeLabel = t.closeWorkspace.replace("{name}", () => title);
        return <li key={id} className={current ? "workspace-tab is-active" : "workspace-tab"} data-workspace-tab={id}>
          <a className="workspace-tab-link" data-workspace-link={id} href={toolToNavigationHref(id)}
            aria-current={current ? "page" : undefined} title={fullTitle} aria-label={unsaved || status || sessionData ? fullTitle : undefined}
            aria-keyshortcuts={id === "home" ? undefined : "Delete"}
            onClick={(event) => {
              if (!isPlainNavigationClick(event)) return;
              event.preventDefault();
              onSelect(id, event.detail === 0 ? event.currentTarget : undefined);
            }}>
            {id === "home" && <HomeOutlined aria-hidden="true" />}
            <span className="workspace-tab-title">{title}</span>
            {unsaved && <span className="workspace-tab-unsaved" aria-hidden="true">{workspaceUnsavedLabel(unsaved, t, true)}</span>}
            {status && <span className="workspace-tab-activity" data-activity={activity?.state} aria-hidden="true">{status}</span>}
          </a>
          {id !== "home" && <button className="workspace-tab-close" type="button" aria-label={closeLabel} title={closeLabel}
            onClick={event => {
              const button = event.currentTarget;
              const focused = document.activeElement;
              const trigger = event.detail === 0 && focused instanceof HTMLElement
                && focused.closest(".workspace-tab") === button.closest(".workspace-tab") ? focused : button;
              if (!unsaved && activity?.state !== "running") focusWorkspaceTab(workspaces.length > 1 ? returnTo : null);
              onClose(id, returnTo, trigger);
            }}><CloseOutlined aria-hidden="true" /></button>}
        </li>;
      })}
    </ul>
      <button className="top-action-icon workspace-picker-toggle" type="button"
        data-workbench-launcher="workspaces"
        aria-label={t.openWorkspaces} aria-describedby={backgroundActivity?.descriptionId}
        title={[t.openWorkspaces, backgroundActivity?.description, "Ctrl/⌘+Shift+K"].filter(Boolean).join(" · ")}
        aria-haspopup="dialog" aria-keyshortcuts="Control+Shift+K Meta+Shift+K"
        onClick={(event) => onOpenWorkspaces(event.currentTarget)}>
        <SwitcherOutlined aria-hidden="true" />
        <WorkspaceActivityBadge activity={backgroundActivity} />
      </button>
    </div>
  </nav>;
}
