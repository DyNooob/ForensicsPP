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
import type { ToolId } from "../config/app";
import { useStoredState } from "../utils/storage";
import { isBooleanValue } from "../utils/appGuards";

export const narrowShellMedia = "(max-width: 1120px)";

export function useShellLayout() {
  const [query, setQuery] = React.useState("");
  const [desktopSidebarCollapsed, setDesktopSidebarCollapsed] = useStoredState("app.sidebarCollapsed", false, isBooleanValue);
  const [narrowSidebarCollapsed, setNarrowSidebarCollapsed] = React.useState(true);
  const [isNarrowShell, setIsNarrowShell] = React.useState(() => {
    if (typeof window === "undefined") return false;
    return window.matchMedia(narrowShellMedia).matches;
  });
  const [detailsExpanded, setDetailsExpanded] = React.useState(false);
  const sidebarCollapsed = isNarrowShell ? narrowSidebarCollapsed : desktopSidebarCollapsed;
  const setSidebarCollapsed = isNarrowShell ? setNarrowSidebarCollapsed : setDesktopSidebarCollapsed;

  React.useEffect(() => {
    const media = window.matchMedia(narrowShellMedia);
    const handleChange = () => {
      setIsNarrowShell(media.matches);
      setNarrowSidebarCollapsed(true);
    };
    handleChange();
    media.addEventListener("change", handleChange);
    return () => media.removeEventListener("change", handleChange);
  }, []);

  return { query, setQuery, sidebarCollapsed, setSidebarCollapsed, isNarrowShell, detailsExpanded, setDetailsExpanded };
}

export function useSidebarFocus({ drawerOpen, collapsed, activeTool, blocked }: {
  drawerOpen: boolean;
  collapsed: boolean;
  activeTool: ToolId;
  blocked: boolean;
}) {
  const sidebarRef = React.useRef<HTMLElement>(null);
  const mainRef = React.useRef<HTMLElement>(null);
  const lastFocus = React.useRef<"sidebar" | "launcher" | null>(null);
  const directorySelection = React.useRef(false);
  const previous = React.useRef({ drawerOpen, collapsed, activeTool });

  const focusSelectedTool = () => {
    // The work area remains inert until the drawer closes, even when selecting the current tool.
    if (drawerOpen) directorySelection.current = true;
    else mainRef.current?.focus({ preventScroll: true });
  };

  // Remember the focus owner before inert or a breakpoint removes the focused control.
  const handleWorkbenchFocus: React.FocusEventHandler<HTMLElement> = (event) => {
    lastFocus.current = sidebarRef.current?.contains(event.target) ? "sidebar"
      : event.target.matches(".top-menu-toggle") ? "launcher" : null;
  };

  React.useLayoutEffect(() => {
    const before = previous.current;
    previous.current = { drawerOpen, collapsed, activeTool };
    const selectedFromDrawer = !drawerOpen && directorySelection.current;
    if (selectedFromDrawer) directorySelection.current = false;
    if (blocked || (before.drawerOpen === drawerOpen && before.collapsed === collapsed)) return;

    if (before.drawerOpen && !drawerOpen && (selectedFromDrawer || before.activeTool !== activeTool)) {
      mainRef.current?.focus({ preventScroll: true });
    } else if (drawerOpen || (!collapsed && lastFocus.current === "launcher")) {
      sidebarRef.current?.querySelector<HTMLButtonElement>(".sidebar-toggle")?.focus({ preventScroll: true });
    } else if (collapsed && (before.drawerOpen || lastFocus.current === "sidebar")) {
      mainRef.current?.querySelector<HTMLButtonElement>(".top-menu-toggle")?.focus({ preventScroll: true });
    }
  }, [activeTool, blocked, collapsed, drawerOpen]);

  return { sidebarRef, mainRef, handleWorkbenchFocus, focusSelectedTool };
}
