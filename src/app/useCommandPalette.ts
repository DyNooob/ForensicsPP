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
import { getToolTitle, visibleTools, type ToolId } from "../config/app";
import { copy } from "../i18n";
import { searchScore, toolSearchScore } from "../utils/toolSearch";
import type { AppCommand, Lang } from "../models";

export function useCommandPalette({
  activeTool,
  lang,
  sidebarCollapsed,
  setSidebarCollapsed,
  detailsExpanded,
  setDetailsExpanded,
  activeIsFavorite,
  onToggleFavorite,
  caseNotesCount,
  setActiveTool,
  setReporterOpen,
  setThemeMode,
  enabled,
  settingsOpen,
  setSettingsOpen,
}: {
  activeTool: ToolId;
  lang: Lang;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: React.Dispatch<React.SetStateAction<boolean>>;
  detailsExpanded: boolean;
  setDetailsExpanded: React.Dispatch<React.SetStateAction<boolean>>;
  activeIsFavorite: boolean;
  onToggleFavorite: (tool: ToolId) => void;
  caseNotesCount: number;
  setActiveTool: (id: ToolId) => void;
  setReporterOpen: React.Dispatch<React.SetStateAction<boolean>>;
  setThemeMode: (mode: "dark" | "light" | "auto") => void;
  enabled: boolean;
  settingsOpen: boolean;
  setSettingsOpen: React.Dispatch<React.SetStateAction<boolean>>;
}) {
  const t = copy[lang];
  const [commandOpen, setCommandOpen] = React.useState(false);
  const [commandQuery, setCommandQuery] = React.useState("");
  const [settingsStartPage, setSettingsStartPage] = React.useState<"appearance" | "storage">("appearance");
  const commandTriggerRef = React.useRef<HTMLElement | null>(null);
  const focusAfterCloseRef = React.useRef<HTMLElement | null>(null);
  const commandOpenedAtRef = React.useRef(0);
  const detailsToggleLabel = detailsExpanded ? (lang === "zh" ? "精简" : "Compact") : (lang === "zh" ? "详情" : "Details");

  const openSettingsPanel = React.useCallback((page: "appearance" | "storage" = "appearance") => {
    setSettingsStartPage(page);
    setSettingsOpen(true);
  }, [setSettingsOpen]);

  const openCommandPalette = React.useCallback((trigger?: HTMLElement) => {
    if (!enabled || commandOpen) return;
    commandOpenedAtRef.current = performance.now();
    commandTriggerRef.current = trigger ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    setCommandOpen(true);
  }, [commandOpen, enabled]);

  const closeCommandPalette = (focusTarget = commandTriggerRef.current) => {
    focusAfterCloseRef.current = focusTarget;
    commandTriggerRef.current = null;
    setCommandOpen(false);
    setCommandQuery("");
  };

  React.useLayoutEffect(() => {
    if (commandOpen) return;
    const target = focusAfterCloseRef.current;
    focusAfterCloseRef.current = null;
    if (target?.isConnected && !target.closest("[inert]") && target.getClientRects().length) {
      target.focus({ preventScroll: true });
    } else if (target) {
      document.getElementById("main-content")?.focus({ preventScroll: true });
    }
  }, [commandOpen]);

  const shouldIgnoreBackdropClick = React.useCallback(() => (
    performance.now() - commandOpenedAtRef.current < 220
  ), []);

  const filteredCommands = React.useMemo<AppCommand[]>(() => {
    if (!commandOpen) return [];
    const toolCommands = visibleTools.map((tool) => ({
      score: toolSearchScore(tool, commandQuery),
      command: {
        id: `tool:${tool.id}`,
        group: t.commandGroupTools,
        label: getToolTitle(tool, lang, t),
        hint: t[tool.desc],
        run: () => setActiveTool(tool.id)
      }
    }));
    const actionCommands: Array<AppCommand & { keywords: string }> = [
      {
        id: "action:settings",
        group: t.commandGroupActions,
        label: t.openSettings,
        hint: t.settings,
        keywords: "settings preference 设置 主题",
        run: () => openSettingsPanel()
      },
      {
        id: "action:report",
        group: t.commandGroupActions,
        label: t.openReport,
        hint: `${caseNotesCount} ${t.reportItems}`,
        keywords: "report notes evidence case report 报告 笔记 案件",
        run: () => setReporterOpen(true)
      },
      {
        id: "action:sidebar",
        group: t.commandGroupActions,
        label: t.toggleSidebarCommand,
        hint: sidebarCollapsed ? t.expandSidebar : t.collapseSidebar,
        keywords: "sidebar collapse expand navigation nav 侧栏 折叠 展开",
        run: () => setSidebarCollapsed(!sidebarCollapsed)
      },
      {
        id: "action:details",
        group: t.commandGroupActions,
        label: t.toggleDetailsCommand,
        hint: detailsToggleLabel,
        keywords: "details compact advanced detailed 精简 详细",
        run: () => {
          if (activeTool !== "home") setDetailsExpanded(!detailsExpanded);
        }
      },
      {
        id: "action:favorite",
        group: t.commandGroupActions,
        label: activeIsFavorite ? t.removeFavorite : t.addFavorite,
        hint: t.favoriteTools,
        keywords: "favorite favorites pin unpin 收藏 固定",
        run: () => onToggleFavorite(activeTool)
      },
      {
        id: "action:clear",
        group: t.commandGroupActions,
        label: t.clearWorkspace,
        hint: t.clearLocalCache,
        keywords: "clear reset cache localStorage indexedDB 清空 缓存 本地工作区",
        run: () => openSettingsPanel("storage")
      },
      {
        id: "theme:dark",
        group: t.commandGroupActions,
        label: t.themeDarkCommand,
        hint: t.themeMode,
        keywords: "theme dark 黑暗",
        run: () => setThemeMode("dark")
      },
      {
        id: "theme:light",
        group: t.commandGroupActions,
        label: t.themeLightCommand,
        hint: t.themeMode,
        keywords: "theme light 明亮",
        run: () => setThemeMode("light")
      },
      {
        id: "theme:auto",
        group: t.commandGroupActions,
        label: t.themeAutoCommand,
        hint: t.themeMode,
        keywords: "theme auto system follow 系统 自动",
        run: () => setThemeMode("auto")
      },
    ];
    return [...toolCommands, ...actionCommands
      .filter((command) => activeTool !== "home" || !["action:details", "action:favorite"].includes(command.id))
      .map((command) => ({
        command,
        score: searchScore(commandQuery, {
          names: [command.label],
          keywords: command.keywords.split(" "),
          descriptions: [command.hint],
        }),
      }))]
      .filter(({ score }) => score >= 0)
      .sort((a, b) => b.score - a.score)
      .map(({ command }) => command);
  }, [activeIsFavorite, activeTool, caseNotesCount, commandOpen, commandQuery, detailsExpanded, detailsToggleLabel, lang, onToggleFavorite, openSettingsPanel, setActiveTool, setDetailsExpanded, setReporterOpen, setSidebarCollapsed, setThemeMode, sidebarCollapsed, t]);

  React.useEffect(() => {
    const handleKeydown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        if (!enabled) return;
        event.preventDefault();
        openCommandPalette();
        return;
      }
      if (commandOpen) return;
      const target = event.target as HTMLElement | null;
      const isEditableTarget = Boolean(target?.closest("input, textarea, select, [contenteditable='true']"));
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "b" && !isEditableTarget) {
        event.preventDefault();
        setSidebarCollapsed((value) => !value);
        return;
      }
      if ((event.metaKey || event.ctrlKey) && event.key === "." && !isEditableTarget && activeTool !== "home") {
        event.preventDefault();
        setDetailsExpanded((value) => !value);
        return;
      }
      if (event.key === "Escape" && settingsOpen) {
        setSettingsOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeydown);
    return () => window.removeEventListener("keydown", handleKeydown);
  }, [activeTool, commandOpen, enabled, openCommandPalette, setDetailsExpanded, setSettingsOpen, setSidebarCollapsed, settingsOpen]);

  const runCommand = (command: AppCommand) => {
    command.run();
    if (command.id.startsWith("tool:")) closeCommandPalette(document.getElementById("main-content"));
    else closeCommandPalette();
  };

  return {
    commandOpen,
    closeCommandPalette,
    runCommand,
    commandQuery,
    setCommandQuery,
    openSettingsPanel,
    settingsStartPage,
    openCommandPalette,
    shouldIgnoreBackdropClick,
    filteredCommands,
  };
}
