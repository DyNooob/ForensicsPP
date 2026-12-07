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
import { searchScore, scoreTools } from "../utils/toolSearch";
import type { AppCommand, Lang, OpenWorkspace } from "../models";
import { workspaceActivityLabel, workspaceUnsavedLabel } from "../core/runtime/workspaceActivity";
import type { WorkbenchFilePicker } from "../components/ClipboardImport";
import { canChooseFolder } from "../utils/droppedFiles";

type PaletteMode = "catalog" | "workspaces";
type PaletteFocusTarget = HTMLElement | null | (() => HTMLElement | null);
type WorkbenchShortcut = "catalog" | "workspaces" | "open-files" | "sidebar" | "details";

export function getWorkbenchShortcut(event: KeyboardEvent): WorkbenchShortcut | null {
  if (event.defaultPrevented || event.isComposing || event.keyCode === 229 || event.altKey
    || event.getModifierState("AltGraph") || event.ctrlKey === event.metaKey) return null;
  const key = event.key.toLowerCase();
  if (key === "k") return event.shiftKey ? "workspaces" : "catalog";
  if (event.shiftKey) return null;
  if (key === "o") return "open-files";
  if (key === "b") return "sidebar";
  if (key === ".") return "details";
  return null;
}

export function useCommandPalette({
  activeTool,
  openWorkspaces,
  getWorkspaceFocus,
  onCloseWorkspace,
  lang,
  sidebarCollapsed,
  setSidebarCollapsed,
  detailsExpanded,
  setDetailsExpanded,
  activeIsFavorite,
  onToggleFavorite,
  caseNotesCount,
  setActiveTool,
  openReporter,
  setThemeMode,
  enabled,
  setSettingsOpen,
  chooseFiles,
}: {
  activeTool: ToolId;
  openWorkspaces: readonly OpenWorkspace[];
  getWorkspaceFocus: (tool: ToolId) => HTMLElement | null;
  onCloseWorkspace: (tool: ToolId, trigger: HTMLButtonElement) => void;
  lang: Lang;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: React.Dispatch<React.SetStateAction<boolean>>;
  detailsExpanded: boolean;
  setDetailsExpanded: React.Dispatch<React.SetStateAction<boolean>>;
  activeIsFavorite: boolean;
  onToggleFavorite: (tool: ToolId) => void;
  caseNotesCount: number;
  setActiveTool: (id: ToolId) => void;
  openReporter: (trigger: HTMLElement | null) => void;
  setThemeMode: (mode: "dark" | "light" | "auto") => void;
  enabled: boolean;
  setSettingsOpen: React.Dispatch<React.SetStateAction<boolean>>;
  chooseFiles: WorkbenchFilePicker;
}) {
  const t = copy[lang];
  const [commandOpen, setCommandOpen] = React.useState(false);
  const [commandMode, setCommandMode] = React.useState<PaletteMode>("catalog");
  const [commandQuery, setCommandQuery] = React.useState("");
  const [settingsStartPage, setSettingsStartPage] = React.useState<"appearance" | "storage">("appearance");
  const commandTriggerRef = React.useRef<HTMLElement | null>(null);
  const settingsTriggerRef = React.useRef<HTMLElement | null>(null);
  const focusAfterCloseRef = React.useRef<{ target: PaletteFocusTarget; alternatives?: string[] } | null>(null);
  const commandOpenedAtRef = React.useRef(0);
  const detailsToggleLabel = detailsExpanded ? (lang === "zh" ? "精简" : "Compact") : (lang === "zh" ? "详情" : "Details");

  const openSettingsPanel = React.useCallback((page: "appearance" | "storage" = "appearance", trigger?: HTMLElement) => {
    settingsTriggerRef.current = trigger ?? commandTriggerRef.current
      ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    setSettingsStartPage(page);
    setSettingsOpen(true);
  }, [setSettingsOpen]);

  const restoreSettingsFocus = () => {
    restoreWorkbenchFocus(settingsTriggerRef.current);
    settingsTriggerRef.current = null;
  };

  const openPalette = React.useCallback((mode: PaletteMode, trigger?: HTMLElement) => {
    if (!enabled) return;
    if (!commandOpen) {
      commandOpenedAtRef.current = performance.now();
      commandTriggerRef.current = trigger ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
      setCommandOpen(true);
    }
    if (!commandOpen || commandMode !== mode) {
      setCommandMode(mode);
      setCommandQuery("");
    }
  }, [commandMode, commandOpen, enabled]);
  const openCommandPalette = React.useCallback((trigger?: HTMLElement) => openPalette("catalog", trigger), [openPalette]);
  const openWorkspacePalette = React.useCallback((trigger?: HTMLElement) => openPalette("workspaces", trigger), [openPalette]);

  const closeCommandPalette = React.useCallback((focusTarget: PaletteFocusTarget = commandTriggerRef.current) => {
    const alternatives = commandMode === "workspaces" && focusTarget === commandTriggerRef.current
      ? ["workspaces", "toolbar-more"] : undefined;
    focusAfterCloseRef.current = { target: focusTarget, alternatives };
    commandTriggerRef.current = null;
    setCommandOpen(false);
    setCommandQuery("");
  }, [commandMode]);

  React.useLayoutEffect(() => {
    if (commandOpen) return;
    const focus = focusAfterCloseRef.current;
    focusAfterCloseRef.current = null;
    if (focus) restoreWorkbenchFocus(typeof focus.target === "function" ? focus.target() : focus.target, focus.alternatives);
  }, [commandOpen]);

  const shouldIgnoreBackdropClick = React.useCallback(() => (
    performance.now() - commandOpenedAtRef.current < 220
  ), []);

  const filteredCommands = React.useMemo<AppCommand[]>(() => {
    if (!commandOpen) return [];
    if (commandMode === "workspaces") {
      // Surface background activity while keeping recency within each group.
      const workspaces: OpenWorkspace[] = [...openWorkspaces].reverse();
      const current = workspaces.find(workspace => workspace.id === activeTool);
      const activityPriority = ({ activity }: OpenWorkspace) => activity?.state === "running" ? 2 : activity ? 1 : 0;
      const candidates = workspaces.filter(workspace => workspace !== current)
        .sort((a, b) => activityPriority(b) - activityPriority(a));
      if (current) candidates.push(current);
      candidates.push({ id: "home", title: t.home });
      const catalogScores = new Map(scoreTools(visibleTools, commandQuery).map(({ tool, score }) => [tool.id, score]));
      return candidates.map((workspace) => {
        const { id, title, unsaved, activity, sessionData } = workspace;
        const status = workspaceActivityLabel(activity, t);
        const hint = [id === activeTool ? t.currentWorkspace : "", workspaceUnsavedLabel(unsaved, t, true), status,
          sessionData && t.workspaceSessionData].filter(Boolean).join(" · ");
        return {
          score: Math.max(catalogScores.get(id) ?? -1, searchScore(commandQuery, { names: [title], keywords: [id], descriptions: [hint] })),
          command: {
            id: `workspace:${id}`,
            toolId: id,
            group: t.openWorkspaces,
            label: title,
            hint,
            run: () => setActiveTool(id),
            ...(activity?.state === "running" ? { stopTask: {
              label: (activity.count ? t.workspaceStopNamedTasks : t.workspaceStopNamedTask).replace("{name}", () => title),
              buttonLabel: activity.count ? t.workspaceStopAllTasks : t.workspaceStopTask,
              run: activity.cancel,
            } } : {}),
            ...(id === "home" ? {} : { close: {
              label: t.closeWorkspace.replace("{name}", () => title),
              run: (trigger: HTMLButtonElement) => onCloseWorkspace(id, trigger),
            } }),
          }
        };
      }).filter(({ score }) => score >= 0).sort((a, b) => b.score - a.score).map(({ command }) => command);
    }
    const toolCommands = scoreTools(visibleTools, commandQuery).map(({ tool, score }) => ({
      score,
      command: {
        id: `tool:${tool.id}`,
        toolId: tool.id,
        group: t.commandGroupTools,
        label: getToolTitle(tool, lang, t),
        hint: t[tool.desc],
        run: () => setActiveTool(tool.id)
      }
    }));
    const actionCommands: Array<AppCommand & { keywords: string }> = [
      {
        id: "action:open-files",
        group: t.commandGroupActions,
        label: t.workbenchOpenFiles,
        hint: "Ctrl/⌘+O",
        keywords: "open file choose files import evidence 打开文件 选择文件 导入",
        run: () => chooseFiles(commandTriggerRef.current, "files"),
      },
      ...(canChooseFolder() ? [{
        id: "action:open-folder",
        group: t.commandGroupActions,
        label: t.evidenceChooseFolder,
        hint: "",
        keywords: "open folder directory import evidence 打开文件夹 导入目录",
        run: () => chooseFiles(commandTriggerRef.current, "folder"),
      }] : []),
      ...(openWorkspaces.length ? [{
        id: "action:workspaces",
        group: t.commandGroupActions,
        label: t.openWorkspaces,
        hint: "Ctrl/⌘+Shift+K",
        keywords: "tabs tab workspaces switch 切换 工作区 已打开 标签",
        run: () => openWorkspacePalette(),
      }] : []),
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
        run: () => openReporter(commandTriggerRef.current)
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
  }, [activeIsFavorite, activeTool, caseNotesCount, chooseFiles, commandMode, commandOpen, commandQuery, detailsExpanded, detailsToggleLabel, lang, onCloseWorkspace, onToggleFavorite, openReporter, openSettingsPanel, openWorkspacePalette, openWorkspaces, setActiveTool, setDetailsExpanded, setSidebarCollapsed, setThemeMode, sidebarCollapsed, t]);

  React.useEffect(() => {
    const handleKeydown = (event: KeyboardEvent) => {
      const shortcut = enabled ? getWorkbenchShortcut(event) : null;
      if (!shortcut) return;
      // The sidebar and palette are workbench destinations. Tool and settings
      // dialogs keep the keyboard while they are visible, even during focus changes.
      const dialogs = document.querySelectorAll('[role="dialog"][aria-modal="true"]:not(.tool-sidebar, .command-panel)');
      if (Array.from(dialogs).some(dialog => dialog.getClientRects().length > 0)) return;
      if (shortcut === "catalog" || shortcut === "workspaces") {
        event.preventDefault();
        if (!event.repeat) {
          if (shortcut === "workspaces") openWorkspacePalette();
          else openCommandPalette();
        }
        return;
      }
      if (shortcut === "open-files") {
        event.preventDefault();
        if (event.repeat) return;
        const sidebarOpen = Boolean(document.querySelector('.tool-sidebar[aria-modal="true"]'));
        const focused = document.activeElement;
        const trigger = sidebarOpen ? document.querySelector<HTMLElement>(".tool-topbar .top-menu-toggle")
          : commandOpen ? commandTriggerRef.current
          : focused instanceof HTMLElement && focused !== document.body ? focused : null;
        if (sidebarOpen) setSidebarCollapsed(true);
        if (commandOpen) closeCommandPalette(trigger);
        chooseFiles(trigger, "files");
        return;
      }
      if (commandOpen) return;
      const target = event.target;
      if (target instanceof HTMLElement && (target.isContentEditable || target.closest("input, textarea, select"))) return;
      if (shortcut === "details" && activeTool === "home") return;
      event.preventDefault();
      if (event.repeat) return;
      if (shortcut === "sidebar") setSidebarCollapsed(value => !value);
      else setDetailsExpanded(value => !value);
    };
    window.addEventListener("keydown", handleKeydown);
    return () => window.removeEventListener("keydown", handleKeydown);
  }, [activeTool, chooseFiles, closeCommandPalette, commandOpen, enabled, openCommandPalette, openWorkspacePalette, setDetailsExpanded, setSidebarCollapsed]);

  const runCommand = (command: AppCommand, keyboard: boolean) => {
    command.run();
    if (command.id === "action:workspaces") return;
    const tool = command.toolId;
    if (!tool) closeCommandPalette();
    else if (keyboard) {
      // Resolve the control after showing the workspace at its saved scroll position.
      closeCommandPalette(() => getWorkspaceFocus(tool));
    } else closeCommandPalette(document.getElementById("main-content"));
  };

  return {
    commandOpen,
    commandMode,
    closeCommandPalette,
    runCommand,
    commandQuery,
    setCommandQuery,
    openSettingsPanel,
    restoreSettingsFocus,
    settingsStartPage,
    openCommandPalette,
    openWorkspacePalette,
    shouldIgnoreBackdropClick,
    filteredCommands,
  };
}

export function canRestoreFocus(target: HTMLElement) {
  return Boolean(target.isConnected && target !== document.body && !target.matches(":disabled")
    && !target.closest("[inert], [hidden]") && target.getClientRects().length && getComputedStyle(target).visibility === "visible");
}

export function restoreWorkbenchFocus(target: HTMLElement | null, alternatives: readonly string[] = []) {
  if (target && canRestoreFocus(target)) {
    target.focus({ preventScroll: true });
    return;
  }
  const keys = [target?.dataset.workbenchLauncher, ...alternatives].filter(Boolean);
  if (keys.length) {
    const launchers = [...document.querySelectorAll<HTMLElement>("[data-workbench-launcher]")];
    for (const key of keys) {
      const visible = launchers.find(launcher => launcher.dataset.workbenchLauncher === key && canRestoreFocus(launcher));
      if (visible) {
        visible.focus({ preventScroll: true });
        return;
      }
    }
  }
  document.getElementById("main-content")?.focus({ preventScroll: true });
}
