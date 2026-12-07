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
import { PasteButton, type WorkbenchFilePicker } from "./ClipboardImport";
import { Drawer } from "antd";
import { ArrowLeftOutlined, EllipsisOutlined, FileAddOutlined, FolderOpenOutlined, InboxOutlined, LinkOutlined, MenuFoldOutlined, MenuUnfoldOutlined, QuestionCircleOutlined, SearchOutlined, SettingOutlined, StarFilled, StarOutlined, SwitcherOutlined } from "@ant-design/icons";
import { ASegmentedButton, ASegmentedGroup } from "./ui";
import { GithubIconButton } from "./GithubIconButton";
import { ClockHealth } from "./ClockHealth";
import { WorkspaceActivityBadge, type WorkspaceActivityIndicator } from "./WorkspaceActivityBadge";
import { useEvidenceInboxCount } from "../app/useEvidenceInbox";
import { getWorkbenchShortcut, restoreWorkbenchFocus } from "../app/useCommandPalette";
import { narrowShellMedia } from "../app/useShellLayout";
import type { ToolDefinition } from "../config/app";
import type { Translation } from "../i18n";
import type { Lang } from "../models";

const compactToolbarMedia = `${narrowShellMedia} and (max-height: 360px)`;

type TopbarProps = {
  t: Translation;
  lang: Lang;
  active: ToolDefinition;
  activeTool: string;
  toolTitle: (tool: ToolDefinition) => string;
  collapsed: boolean;
  sidebarIsDrawer: boolean;
  onToggleCollapsed: () => void;
  toolLinkMessage: string;
  onCopyLink: () => void;
  activeIsFavorite: boolean;
  onToggleFavorite: () => void;
  reportAddBusy: boolean;
  caseNotesCount: number;
  onAddToReport: (trigger: HTMLElement) => void;
  onOpenSettings: (trigger: HTMLElement) => void;
  onOpenCommandPalette: (trigger: HTMLElement) => void;
  onOpenWorkspaces?: (trigger: HTMLElement) => void;
  backgroundActivity?: WorkspaceActivityIndicator | null;
  chooseFiles: WorkbenchFilePicker;
  onOpenEvidenceInbox: (trigger: HTMLElement) => void;
  workspaceReturn?: { label: string; launcher: string; onReturn: (trigger: HTMLElement) => void };
  onSetLang: (lang: Lang) => void;
};

export function Topbar({
  t,
  lang,
  active,
  activeTool,
  toolTitle,
  collapsed,
  sidebarIsDrawer,
  onToggleCollapsed,
  toolLinkMessage,
  onCopyLink,
  activeIsFavorite,
  onToggleFavorite,
  reportAddBusy,
  caseNotesCount,
  onAddToReport,
  onOpenSettings,
  onOpenCommandPalette,
  onOpenWorkspaces,
  backgroundActivity,
  chooseFiles,
  onOpenEvidenceInbox,
  workspaceReturn,
  onSetLang
}: TopbarProps) {
  const [helpOpen, setHelpOpen] = React.useState(false);
  const [compact, setCompact] = React.useState(() => typeof window !== "undefined" && window.matchMedia(compactToolbarMedia).matches);
  const [moreOpen, setMoreOpen] = React.useState(false);
  const overflowId = React.useId();
  const moreButton = React.useRef<HTMLButtonElement>(null);
  const overflowPanel = React.useRef<HTMLDivElement>(null);
  const pendingPrimaryFocus = React.useRef<string | null>(null);
  const topbar = React.useRef<HTMLElement>(null);
  const evidenceCount = useEvidenceInboxCount();
  const title = toolTitle(active);

  React.useEffect(() => {
    setHelpOpen(false);
    setMoreOpen(false);
  }, [activeTool]);

  React.useEffect(() => {
    const media = window.matchMedia(compactToolbarMedia);
    const syncMode = () => {
      const focused = document.activeElement;
      if (topbar.current?.contains(focused)) {
        const primary = [".command-toggle", ".settings-toggle", ".clipboard-paste-button"].find(selector => focused?.matches(selector));
        if (primary || focused === moreButton.current) pendingPrimaryFocus.current = primary ?? ".command-toggle";
      }
      setMoreOpen(media.matches && Boolean(overflowPanel.current?.contains(focused)) && !pendingPrimaryFocus.current);
      setCompact(media.matches);
    };
    media.addEventListener("change", syncMode);
    return () => media.removeEventListener("change", syncMode);
  }, []);

  React.useLayoutEffect(() => {
    const selector = pendingPrimaryFocus.current;
    pendingPrimaryFocus.current = null;
    if (selector) restoreWorkbenchFocus(topbar.current?.querySelector<HTMLElement>(selector) ?? null);
  }, [compact]);

  React.useLayoutEffect(() => {
    if (!compact || !moreOpen) return;
    const panel = overflowPanel.current;
    if (!panel) return;
    const focused = document.activeElement;
    if (focused && panel.contains(focused)) {
      focused.scrollIntoView({ block: "nearest", inline: "nearest" });
      return;
    }
    panel.scrollTop = 0;
    panel.querySelector<HTMLElement>("button:not(:disabled), a[href]")?.focus({ preventScroll: true });
  }, [compact, moreOpen]);

  React.useEffect(() => {
    if (!compact || !moreOpen) return;
    const closeOnOutsidePointer = (event: PointerEvent) => {
      if (event.target instanceof Node && !overflowPanel.current?.contains(event.target) && !moreButton.current?.contains(event.target)) {
        setMoreOpen(false);
      }
    };
    document.addEventListener("pointerdown", closeOnOutsidePointer, true);
    return () => document.removeEventListener("pointerdown", closeOnOutsidePointer, true);
  }, [compact, moreOpen]);

  const closeMore = () => {
    setMoreOpen(false);
    moreButton.current?.focus({ preventScroll: true });
  };

  const actionTrigger = (trigger: HTMLElement) => compact ? moreButton.current ?? trigger : trigger;
  const searchButton = <button
    className="top-action-icon command-toggle"
    data-workbench-launcher="search"
    type="button"
    aria-label={t.findTools}
    title={t.findTools}
    aria-haspopup="dialog"
    aria-keyshortcuts="Control+K Meta+K"
    onClick={(event) => onOpenCommandPalette(event.currentTarget)}
  >
    <SearchOutlined aria-hidden="true" />
  </button>;
  const settingsButton = <button
    className="top-action-icon settings-toggle"
    data-workbench-launcher="settings"
    type="button"
    aria-label={t.settings}
    title={t.settings}
    aria-haspopup="dialog"
    onClick={(event) => onOpenSettings(event.currentTarget)}
  >
    <SettingOutlined aria-hidden="true" />
  </button>;
  const returnButton = workspaceReturn && <button type="button" className="top-action-icon top-workspace-return"
    data-workbench-launcher={workspaceReturn.launcher} aria-label={workspaceReturn.label} title={workspaceReturn.label}
    aria-haspopup={workspaceReturn.launcher === "evidence-return" ? "dialog" : undefined}
    onClick={event => workspaceReturn.onReturn(event.currentTarget)}>
    <ArrowLeftOutlined aria-hidden="true" />
  </button>;
  return (
    <>
    <header
      ref={topbar}
      className={`tool-topbar ${activeTool === "home" ? "home-topbar" : ""}${compact ? " has-compact-toolbar" : ""}`}
      onKeyDown={(event) => {
        if (!moreOpen) return;
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          closeMore();
        } else if (!event.repeat) {
          const shortcut = getWorkbenchShortcut(event.nativeEvent);
          if (shortcut === "catalog" || shortcut === "workspaces" || shortcut === "open-files") closeMore();
        }
      }}
      onBlur={(event) => {
        if (moreOpen && event.relatedTarget !== moreButton.current && !overflowPanel.current?.contains(event.relatedTarget)) setMoreOpen(false);
      }}
    >
      <div className="tool-topbar-frame">
        <button
          className="top-action-icon top-menu-toggle"
          type="button"
          aria-controls="workbench-sidebar"
          aria-expanded={!collapsed}
          aria-haspopup={sidebarIsDrawer ? "dialog" : undefined}
          aria-label={collapsed ? t.expandSidebar : t.collapseSidebar}
          title={collapsed ? t.expandSidebar : t.collapseSidebar}
          onClick={onToggleCollapsed}
        >
          {collapsed ? <MenuUnfoldOutlined aria-hidden="true" /> : <MenuFoldOutlined aria-hidden="true" />}
        </button>
        <div className="tool-title-block">
          {activeTool !== "home" && <span className="tool-kicker">{t[active.category]}</span>}
          {activeTool === "home"
            ? <strong className="page-title">{t.product}</strong>
            : <h1 className="page-title" title={title}>{title}</h1>}
          {activeTool !== "home" && <span className="tool-subtitle">{t[active.desc]}</span>}
          {toolLinkMessage && <span className="tool-link-feedback">{toolLinkMessage}</span>}
        </div>
        {compact && (
          <div className="top-compact-actions">
            {returnButton}
            <PasteButton english={lang === "en"} iconOnly />
            {searchButton}
            {settingsButton}
            <button
              ref={moreButton}
              className="top-action-icon top-more-toggle"
              data-workbench-launcher="toolbar-more"
              type="button"
              aria-label={t.moreToolbarActions}
              title={[t.moreToolbarActions, backgroundActivity?.description].filter(Boolean).join(" · ")}
              aria-describedby={backgroundActivity?.descriptionId}
              aria-expanded={moreOpen}
              aria-controls={overflowId}
              onClick={() => moreOpen ? closeMore() : setMoreOpen(true)}
            >
              <EllipsisOutlined aria-hidden="true" />
              <WorkspaceActivityBadge activity={backgroundActivity} />
            </button>
          </div>
        )}
        <div
          id={overflowId}
          ref={overflowPanel}
          className="top-actions"
          role={compact ? "group" : undefined}
          aria-label={compact ? t.moreToolbarActions : undefined}
          data-open={compact && moreOpen ? "" : undefined}
          onClickCapture={(event) => {
            if (!compact || !moreOpen || !(event.target instanceof Element)) return;
            const control = event.target.closest("button:not(:disabled), a[href]");
            if (control && event.currentTarget.contains(control)) closeMore();
          }}
        >
          {!compact && <PasteButton english={lang === "en"} iconOnly />}
          <ClockHealth lang={lang} />
          <div className="top-action-group">
            <button type="button" className="top-action-icon workbench-open-toggle"
              data-workbench-launcher="open-files" aria-label={t.workbenchOpenFiles} aria-keyshortcuts="Control+O Meta+O"
              aria-haspopup="dialog" title={`${t.workbenchOpenFiles} · Ctrl/⌘+O`}
              onClick={event => chooseFiles(actionTrigger(event.currentTarget), "files")}>
              <FolderOpenOutlined aria-hidden="true" />
              <span className="top-overflow-label">{t.workbenchOpenFiles}</span>
            </button>
            {onOpenWorkspaces && <button
              className="top-action-icon workspace-picker-toggle top-workspace-picker"
              type="button"
              data-workbench-launcher="workspaces"
              aria-label={t.openWorkspaces}
              aria-describedby={backgroundActivity?.descriptionId}
              title={[t.openWorkspaces, backgroundActivity?.description, "Ctrl/⌘+Shift+K"].filter(Boolean).join(" · ")}
              aria-haspopup="dialog"
              aria-keyshortcuts="Control+Shift+K Meta+Shift+K"
              onClick={(event) => onOpenWorkspaces(actionTrigger(event.currentTarget))}
            >
              <SwitcherOutlined aria-hidden="true" />
              <span className="top-overflow-label">{t.openWorkspaces}</span>
              <WorkspaceActivityBadge activity={backgroundActivity} />
            </button>}
            <GithubIconButton label={t.repositoryLabel} />
            {!compact && searchButton}
            <button
              className="top-action-icon evidence-toggle"
              data-workbench-launcher="evidence"
              type="button"
              aria-label={t.evidenceInbox}
              title={`${t.evidenceInbox}${evidenceCount ? ` · ${evidenceCount}` : ""}`}
              aria-haspopup="dialog"
              onClick={(event) => onOpenEvidenceInbox(actionTrigger(event.currentTarget))}
            >
              <InboxOutlined aria-hidden="true" />
              <span className="top-overflow-label">{t.evidenceInbox}</span>
              {evidenceCount > 0 && (
                <span className="top-action-count" aria-hidden="true">{evidenceCount > 99 ? "99+" : evidenceCount}</span>
              )}
            </button>
            {!compact && returnButton}
            {activeTool !== "home" && (
              <button
                className={activeIsFavorite ? "top-action-icon favorite-toggle active" : "top-action-icon favorite-toggle"}
                type="button"
                aria-label={t.addFavorite}
                aria-pressed={activeIsFavorite}
                title={activeIsFavorite ? t.removeFavorite : t.addFavorite}
                onClick={onToggleFavorite}
              >
                {activeIsFavorite ? <StarFilled aria-hidden="true" /> : <StarOutlined aria-hidden="true" />}
                <span className="top-overflow-label">{activeIsFavorite ? t.removeFavorite : t.addFavorite}</span>
              </button>
            )}
            {activeTool !== "home" && (
              <button
                className="top-action-icon link-toggle"
                type="button"
                aria-label={t.copyToolLink}
                title={t.copyToolLink}
                onClick={onCopyLink}
              >
                <LinkOutlined aria-hidden="true" />
                <span className="top-overflow-label">{t.copyToolLink}</span>
              </button>
            )}
            {activeTool !== "home" && (
              <button
                className="top-action-icon report-add-toggle"
                type="button"
                aria-label={t.addToReport}
                title={reportAddBusy ? t.reportHashingSource : `${t.addToReport}${caseNotesCount ? ` · ${caseNotesCount}` : ""}`}
                aria-busy={reportAddBusy}
                aria-haspopup="dialog"
                disabled={reportAddBusy}
                onClick={(event) => onAddToReport(actionTrigger(event.currentTarget))}
              >
                <FileAddOutlined aria-hidden="true" />
                <span className="top-overflow-label">{reportAddBusy ? t.reportHashingSource : t.addToReport}</span>
              </button>
            )}
            {activeTool !== "home" && active.help && (
              <button
                className="top-action-icon help-toggle"
                type="button"
                aria-label={t.toolHelp}
                title={t.toolHelp}
                onClick={() => setHelpOpen(true)}
              >
                <QuestionCircleOutlined aria-hidden="true" />
                <span className="top-overflow-label">{t.toolHelp}</span>
              </button>
            )}
            {!compact && settingsButton}
          </div>
          <div className="top-language-option">
            <span className="top-overflow-label">{t.language}</span>
            <ASegmentedGroup className="language-switch" value={lang} selects="single" aria-label={t.language}>
              <ASegmentedButton value="zh" onClick={() => onSetLang("zh")}>
                中文
              </ASegmentedButton>
              <ASegmentedButton value="en" onClick={() => onSetLang("en")}>
                EN
              </ASegmentedButton>
            </ASegmentedGroup>
          </div>
        </div>
      </div>
    </header>
    <Drawer
      title={title}
      open={helpOpen}
      onClose={() => setHelpOpen(false)}
      width={420}
      styles={{ body: { whiteSpace: "pre-wrap", lineHeight: 1.7 } }}
    >
      {active.featured && (
        <div className="help-meta">
          <span className="help-meta-label">{t.featured}</span>
          <span className="maturity-chip maturity-featured">★</span>
        </div>
      )}
      {active.maturity && (
        <div className="help-meta">
          <span className="help-meta-label">{t.maturityLabel}</span>
          <span className={`maturity-chip maturity-${active.maturity}`}>
            {active.maturity === "stable" ? t.maturityStable : active.maturity === "triage" ? t.maturityTriage : t.maturityExperimental}
          </span>
        </div>
      )}
      {active.validation && (
        <div className="help-meta">
          <span className="help-meta-label">{t.validationLabel}</span>
          <span className={`validation-chip validation-${active.validation}`}>
            {active.validation === "unvalidated" ? t.validationUnvalidated
              : active.validation === "unit-tested" ? t.validationUnitTested
              : active.validation === "fixture-validated" ? t.validationFixtureValidated
              : t.validationCrossValidated}
          </span>
        </div>
      )}
      {active.help?.[lang]}
    </Drawer>
    </>
  );
}
