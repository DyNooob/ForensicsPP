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

import { copyText } from "./utils/clipboard";
import React from "react";
import { setUiLang, UiLanguageContext } from "./uiLang";
import { ConfigProvider, Modal, Spin, theme as antdTheme } from "antd";
import { SettingOutlined } from "@ant-design/icons";
import { CommandPalette } from "./components/CommandPalette";
import { ClipboardFeedback } from "./components/ClipboardFeedback";
import { EvidenceInbox, type EvidenceInboxScope } from "./components/EvidenceInbox";
import { WorkbenchImport, type EvidenceImportSelection, type WorkbenchFilePicker } from "./components/ClipboardImport";
import { ToolHost } from "./components/ToolHost";
import { ToolErrorBoundary } from "./components/ToolErrorBoundary";
import { Sidebar } from "./components/Sidebar";
import { Topbar } from "./components/Topbar";
import { focusWorkspaceTab, WorkspaceTabs } from "./components/WorkspaceTabs";
import { describeBackgroundWorkspaces } from "./core/runtime/workspaceActivity";
import { LegalConsentModal } from "./components/LegalConsentModal";
import { getToolDefinitionById, legalVersion, appVersion, appReleaseDate, releaseDownloadUrl, buildHash, buildBranch, type ToolId } from "./config/app";
import { copy } from "./i18n";
import { useStoredState } from "./utils/storage";
import { isLangValue } from "./utils/appGuards";
import type { Lang, OpenWorkspace } from "./models";
import { useStaleVersion } from "./app/useStaleVersion";
import { useAppearance } from "./app/useAppearance";
import { useShellLayout, useSidebarFocus } from "./app/useShellLayout";
import { useToolNavigation } from "./app/useToolNavigation";
import { useServiceWorker } from "./app/useServiceWorker";
import { useLegalConsent } from "./app/useLegalConsent";
import { useCacheClear } from "./app/useCacheClear";
import { useCaseReport } from "./app/useCaseReport";
import { discardPendingHomeToolDraft, HomeDraftReviewContext, type HomeDraftReview } from "./app/useHomeToolDraft";
import { restoreWorkbenchFocus, useCommandPalette } from "./app/useCommandPalette";
import { useWorkbenchBootstrap } from "./app/useWorkbenchBootstrap";
import { toolToShareUrl, isPreview } from "./core/routeAdapter";
import { NotFound } from "./components/NotFound";

const SettingsContent = React.lazy(() => import("./components/SettingsContent"));
const CaseReporter = React.lazy(() => import("./features/reporter/CaseReporter").then((module) => ({ default: module.CaseReporter })));

export function App() {
  const [lang, setLang] = useStoredState<Lang>("app.lang", "zh", isLangValue);
  const [statusHost, setStatusHost] = React.useState<HTMLDivElement | null>(null);
  const [settingsOpen, setSettingsOpen] = React.useState(false);
  const { cacheClearArmed, cacheClearError, cacheClearBusy, confirmedClearReload, clearLocalWorkspace } = useCacheClear(settingsOpen);
  const settingsVisible = settingsOpen || cacheClearBusy;
  const { query, setQuery, sidebarCollapsed, setSidebarCollapsed, isNarrowShell, detailsExpanded, setDetailsExpanded } = useShellLayout();
  const { activeTool, active, routeUnknown, toolBodyRef, rememberWorkspaceFocus, getWorkspaceFocus,
    toolTitle, recentTools, retainedTools, openToolOrder, openToolRecency, dirtyTools, sessionDataTools, setWorkspaceRetention,
    workspaceActivity, setWorkspaceActivity, pendingToolClose, setPendingToolClose, setActiveTool, setToolDirty,
    closeWorkspace, closeAllWorkspaces, closeToolsNow, toggleFavoriteTool, activeIsFavorite, favoriteNavTools,
    groupedTools, searchResults, returnWorkspace, returnFromWorkspace } = useToolNavigation({ isNarrowShell, setSidebarCollapsed, query, lang, confirmedClearReload });
  const [incomingText, setIncomingText] = React.useState<(HomeDraftReview & { trigger: HTMLElement | null }) | null>(null);
  const incomingTextFocus = React.useRef<{ tool: ToolId; trigger: HTMLElement | null } | null>(null);
  const draftDestination = React.useRef<ToolId | null>(null);
  React.useLayoutEffect(() => {
    const next = routeUnknown ? null : activeTool;
    const previous = draftDestination.current;
    draftDestination.current = next;
    // Leaving during a lazy mount or storage restore cancels that delivery.
    if (previous && previous !== next) discardPendingHomeToolDraft(previous);
  }, [activeTool, routeUnknown]);
  const reviewHomeDraft = React.useCallback((review: HomeDraftReview) => {
    const focused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setIncomingText({ ...review, trigger: getWorkspaceFocus(review.tool) ?? focused });
  }, [getWorkspaceFocus]);
  const reviewingInput = incomingText?.tool === activeTool && !routeUnknown;
  React.useEffect(() => {
    if (incomingText && !reviewingInput) setIncomingText(null);
  }, [incomingText, reviewingInput]);
  const returnWorkspaceDefinition = returnWorkspace ? getToolDefinitionById(returnWorkspace) : null;
  const openWorkspaces = React.useMemo<OpenWorkspace[]>(() => openToolOrder.flatMap(id => {
    const tool = getToolDefinitionById(id);
    if (id === "home" || !tool) return [];
    const changes = id === "sqlite" ? "unexported" : "draft";
    return [{ id, title: toolTitle(tool), unsaved: dirtyTools.includes(id) ? changes : undefined,
      activity: workspaceActivity.get(id), sessionData: sessionDataTools.includes(id) }];
  }), [dirtyTools, openToolOrder, sessionDataTools, toolTitle, workspaceActivity]);
  const closingWorkspaces = pendingToolClose ? openWorkspaces.filter(tool =>
    pendingToolClose.dirty.includes(tool.id) || pendingToolClose.running.includes(tool.id)) : [];
  const closingDrafts = pendingToolClose?.dirty.some(id => id !== "sqlite");
  const closingUnexported = pendingToolClose?.dirty.includes("sqlite");
  const workspacesByUse = React.useMemo(() => {
    const byId = new Map(openWorkspaces.map(workspace => [workspace.id, workspace]));
    return openToolRecency.flatMap(id => {
      const workspace = byId.get(id);
      return workspace ? [workspace] : [];
    });
  }, [openWorkspaces, openToolRecency]);
  const workspaceCloseConfirmed = React.useRef(false);
  const workspaceCloseFocus = React.useRef<((confirmed: boolean) => void) | null>(null);
  const closeWorkspaceFromSettings = (request: () => boolean, focus: () => void) => {
    if (request()) workspaceCloseFocus.current = focus;
    else requestAnimationFrame(focus);
  };
  const { themeMode, setThemeMode, resolvedThemeColor, appliedTheme, displayThemeColor, applyThemeColor, resetThemeAppearance } = useAppearance();
  const { acceptedLegalVersion, setAcceptedLegalVersion } = useLegalConsent();
  const legalConsentRequired = acceptedLegalVersion !== legalVersion;
  const [reporterOpen, setReporterOpen] = React.useState(false);
  const reportTriggerRef = React.useRef<HTMLElement | null>(null);
  const openReporter = React.useCallback((trigger: HTMLElement | null) => {
    reportTriggerRef.current = trigger;
    setReporterOpen(true);
  }, []);
  const [toolLinkMessage, setToolLinkMessage] = React.useState("");
  const [evidenceInboxOpen, setEvidenceInboxOpen] = React.useState(false);
  const [evidenceReview, setEvidenceReview] = React.useState<EvidenceImportSelection | null>(null);
  const [evidenceScope, setEvidenceScope] = React.useState<EvidenceInboxScope>("all");
  const [evidenceDestination, setEvidenceDestination] = React.useState<{ tool: ToolId; scope: EvidenceInboxScope } | null>(null);
  const evidenceReturnFocus = React.useRef<HTMLElement | null>(null);
  const showEvidenceInbox = (trigger: HTMLElement | null, scope: EvidenceInboxScope) => {
    evidenceReturnFocus.current = trigger ?? document.getElementById("main-content");
    setEvidenceScope(scope);
    setEvidenceInboxOpen(true);
  };
  const openEvidenceInbox = (trigger: HTMLElement | null, selection?: EvidenceImportSelection) => {
    if (selection && selection !== evidenceReview) {
      setEvidenceDestination(null);
      setEvidenceReview(selection);
    }
    showEvidenceInbox(trigger, selection ? "import" : "all");
  };
  React.useEffect(() => {
    if (evidenceDestination && !openToolOrder.includes(evidenceDestination.tool)) setEvidenceDestination(null);
  }, [openToolOrder, evidenceDestination]);
  const reportLaunchContext = React.useRef({ tool: activeTool, blocked: false });
  const openReportFromTool = (trigger: HTMLElement, tool: typeof activeTool) => {
    const current = reportLaunchContext.current;
    if (current.blocked || current.tool !== tool) {
      setToolLinkMessage(copy[lang].reportItemSaved);
    } else {
      openReporter(trigger);
    }
  };
  const { reportAddBusy, cancelReportAdd, caseNotes, unreadableCaseNoteCount, setCaseNotes, caseReportMeta, setCaseReportMeta, defaultExportFormat, setDefaultExportFormat, autoSaveEvidence, setAutoSaveEvidence, addCurrentToolToReport, updateCaseNote, deleteCaseNote, clearCaseNotes } = useCaseReport({ activeTool, active, lang, openReporter: openReportFromTool, setToolLinkMessage });
  const filePicker = React.useRef<WorkbenchFilePicker>(null);
  const chooseFiles = React.useCallback<WorkbenchFilePicker>((trigger, mode) => filePicker.current?.(trigger, mode), []);
  const { commandOpen, commandMode, closeCommandPalette, runCommand, commandQuery, setCommandQuery, openSettingsPanel, restoreSettingsFocus, settingsStartPage, openCommandPalette, openWorkspacePalette, shouldIgnoreBackdropClick, filteredCommands } = useCommandPalette({
    activeTool, openWorkspaces: workspacesByUse, getWorkspaceFocus, lang, sidebarCollapsed, setSidebarCollapsed, detailsExpanded, setDetailsExpanded,
    onCloseWorkspace: (tool, trigger) => {
      const returnTo = openToolRecency.filter(id => id !== tool).at(-1) ?? "home";
      if (closeWorkspace(tool, returnTo)) {
        workspaceCloseFocus.current = () => restoreWorkbenchFocus(trigger.disabled
          ? trigger.closest(".workspace-picker")?.querySelector<HTMLElement>(".command-search") ?? null
          : trigger);
      }
    },
    caseNotesCount: caseNotes.length, setActiveTool, openReporter, setThemeMode, setSettingsOpen, chooseFiles,
    activeIsFavorite, onToggleFavorite: toggleFavoriteTool,
    enabled: !legalConsentRequired && !settingsVisible && !reporterOpen && !evidenceInboxOpen && !pendingToolClose && !reviewingInput,
  });
  const otherDialogOpen = commandOpen || legalConsentRequired || settingsVisible || reporterOpen || evidenceInboxOpen || Boolean(pendingToolClose);
  const incomingTextOpen = reviewingInput && !otherDialogOpen;
  const workbenchInert = otherDialogOpen || incomingTextOpen;
  const sidebarDrawerOpen = isNarrowShell && !sidebarCollapsed;
  const contentInert = workbenchInert || sidebarDrawerOpen;
  const { sidebarRef, mainRef, handleWorkbenchFocus, focusSelectedTool } = useSidebarFocus({
    drawerOpen: sidebarDrawerOpen,
    collapsed: sidebarCollapsed,
    activeTool,
    blocked: workbenchInert,
  });
  React.useLayoutEffect(() => {
    reportLaunchContext.current = { tool: activeTool, blocked: workbenchInert };
  }, [activeTool, workbenchInert]);

  const t = copy[lang];
  const resolveIncomingText = (replace: boolean) => {
    if (!incomingText || !incomingTextOpen) return;
    incomingTextFocus.current = { tool: incomingText.tool, trigger: incomingText.trigger };
    setIncomingText(null);
    if (replace) incomingText.apply();
  };
  const backgroundActivityId = React.useId();
  const backgroundNotice = describeBackgroundWorkspaces(openWorkspaces.flatMap(({ id, activity }) =>
    id !== activeTool && activity ? [activity] : []), t);
  const backgroundActivity = backgroundNotice && { ...backgroundNotice, descriptionId: backgroundActivityId };
  const evidenceReturnAction = !routeUnknown && !returnWorkspaceDefinition && evidenceDestination?.tool === activeTool ? {
    label: evidenceDestination.scope === "import" ? t.evidenceReturnToImport : t.evidenceReturnToInbox,
    text: evidenceDestination.scope === "import" ? t.evidenceImportList : t.evidenceInbox,
    launcher: "evidence-return",
    onReturn: (trigger: HTMLElement) => showEvidenceInbox(trigger, evidenceDestination.scope),
  } : undefined;
  const workspaceReturnAction = returnWorkspaceDefinition && returnFromWorkspace ? {
    label: t.workspaceReturnTo.replace("{name}", () => toolTitle(returnWorkspaceDefinition)),
    launcher: "workspace-return",
    onReturn: returnFromWorkspace,
  } : evidenceReturnAction;
  React.useEffect(() => { setUiLang(lang); }, [lang]);
  const { showStaleBanner, dismissStaleBanner } = useStaleVersion();

  useWorkbenchBootstrap({
    active,
    activeTool,
    lang,
    detailsExpanded,
    setDetailsExpanded,
    toolLinkMessage,
    setToolLinkMessage,
  });
  useServiceWorker();

  const copyCurrentToolLink = () => {
    const url = toolToShareUrl(activeTool, window.location.origin);
    void copyText(url, { feedback: false }).then((copied) => setToolLinkMessage(copied ? t.toolLinkCopied : url));
  };

  // Preview policy + shareable locale link support.
  React.useEffect(() => {
    if (isPreview()) {
      // Belt-and-suspenders: make sure crawlers never index the preview.
      const existing = document.querySelector('meta[name="robots"]') as HTMLMetaElement | null;
      const content = "noindex,nofollow,noarchive";
      if (existing) existing.content = content;
      else {
        const m = document.createElement("meta");
        m.name = "robots";
        m.content = content;
        document.head.appendChild(m);
      }
    }
    const langParam = new URLSearchParams(window.location.search).get("lang");
    if (langParam === "zh" || langParam === "en") setLang(langParam);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return <UiLanguageContext.Provider value={lang}>
    <ConfigProvider
      button={{ autoInsertSpace: false }}
      theme={{
        algorithm: appliedTheme === "dark" ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm,
        cssVar: { key: "forensicspp" },
        token: {
          colorPrimary: displayThemeColor,
          colorTextLightSolid: appliedTheme === "dark" ? "#0f1822" : "#ffffff",
          colorBgElevated: appliedTheme === "dark" ? "#202e3d" : "#ffffff",
          colorBgSpotlight: appliedTheme === "dark" ? "#2a3a4b" : "#ffffff",
          colorBorderSecondary: appliedTheme === "dark" ? "#2e4154" : "#d8e0e8",
          borderRadius: 6,
          fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans SC', sans-serif",
          fontSize: 14,
          controlHeight: 38,
          controlHeightSM: 34,
          colorBgContainer: appliedTheme === "dark" ? "#182330" : "#ffffff",
          colorBgLayout: appliedTheme === "dark" ? "#0f1722" : "#f5f7fa",
          colorBorder: appliedTheme === "dark" ? "#2e4154" : "#d8e0e8",
          colorText: appliedTheme === "dark" ? "#e7edf5" : "#162130",
          colorTextPlaceholder: appliedTheme === "dark" ? "#afc0d2" : "#637180",
          colorTextSecondary: appliedTheme === "dark" ? "#a6b8ca" : "#66768a"
        },
        components: {
          Button: {
            borderRadius: 6,
            controlHeight: 38,
            controlHeightSM: 34,
            defaultBorderColor: appliedTheme === "dark" ? "#2e4154" : "#d8e0e8",
            defaultColor: appliedTheme === "dark" ? "#e7edf5" : "#162130",
            defaultBg: appliedTheme === "dark" ? "#182330" : "#ffffff"
          },
          Input: {
            borderRadius: 6,
            activeBorderColor: displayThemeColor,
            hoverBorderColor: displayThemeColor
          },
          Segmented: {
            trackBg: appliedTheme === "dark" ? "#182330" : "#f3f6fa",
            itemColor: appliedTheme === "dark" ? "#a6b8ca" : "#617285",
            itemHoverColor: appliedTheme === "dark" ? "#e7edf5" : "#162130",
            itemHoverBg: appliedTheme === "dark" ? "rgba(255,255,255,0.04)" : "#ffffff",
            itemSelectedBg: appliedTheme === "dark" ? "rgba(255,255,255,0.06)" : "#ffffff",
            itemSelectedColor: appliedTheme === "dark" ? "#e7edf5" : "#162130"
          },
          Card: {
            borderRadiusLG: 8
          },
          Modal: {
            borderRadiusLG: 10
          }
        }
      }}
    >
    <div
      className={[
        "workbench-shell",
        workbenchInert ? "overlay-open" : "",
        sidebarCollapsed ? "sidebar-collapsed" : "",
        isNarrowShell ? "shell-narrow" : ""
      ].filter(Boolean).join(" ")}
      onFocusCapture={handleWorkbenchFocus}
    >
      <span className="workspace-activity-status" id={backgroundActivityId} role="status">{backgroundActivity?.description}</span>
      {!contentInert && <a className="skip-link" href="#main-content" onClick={(event) => {
        event.preventDefault();
        mainRef.current?.focus({ preventScroll: true });
      }}>{t.skipToContent}</a>}
      <aside
        className="tool-sidebar"
        id="workbench-sidebar"
        ref={sidebarRef}
        inert={sidebarCollapsed || workbenchInert}
        role={sidebarDrawerOpen ? "dialog" : undefined}
        aria-modal={sidebarDrawerOpen || undefined}
        aria-label={sidebarDrawerOpen ? t.toolDirectory : undefined}
        onKeyDown={(event) => {
          if (!sidebarDrawerOpen || event.defaultPrevented || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
          if (event.key === "Escape") {
            event.preventDefault();
            setSidebarCollapsed(true);
          } else if (event.key === "Tab") {
            const first = event.currentTarget.querySelector<HTMLAnchorElement>(".brand");
            const last = event.currentTarget.querySelector<HTMLButtonElement>(".sidebar-footer button:last-child");
            if (event.target !== (event.shiftKey ? first : last)) return;
            event.preventDefault();
            (event.shiftKey ? last : first)?.focus();
          }
        }}
      >
        <Sidebar
          t={t}
          query={query}
          onQueryChange={setQuery}
          collapsed={sidebarCollapsed}
          onToggleCollapsed={() => setSidebarCollapsed(!sidebarCollapsed)}
          favoriteNavTools={favoriteNavTools}
          groupedTools={groupedTools}
          searchResults={searchResults}
          activeTool={activeTool}
          onSelectTool={(id) => {
            setActiveTool(id);
            focusSelectedTool();
          }}
          onOpenCommandPalette={openCommandPalette}
          onOpenSettings={(trigger) => openSettingsPanel("appearance", trigger)}
          toolTitle={toolTitle}
        />
      </aside>
      {sidebarDrawerOpen && (
        <button
          className="sidebar-scrim"
          type="button"
          inert={workbenchInert}
          tabIndex={-1}
          aria-label={t.collapseSidebar}
          onClick={() => setSidebarCollapsed(true)}
        />
      )}

      <main className="tool-main" id="main-content" ref={mainRef} tabIndex={-1} inert={contentInert}>
        <div className="app-top-region">
          <Topbar
          t={t}
          lang={lang}
          active={active}
          activeTool={activeTool}
          toolTitle={toolTitle}
          collapsed={sidebarCollapsed}
          sidebarIsDrawer={isNarrowShell}
          onToggleCollapsed={() => setSidebarCollapsed(!sidebarCollapsed)}
          toolLinkMessage={toolLinkMessage}
          onCopyLink={copyCurrentToolLink}
          activeIsFavorite={activeIsFavorite}
          onToggleFavorite={() => toggleFavoriteTool(activeTool)}
          reportAddBusy={reportAddBusy}
          caseNotesCount={caseNotes.length}
          onAddToReport={addCurrentToolToReport}
          onOpenSettings={(trigger) => openSettingsPanel("appearance", trigger)}
          onOpenCommandPalette={openCommandPalette}
          onOpenWorkspaces={openWorkspaces.length ? openWorkspacePalette : undefined}
          chooseFiles={chooseFiles}
          backgroundActivity={backgroundActivity}
          onOpenEvidenceInbox={openEvidenceInbox}
          workspaceReturn={workspaceReturnAction}
          onSetLang={setLang}
        />
        <WorkspaceTabs workspaces={openWorkspaces} activeTool={routeUnknown ? null : activeTool} t={t} backgroundActivity={backgroundActivity}
          onSelect={(tool, resumeFrom) => setActiveTool(tool, { resumeFrom })}
          onClose={(tool, returnTo, trigger) => {
            if (closeWorkspace(tool, returnTo)) {
              workspaceCloseFocus.current = confirmed => {
                if (confirmed) focusWorkspaceTab(returnTo);
                else restoreWorkbenchFocus(trigger, ["workspaces", "toolbar-more"]);
              };
            }
          }} onOpenWorkspaces={openWorkspacePalette}
          returnToOrigin={workspaceReturnAction} />

        {isPreview() && (
          <div
            className="app-stale-banner app-preview-banner"
            role="status"
            aria-label={t.previewBadgeTitle.replace("{version}", appVersion).replace("{hash}", buildHash).replace("{branch}", buildBranch)}
          >
            <span className="app-stale-banner__icon" aria-hidden="true">⚠</span>
            <span className="app-stale-banner__text">
              <strong>{t.previewBadge}</strong>{" "}
              {t.previewBadgeTitle
                .replace("{version}", appVersion)
                .replace("{hash}", buildHash)
                .replace("{branch}", buildBranch)}{" "}
              <a href={releaseDownloadUrl} target="_blank" rel="noreferrer">{t.previewBannerLink}</a>
            </span>
          </div>
        )}

        {showStaleBanner && (
          <div
            className="app-stale-banner"
            role="alert"
          >
            <span className="app-stale-banner__icon" aria-hidden="true">⚠</span>
            <span className="app-stale-banner__text">
              <strong>{t.staleVersionTitle}</strong>{" "}
              {t.staleVersionBody.replace("{version}", appVersion).replace("{date}", appReleaseDate)}{" "}
              <a href={releaseDownloadUrl} target="_blank" rel="noreferrer" onClick={dismissStaleBanner}>
                {t.staleVersionDownload}
              </a>
            </span>
            <button
              type="button"
              className="app-stale-banner__close"
              aria-label={t.dismissNotice}
              onClick={dismissStaleBanner}
            >
              ×
            </button>
          </div>
        )}

        </div>

        <section ref={toolBodyRef} onFocusCapture={rememberWorkspaceFocus}
          className={detailsExpanded || activeTool === "home" ? "tool-body" : "tool-body compact-results"}>
          {routeUnknown && <NotFound onGoHome={() => setActiveTool("home")} t={t} lang={lang} />}
          <HomeDraftReviewContext.Provider value={reviewHomeDraft}>
            {retainedTools.map((mountedTool) => (
              <ToolHost key={mountedTool} toolId={mountedTool} active={!routeUnknown && mountedTool === activeTool} t={t} lang={lang} recentTools={recentTools} setActiveTool={setActiveTool} setToolDirty={setToolDirty}
                setWorkspaceRetention={setWorkspaceRetention} setWorkspaceActivity={setWorkspaceActivity} chooseFiles={chooseFiles} />
            ))}
          </HomeDraftReviewContext.Provider>
        </section>
        <div className="workbench-status" ref={setStatusHost} />
      </main>

      <WorkbenchImport
        picker={filePicker}
        statusHost={statusHost}
        activeTool={activeTool}
        english={lang === "en"}
        enabled={!contentInert}
        onSelectTool={setActiveTool}
        onOpenFiles={openEvidenceInbox}
      />

      <LegalConsentModal
        t={t}
        open={legalConsentRequired}
        onAccept={() => setAcceptedLegalVersion(legalVersion)}
      />

      <Modal open={incomingTextOpen} centered width={440} destroyOnHidden className="structured-value-modal workspace-input-review"
        title={t.workspaceReplaceInput.replace("{name}", () => toolTitle(active))}
        okText={t.workspaceUseNewInput} cancelText={t.workspaceKeepInput}
        okButtonProps={{ danger: true }} cancelButtonProps={{ autoFocus: true }}
        maskClosable={false} focusTriggerAfterClose={false} closable={{ "aria-label": t.close }}
        onCancel={() => resolveIncomingText(false)} onOk={() => resolveIncomingText(true)}
        afterClose={() => {
          const focus = incomingTextFocus.current;
          incomingTextFocus.current = null;
          if (focus?.tool === activeTool && !otherDialogOpen) {
            restoreWorkbenchFocus(focus.trigger, ["workspace-return", "toolbar-more"]);
          }
        }}>
        <p>{t.workspaceReplaceInputDetail}</p>
      </Modal>

      <Modal
        open={Boolean(pendingToolClose)}
        centered
        width={440}
        zIndex={1100}
        title={closingDrafts ? t.workspaceDiscardDraft : closingUnexported ? t.workspaceUnexported : t.workspaceStopOnClose}
        okText={t.workspaceCloseAnyway}
        cancelText={t.workspaceCancelClose}
        okButtonProps={{ danger: true }}
        cancelButtonProps={{ autoFocus: true }}
        closable={{ "aria-label": t.close }}
        maskClosable={false}
        focusTriggerAfterClose={false}
        onCancel={() => setPendingToolClose(null)}
        onOk={() => {
          if (!pendingToolClose) return;
          const { tools, returnTo } = pendingToolClose;
          workspaceCloseConfirmed.current = true;
          setPendingToolClose(null);
          closeToolsNow(tools, returnTo);
        }}
        afterClose={() => {
          const restoreFocus = workspaceCloseFocus.current;
          const confirmed = workspaceCloseConfirmed.current;
          workspaceCloseFocus.current = null;
          workspaceCloseConfirmed.current = false;
          restoreFocus?.(confirmed);
        }}
      >
        {closingWorkspaces.length > 0 && <ul>{closingWorkspaces.map(tool => <li key={tool.id}>{tool.title}</li>)}</ul>}
        {!!pendingToolClose?.running.length && <p>{t.workspaceStopOnCloseDetail}</p>}
        {closingDrafts && <p>{t.workspaceDiscardDraftDetail}</p>}
        {closingUnexported && <p>{t.workspaceUnexportedDetail}</p>}
      </Modal>

      <Modal
        className="reporter-panel"
        title={t.caseReporter}
        footer={null}
        open={reporterOpen}
        centered
        destroyOnHidden
        transitionName=""
        maskTransitionName=""
        focusTriggerAfterClose={false}
        onCancel={() => {
          cancelReportAdd();
          setReporterOpen(false);
        }}
        afterClose={() => {
          restoreWorkbenchFocus(reportTriggerRef.current);
          reportTriggerRef.current = null;
        }}
        closable={{ "aria-label": t.close }}
      >
        <ToolErrorBoundary fallback={
          <div className="workbench-dialog-state" role="alert">
            <strong>{t.reportLoadFailed}</strong>
            <p>{t.dialogLoadRecovery}</p>
          </div>
        }>
          <React.Suspense fallback={
            <div className="workbench-dialog-state" role="status">
              <Spin size="small" />
              <span>{t.reportLoading}</span>
            </div>
          }>
            <CaseReporter
              notes={caseNotes}
              unreadableNoteCount={unreadableCaseNoteCount}
              meta={caseReportMeta}
              t={t}
              defaultExportFormat={defaultExportFormat}
              onMetaChange={setCaseReportMeta}
              onUpdateNote={updateCaseNote}
              onDeleteNote={deleteCaseNote}
              onClear={clearCaseNotes}
              onImport={(bundle) => {
                cancelReportAdd();
                setCaseNotes(bundle.notes);
                setCaseReportMeta(bundle.meta);
              }}
            />
          </React.Suspense>
        </ToolErrorBoundary>
      </Modal>

      <Modal
        className="settings-modal"
        open={settingsVisible}
        centered
        width={920}
        keyboard={!cacheClearBusy && !pendingToolClose}
        closable={!cacheClearBusy && !pendingToolClose}
        maskClosable={!cacheClearBusy && !pendingToolClose}
        transitionName=""
        maskTransitionName=""
        title={<div className="settings-dialog-title"><SettingOutlined aria-hidden="true" /><span>{t.settings}</span><small>Forensics++</small></div>}
        footer={null}
        onCancel={() => setSettingsOpen(false)}
        focusTriggerAfterClose={false}
        afterClose={restoreSettingsFocus}
      >
        <ToolErrorBoundary fallback={
          <div className="workbench-dialog-state" role="alert">
            <strong>{t.settingsLoadFailed}</strong>
            <p>{t.dialogLoadRecovery}</p>
          </div>
        }>
          <React.Suspense fallback={
            <div className="workbench-dialog-state" role="status">
              <Spin size="small" />
              <span>{t.settingsLoading}</span>
            </div>
          }>
            <SettingsContent
              open={settingsVisible}
              startPage={settingsStartPage}
              lang={lang}
              t={t}
              themeMode={themeMode}
              themeColor={resolvedThemeColor}
              cacheClearArmed={cacheClearArmed}
              cacheClearError={cacheClearError}
              cacheClearBusy={cacheClearBusy}
              workspaceClosePending={Boolean(pendingToolClose)}
              onThemeModeChange={setThemeMode}
              onThemeColorChange={applyThemeColor}
              onResetAppearance={resetThemeAppearance}
              onClearWorkspace={clearLocalWorkspace}
              defaultExportFormat={defaultExportFormat}
              onDefaultExportFormatChange={setDefaultExportFormat}
              autoSaveEvidence={autoSaveEvidence}
              onAutoSaveEvidenceChange={setAutoSaveEvidence}
              openTools={openWorkspaces.map(tool => ({ ...tool, active: tool.id === activeTool }))}
              onCloseTool={(tool, focus) => closeWorkspaceFromSettings(() => closeWorkspace(tool), focus)}
              onCloseAllTools={(focus) => closeWorkspaceFromSettings(closeAllWorkspaces, focus)}
            />
          </React.Suspense>
        </ToolErrorBoundary>
      </Modal>
      {commandOpen && (
        <CommandPalette
          key={commandMode}
          workspaceMode={commandMode === "workspaces"}
          blocked={Boolean(pendingToolClose)}
          t={t}
          query={commandQuery}
          commands={filteredCommands}
          onQueryChange={setCommandQuery}
          onClose={() => closeCommandPalette()}
          shouldIgnoreBackdropClose={shouldIgnoreBackdropClick}
          onRun={runCommand}
        />
      )}

      <EvidenceInbox
        open={evidenceInboxOpen}
        scope={evidenceScope}
        reviewSelection={evidenceReview?.keys ?? null}
        unreadableEntries={evidenceReview?.unreadable ?? 0}
        onScopeChange={setEvidenceScope}
        onClearReview={() => {
          setEvidenceReview(null);
          setEvidenceScope("all");
          setEvidenceDestination(null);
        }}
        onClose={() => setEvidenceInboxOpen(false)}
        onAfterClose={() => {
          const target = evidenceReturnFocus.current;
          evidenceReturnFocus.current = null;
          const focusedDialog = document.activeElement?.closest('[role="dialog"][aria-modal="true"]');
          if (target && !focusedDialog?.getClientRects().length) restoreWorkbenchFocus(target, ["evidence", "toolbar-more"]);
        }}
        t={t}
        lang={lang}
        onOpenTool={(toolId) => {
          evidenceReturnFocus.current = mainRef.current;
          setEvidenceDestination({ tool: toolId, scope: evidenceScope });
          setEvidenceInboxOpen(false);
          setActiveTool(toolId);
        }}
      />

    </div>
    <ClipboardFeedback workspace={activeTool} statusHost={statusHost} workbenchActive={!contentInert} t={t} />
    </ConfigProvider>
  </UiLanguageContext.Provider>;
}
