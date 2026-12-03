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
import { PasteButton } from "./ClipboardImport";
import { Drawer } from "antd";
import { FileAddOutlined, InboxOutlined, LinkOutlined, MenuFoldOutlined, MenuUnfoldOutlined, QuestionCircleOutlined, SearchOutlined, SettingOutlined, StarFilled, StarOutlined } from "@ant-design/icons";
import { ASegmentedButton, ASegmentedGroup } from "./ui";
import { GithubIconButton } from "./GithubIconButton";
import { ClockHealth } from "./ClockHealth";
import { useEvidenceInbox } from "../app/useEvidenceInbox";
import type { ToolDefinition } from "../config/app";
import type { Translation } from "../i18n";
import type { Lang } from "../models";

type TopbarProps = {
  t: Translation;
  lang: Lang;
  active: ToolDefinition;
  activeTool: string;
  toolTitle: (tool: ToolDefinition) => string;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  toolLinkMessage: string;
  onCopyLink: () => void;
  activeIsFavorite: boolean;
  onToggleFavorite: () => void;
  reportAddBusy: boolean;
  caseNotesCount: number;
  onAddToReport: () => void;
  onOpenSettings: () => void;
  onOpenCommandPalette: (trigger: HTMLElement) => void;
  onOpenEvidenceInbox: () => void;
  onSetLang: (lang: Lang) => void;
};

export function Topbar({
  t,
  lang,
  active,
  activeTool,
  toolTitle,
  collapsed,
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
  onOpenEvidenceInbox,
  onSetLang
}: TopbarProps) {
  const [helpOpen, setHelpOpen] = React.useState(false);
  React.useEffect(() => setHelpOpen(false), [activeTool]);
  const { count: evidenceCount } = useEvidenceInbox();
  return (
    <>
    <header className={`tool-topbar ${activeTool === "home" ? "home-topbar" : ""}`}>
      <div className="tool-topbar-frame">
        <button
          className="top-action-icon top-menu-toggle"
          type="button"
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
            : <h1 className="page-title">{toolTitle(active)}</h1>}
          {activeTool !== "home" && <span className="tool-subtitle">{t[active.desc]}</span>}
          {toolLinkMessage && <span className="tool-link-feedback">{toolLinkMessage}</span>}
        </div>
        <div className="top-actions">
          <PasteButton english={lang === "en"} iconOnly />
          <ClockHealth lang={lang} />
          <div className="top-action-group">
            <GithubIconButton label={t.repositoryLabel} />
            <button
              className="top-action-icon command-toggle"
              type="button"
              aria-label={t.findTools}
              title={t.findTools}
              aria-haspopup="dialog"
              aria-keyshortcuts="Control+K Meta+K"
              onClick={(event) => onOpenCommandPalette(event.currentTarget)}
            >
              <SearchOutlined aria-hidden="true" />
            </button>
            <button
              className="top-action-icon evidence-toggle"
              type="button"
              aria-label={t.evidenceInbox}
              title={`${t.evidenceInbox}${evidenceCount ? ` · ${evidenceCount}` : ""}`}
              onClick={onOpenEvidenceInbox}
            >
              <InboxOutlined aria-hidden="true" />
              {evidenceCount > 0 && (
                <span className="top-action-count" aria-hidden="true">{evidenceCount > 99 ? "99+" : evidenceCount}</span>
              )}
            </button>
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
              </button>
            )}
            {activeTool !== "home" && (
              <button
                className="top-action-icon report-add-toggle"
                type="button"
                aria-label={t.addToReport}
                title={reportAddBusy ? t.reportHashingSource : `${t.addToReport}${caseNotesCount ? ` · ${caseNotesCount}` : ""}`}
                aria-busy={reportAddBusy}
                disabled={reportAddBusy}
                onClick={onAddToReport}
              >
                <FileAddOutlined aria-hidden="true" />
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
              </button>
            )}
            <button
              className="top-action-icon settings-toggle"
              type="button"
              aria-label={t.settings}
              title={t.settings}
              onClick={onOpenSettings}
            >
              <SettingOutlined aria-hidden="true" />
            </button>
          </div>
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
    </header>
    <Drawer
      title={toolTitle(active)}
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
