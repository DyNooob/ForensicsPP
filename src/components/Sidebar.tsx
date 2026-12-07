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
import type { InputRef } from "antd";
import { MenuFoldOutlined, MenuUnfoldOutlined, SearchOutlined, SettingOutlined } from "@ant-design/icons";
import { AButton, AList, AListItem, AListSubheader, ATextField } from "./ui";
import type { ToolCategory, ToolDefinition } from "../config/app";
import type { Translation } from "../i18n";
import { isPlainNavigationClick, toolToNavigationHref } from "../core/routeAdapter";

export type ToolGroup = { category: ToolCategory | "featured"; items: ToolDefinition[] };
const toolLinkSelector = "a[data-tool-nav-id]";

function isPlainKey(event: React.KeyboardEvent) {
  return !event.defaultPrevented && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229
    && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey;
}

function focusToolLink(link: HTMLAnchorElement) {
  link.scrollIntoView({ block: "nearest", inline: "nearest" });
  link.focus({ preventScroll: true });
}

type SidebarProps = {
  t: Translation;
  query: string;
  onQueryChange: (value: string) => void;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  favoriteNavTools: ToolDefinition[];
  groupedTools: ToolGroup[];
  searchResults: readonly ToolDefinition[];
  activeTool: string;
  onSelectTool: (id: ToolDefinition["id"]) => void;
  onOpenCommandPalette: (trigger: HTMLElement) => void;
  onOpenSettings: (trigger: HTMLElement) => void;
  toolTitle: (tool: ToolDefinition) => string;
};

export function Sidebar({
  t,
  query,
  onQueryChange,
  collapsed,
  onToggleCollapsed,
  favoriteNavTools,
  groupedTools,
  searchResults,
  activeTool,
  onSelectTool,
  onOpenCommandPalette,
  onOpenSettings,
  toolTitle
}: SidebarProps) {
  const searchRef = React.useRef<InputRef>(null);
  const navRef = React.useRef<HTMLElement>(null);
  const searching = Boolean(query.trim());
  const favoriteIds = new Set(favoriteNavTools.map((tool) => tool.id));
  React.useLayoutEffect(() => {
    if (navRef.current) navRef.current.scrollTop = 0;
  }, [query]);

  const followTool = (event: React.MouseEvent<HTMLAnchorElement>, id: ToolDefinition["id"]) => {
    if (!isPlainNavigationClick(event)) return;
    event.preventDefault();
    onSelectTool(id);
  };
  const handleSearchKeys: React.KeyboardEventHandler<HTMLInputElement> = (event) => {
    if (!isPlainKey(event)) return;
    if (event.key === "Escape" && query) {
      event.preventDefault();
      onQueryChange("");
    } else if (event.key === "Enter" && searching && searchResults.length) {
      event.preventDefault();
      if (!event.repeat) onSelectTool(searchResults[0].id);
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      const links = navRef.current?.querySelectorAll<HTMLAnchorElement>(toolLinkSelector);
      if (!links?.length) return;
      event.preventDefault();
      focusToolLink(links[event.key === "ArrowDown" ? 0 : links.length - 1]);
    }
  };
  const handleDirectoryKeys: React.KeyboardEventHandler<HTMLElement> = (event) => {
    if (!isPlainKey(event) || !(event.target instanceof HTMLAnchorElement) || !event.target.matches(toolLinkSelector)) return;
    if (event.key === "Escape") {
      event.preventDefault();
      searchRef.current?.focus({ preventScroll: true });
      return;
    }
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    const links = Array.from(event.currentTarget.querySelectorAll<HTMLAnchorElement>(toolLinkSelector));
    const current = links.indexOf(event.target);
    if (current < 0) return;
    const next = event.key === "Home" ? 0 : event.key === "End" ? links.length - 1
      : (current + (event.key === "ArrowDown" ? 1 : -1) + links.length) % links.length;
    event.preventDefault();
    focusToolLink(links[next]);
  };
  const renderTool = (tool: ToolDefinition) => {
    const label = tool.id === "home" ? t[tool.name] : toolTitle(tool);
    return (
      <AListItem
        className={favoriteIds.has(tool.id) ? "favorite-tool-item" : undefined}
        key={tool.id}
        href={toolToNavigationHref(tool.id)}
        data-tool-nav-id={tool.id}
        active={tool.id === activeTool}
        title={`${label} - ${t[tool.desc]}`}
        aria-current={tool.id === activeTool ? "page" : undefined}
        onClick={(event) => followTool(event, tool.id)}
      >
        {label}
      </AListItem>
    );
  };

  return (
    <div className="sidebar-inner">
      <div className="sidebar-head">
        <a
          className="brand"
          href={toolToNavigationHref("home")}
          title="Forensics++"
          onClick={(event) => followTool(event, "home")}
        >
          <span>F++</span>
          <strong>{t.product}</strong>
        </a>
        <button
          className="sidebar-toggle"
          type="button"
          aria-controls="workbench-sidebar"
          aria-expanded={!collapsed}
          aria-label={collapsed ? t.expandSidebar : t.collapseSidebar}
          title={collapsed ? t.expandSidebar : t.collapseSidebar}
          onClick={onToggleCollapsed}
        >
          {collapsed ? <MenuUnfoldOutlined aria-hidden="true" /> : <MenuFoldOutlined aria-hidden="true" />}
        </button>
      </div>
      {!collapsed && (
        <>
          <ATextField
            ref={searchRef}
            className="tool-search"
            variant="outlined"
            type="search"
            clearable
            placeholder={t.toolSearchPlaceholder}
            value={query}
            aria-label={t.search}
            aria-controls="sidebar-tool-directory"
            aria-keyshortcuts="ArrowDown ArrowUp Enter Escape"
            onChange={(event) => onQueryChange(event.currentTarget.value)}
            onKeyDown={handleSearchKeys}
          />
          <nav className="tool-nav" id="sidebar-tool-directory" aria-label={t.toolDirectory} ref={navRef} onKeyDown={handleDirectoryKeys}>
            {searching ? (
              searchResults.length ? (
                <AList className="tool-nav-list">{searchResults.map(renderTool)}</AList>
              ) : (
                <div className="nav-empty" role="status">{t.noToolMatches}</div>
              )
            ) : (
              <>
                {favoriteNavTools.length > 0 && (
                  <AList className="favorite-tool-section tool-nav-list">
                    <AListSubheader>{t.favoriteTools}</AListSubheader>
                    {favoriteNavTools.map(renderTool)}
                  </AList>
                )}
                {groupedTools.map((group) => (
                  <AList className="tool-nav-list" key={group.category}>
                    <AListSubheader>{t[group.category]}</AListSubheader>
                    {group.items.map(renderTool)}
                  </AList>
                ))}
              </>
            )}
          </nav>
        </>
      )}
      <div className="sidebar-footer">
        <AButton variant="outlined" data-workbench-launcher="search" aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K" onClick={(event) => onOpenCommandPalette(event.currentTarget)}>
          <SearchOutlined className="sidebar-action-icon" aria-hidden="true" />
          <strong>{t.findTools}</strong>
        </AButton>
        <AButton variant="outlined" data-workbench-launcher="settings" aria-label={t.settings} aria-haspopup="dialog" onClick={(event) => onOpenSettings(event.currentTarget)}>
          <SettingOutlined className="sidebar-action-icon" aria-hidden="true" />
          <strong>{t.settings}</strong>
        </AButton>
      </div>
    </div>
  );
}
