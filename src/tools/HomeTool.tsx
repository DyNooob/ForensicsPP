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
import { AutoTextarea } from "../components/AutoTextarea";
import { ArrowRightOutlined, ClockCircleOutlined, FileSearchOutlined, FolderOpenOutlined, PictureOutlined, SearchOutlined } from "@ant-design/icons";
import { saveHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, ATextField } from "../components/ui";
import { recommendTextLaunch, textLaunchTools, type TextLaunchTool } from "../core/launchTarget";
import { isPlainNavigationClick, toolToNavigationHref } from "../core/routeAdapter";
import { searchTools } from "../utils/toolSearch";
import type { WorkbenchFilePicker } from "../components/ClipboardImport";
import type { ToolNavigationOptions } from "../app/useToolNavigation";
import { canChooseFolder } from "../utils/droppedFiles";
import {
  appVersion,
  getToolTitle,
  lastUpdated,
  maxRecentTools,
  projectLicense,
  visibleTools,
  type ToolId
} from "../config/app";
import type { Translation } from "../i18n";
import type { Lang } from "../models";

type HomeToolProps = {
  t: Translation;
  lang: Lang;
  recentTools: ToolId[];
  setActiveTool: (tool: ToolId, options?: ToolNavigationOptions) => void;
  chooseFiles: WorkbenchFilePicker;
};

const categories = ["all", "featured", "analysis", "transform", "network"] as const;
const searchableTools = visibleTools.filter((tool) => tool.id !== "home");
const launchShortcuts: ReadonlyArray<{ id: ToolId; icon: React.ReactNode; zh: string; en: string; hintZh: string; hintEn: string }> = [
  { id: "lookup", icon: <SearchOutlined />, zh: "归属地查询", en: "Attribution", hintZh: "IP、手机号、身份证、银行卡", hintEn: "IP, mobile, ID, bank card" },
  { id: "image", icon: <PictureOutlined />, zh: "图片取证", en: "Image forensics", hintZh: "隐写、尾部数据、容器修复", hintEn: "Stego, trailer, container repair" },
  { id: "timestamp", icon: <ClockCircleOutlined />, zh: "时间转换", en: "Time conversion", hintZh: "取证时间戳与时区", hintEn: "Forensic timestamps and zones" },
  { id: "ioc", icon: <FileSearchOutlined />, zh: "IOC 提取", en: "IOC extraction", hintZh: "日志、文本与批量指标", hintEn: "Logs, text, and bulk indicators" }
];

export function HomeTool({ t, lang, recentTools, setActiveTool, chooseFiles }: HomeToolProps) {
  const [query, setQuery] = React.useState("");
  const [launchInput, setLaunchInput] = React.useState("");
  const [launchTool, setLaunchTool] = React.useState<TextLaunchTool | "auto">("auto");
  const [dragActive, setDragActive] = React.useState(false);
  const [category, setCategory] = React.useState<(typeof categories)[number]>("all");
  const directoryListRef = React.useRef<HTMLDivElement | null>(null);
  React.useLayoutEffect(() => {
    directoryListRef.current?.scrollTo({ top: 0 });
  }, [query, category]);
  const titleFor = (tool: (typeof visibleTools)[number]) => getToolTitle(tool, lang, t);

  const recentValidTools = recentTools
    .map((id) => searchableTools.find((tool) => tool.id === id))
    .filter((tool): tool is (typeof visibleTools)[number] => Boolean(tool))
    .slice(0, maxRecentTools);

  const directoryTools = searchTools(searchableTools.filter((tool) => (
    category === "all" || (category === "featured" ? tool.featured === true : tool.category === category)
  )), query);
  const categoryLabel = (item: (typeof categories)[number]) => item === "all" ? (lang === "zh" ? "全部" : "All") : t[item];
  const openTool = (target: ToolId) => {
    setActiveTool(target);
    document.getElementById("main-content")?.focus({ preventScroll: true });
  };
  const toolLink = (target: ToolId) => ({
    href: toolToNavigationHref(target),
    onClick: (event: React.MouseEvent<HTMLAnchorElement>) => {
      if (!isPlainNavigationClick(event)) return;
      event.preventDefault();
      openTool(target);
    }
  });
  const suggestion = React.useMemo(() => recommendTextLaunch(launchInput), [launchInput]);
  const suggestedTool = suggestion.tool;
  const targetTool = launchTool === "auto" ? suggestedTool : launchTool;
  const action = targetTool === suggestedTool ? suggestion.action : undefined;
  const canLaunch = Boolean(launchInput.trim()) || action === "inspectText";
  const openLaunchTarget = (trigger: HTMLElement) => {
    if (!canLaunch) return;
    saveHomeToolDraft(targetTool, launchInput, action);
    setActiveTool(targetTool, { sourceTrigger: trigger });
  };
  const detectedTool = searchableTools.find((tool) => tool.id === targetTool);

  const continueTools = (recentValidTools.length
    ? recentValidTools
    : ["image", "sqlite", "evtx"].map((id) => searchableTools.find((tool) => tool.id === id)).filter((tool): tool is (typeof visibleTools)[number] => Boolean(tool)))
    .slice(0, 3);

  return (
    <div className="home-grid">
      <section className="home-hero">
        <div className="home-hero-main">
          <div className="home-hero-copy">
            <div>
              <h1>{lang === "zh" ? "本地分析工作台" : "Local Analysis Workbench"}</h1>
              <p>{lang === "zh" ? "输入内容或文件，选择操作并查看结果。" : "Add text or a file, choose an operation, and inspect the result."}</p>
            </div>
            <button type="button" className="home-open-evidence" onClick={event => chooseFiles(event.currentTarget, "files")}>
              <FolderOpenOutlined aria-hidden="true" />
              <span>{t.workbenchOpenFiles}</span>
            </button>
          </div>
          <div className="home-command-box">
            <div className="home-command-head">
              <strong>{lang === "zh" ? "快速分析" : "Quick analysis"}</strong>
              <kbd>Ctrl / ⌘ + Enter</kbd>
            </div>
            <AutoTextarea
              value={launchInput}
              onChange={(event) => setLaunchInput(event.currentTarget.value)}
              onKeyDown={(event) => {
                if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229 || !(event.metaKey || event.ctrlKey) || event.key !== "Enter") return;
                event.preventDefault();
                openLaunchTarget(event.currentTarget);
              }}
              placeholder={lang === "zh" ? "IP、手机号、身份证号、银行卡号、URL、哈希、时间戳、日志" : "IP, mobile, ID, bank card, URL, hash, timestamp, logs"}
              aria-label={lang === "zh" ? "工作台输入" : "Workbench input"}
              spellCheck={false}
            />
            <div className="home-command-actions">
              <ASelect
                className="home-target-select"
                aria-label={lang === "zh" ? "选择分析工具" : "Choose analysis tool"}
                value={launchTool}
                onChange={(value) => setLaunchTool(value as TextLaunchTool | "auto")}
                options={[
                  { value: "auto", label: canLaunch && detectedTool
                    ? `${lang === "zh" ? "自动建议" : "Suggested"} · ${titleFor(searchableTools.find((tool) => tool.id === suggestedTool)!)}`
                    : (lang === "zh" ? "自动识别" : "Auto detect") },
                  ...textLaunchTools.map((id) => ({ value: id, label: titleFor(searchableTools.find((tool) => tool.id === id)!) }))
                ]}
              />
              <div className="button-row">
                <AButton variant="text" disabled={!launchInput} onClick={() => setLaunchInput("")}>{t.clear}</AButton>
                <AButton variant="filled" disabled={!canLaunch} onClick={event => openLaunchTarget(event.currentTarget)}>{action === "inspectText" ? t.codecInspect : action ? t.run : (lang === "zh" ? "打开工具" : "Open tool")}</AButton>
              </div>
            </div>
          </div>
          <div className="home-launch-shortcuts">
            {launchShortcuts.map((shortcut) => (
              <a key={shortcut.id} {...toolLink(shortcut.id)}>
                <span className="home-shortcut-icon" aria-hidden="true">{shortcut.icon}</span>
                <span className="home-shortcut-copy">
                  <strong>{lang === "zh" ? shortcut.zh : shortcut.en}</strong>
                  <small>{lang === "zh" ? shortcut.hintZh : shortcut.hintEn}</small>
                </span>
                <ArrowRightOutlined className="home-shortcut-arrow" aria-hidden="true" />
              </a>
            ))}
          </div>
          <div className="home-meta-bar">
            <span><strong>v{appVersion}</strong></span>
            <span>{projectLicense}</span>
            <span>{lang === "zh" ? "更新" : "Updated"} {lastUpdated}</span>
          </div>
        </div>
        <aside className="home-evidence-panel" aria-label={lang === "zh" ? "文件输入" : "File input"}>
          <div className="home-panel-heading">
            <h2>{lang === "zh" ? "文件" : "Files"}</h2>
            {canChooseFolder() && <AButton variant="outlined" size="small" className="home-open-folder"
              onClick={event => chooseFiles(event.currentTarget, "folder")}>{t.evidenceChooseFolder}</AButton>}
          </div>
          <div
            className={`home-file-drop ${dragActive ? "active" : ""}`}
            role="button"
            tabIndex={0}
            onClick={event => chooseFiles(event.currentTarget, "files")}
            onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); chooseFiles(event.currentTarget, "files"); } }}
            onDragOver={(event) => { if (event.dataTransfer.types.includes("Files")) { event.preventDefault(); setDragActive(true); } }}
            onDragLeave={() => setDragActive(false)}
            onDrop={() => setDragActive(false)}
          >
            <FileSearchOutlined aria-hidden="true" />
            <strong>{lang === "zh" ? "拖入文件或文件夹" : "Drop files or folders"}</strong>
            <span>{lang === "zh" ? "单个文件直接打开，多份文件可先在证据收件箱查看" : "Open a single file directly or review a batch in Evidence Inbox."}</span>
          </div>
          <div className="home-continue-tools">
            <div className="home-session-heading"><span>{recentValidTools.length ? (lang === "zh" ? "最近操作" : "Recent operations") : (lang === "zh" ? "建议工具" : "Suggested tools")}</span></div>
            {continueTools.map((tool) => (
              <a key={tool.id} {...toolLink(tool.id)}>
                <span><strong>{titleFor(tool)}</strong><small>{t[tool.category]}</small></span>
                <ArrowRightOutlined aria-hidden="true" />
              </a>
            ))}
          </div>
        </aside>
      </section>

      <section className="home-directory">
        <div className="directory-title">
          <h2>{lang === "zh" ? "操作" : "Operations"}</h2>
        </div>
        <div className="home-directory-toolbar">
          <ATextField
            className="home-tool-search"
            variant="outlined"
            type="search"
            clearable
            placeholder={t.toolSearchPlaceholder}
            aria-label={t.search}
            value={query}
            onChange={(event) => setQuery(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
              if (event.key === "Escape" && query) {
                event.preventDefault();
                setQuery("");
              } else if (event.key === "Enter" && query.trim() && directoryTools[0]) {
                event.preventDefault();
                openTool(directoryTools[0].id);
              } else if (event.key === "ArrowDown" && directoryTools.length) {
                event.preventDefault();
                directoryListRef.current?.querySelector("a")?.focus();
              }
            }}
          />
          <ASegmentedGroup className="home-category-tabs" value={category} selects="single" aria-label={t.category}>
            {categories.map((item) => (
              <ASegmentedButton key={item} value={item} onClick={() => setCategory(item)}>{categoryLabel(item)}</ASegmentedButton>
            ))}
          </ASegmentedGroup>
        </div>
        <div className="directory-list home-launcher-list expanded" ref={directoryListRef}>
          {directoryTools.map((tool) => (
            <a className="directory-item" key={tool.id} {...toolLink(tool.id)}>
              <strong>{titleFor(tool)}</strong>
              <span className="directory-meta">{t[tool.category]}</span>
              <em>{t[tool.desc]}</em>
            </a>
          ))}
          {!directoryTools.length && <div className="empty-state" role="status">{t.noToolMatches}</div>}
        </div>
      </section>
    </div>
  );
}
