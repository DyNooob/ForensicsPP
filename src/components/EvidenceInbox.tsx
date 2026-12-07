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
import { Badge, Button, Card, Drawer, Empty, Input, Popconfirm, Select, Tooltip, type InputRef } from "antd";
import { ArrowLeftOutlined, CopyOutlined, DeleteOutlined, InboxOutlined, LeftOutlined, RightOutlined, SearchOutlined } from "@ant-design/icons";
import { PageJump, pagedRowShortcuts, usePagedRowNavigation } from "./PageJump";
import { useEvidenceInbox } from "../app/useEvidenceInbox";
import { clearEvidenceInbox, evidenceInputFromAcquisition, handoffEvidenceInput, resolveEvidenceAcquisition, type EvidenceInboxItem } from "../core/evidence/inbox";
import { createEvidenceInventory, filterEvidenceInventory } from "../core/evidence/inventory";
import { useStaleRunGuard } from "../core/runtime/useToolRuntime";
import { copy, type Translation } from "../i18n";
import { getToolTitle, tools, type ToolId, type ToolDefinition } from "../config/app";
import type { Lang } from "../models";
import { copyText } from "../utils/clipboard";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";
import { fileDisplayPath } from "../utils/filePaths";

/**
 * Every tool that can actually receive a handoff. Derived from `config/app.ts`
 * (`supportsHandoff: true`, excluding hidden/merged aliases) so the dropdown
 * can never drift out of sync with the tools that subscribe to
 * `takeToolHandoff`. The two sets are kept in lockstep by a contract test
 * (`tests/handoff-targets.test.ts`).
 */
const HANDOFF_TARGETS: ToolId[] = tools
  .filter((tool: ToolDefinition) => tool.supportsHandoff && !tool.hidden)
  .map((tool) => tool.id);
const HANDOFF_TARGET_SET = new Set(HANDOFF_TARGETS);
type OpenWithTarget = ToolId | "auto";
type SourceFilter = EvidenceInboxItem["source"] | "all";
type ToolFilter = ToolId | "all" | "unused";
type RelatedFilter = "batch" | "hash";
type InboxControl = "open" | RelatedFilter;
type InboxLocation = { acquisition: number; control: InboxControl; offset: number };
export type EvidenceInboxScope = "all" | "import";
type InboxView = { query: string; source: SourceFilter; toolFilter: ToolFilter; batchFilter: number | null; page: number };
type InboxPosition = { listTop: number; bodyTop: number; location: InboxLocation | null };
type InboxRestore = InboxPosition & { scope: EvidenceInboxScope; focusSearch: boolean; preserveInset?: boolean };
type InboxReturnPoint = { view: InboxView; position: InboxPosition };
const INBOX_PAGE_SIZE = 12;
const MAX_INBOX_RETURN_POINTS = 20;
const emptyView: InboxView = { query: "", source: "all", toolFilter: "all", batchFilter: null, page: 1 };
const emptyPosition: InboxPosition = { listTop: 0, bodyTop: 0, location: null };
type Recommendation = { target: ToolId; fromContent: boolean; withCompanions: boolean } | "unavailable";
type EvidenceRoute = Awaited<ReturnType<typeof resolveEvidenceAcquisition>>;

function useEvidenceRecommendations(open: boolean, page: readonly EvidenceInboxItem[]) {
  const cache = React.useRef(new WeakMap<File, { acquisition: number; recommendation: Recommendation }>()).current;
  const [, refresh] = React.useState(0);
  const pending = React.useRef<Promise<void>>(Promise.resolve());
  const get = React.useCallback((item: EvidenceInboxItem) => {
    const stored = cache.get(item.file);
    return stored?.acquisition === item.number ? stored.recommendation : undefined;
  }, [cache]);
  const record = React.useCallback((item: EvidenceInboxItem, result: EvidenceRoute | "unavailable") => {
    const recommendation = result === "unavailable" ? result : {
      target: result.target, fromContent: result.fromContent, withCompanions: Boolean(result.input.companionFiles?.length),
    };
    cache.set(item.file, { acquisition: item.number, recommendation });
    refresh(value => value + 1);
  }, [cache]);
  React.useEffect(() => {
    if (!open || page.every(get)) return;
    let cancelled = false;
    pending.current = pending.current.then(async () => {
      for (const item of page) {
        if (cancelled) return;
        if (get(item)) continue;
        const result = await resolveEvidenceAcquisition(item.file).catch(() => "unavailable" as const);
        if (cancelled) return;
        record(item, result);
      }
    });
    return () => { cancelled = true; };
  }, [open, page, get, record]);
  return { get, record };
}

function inboxScroller(list: HTMLDivElement) {
  return getComputedStyle(list).overflowY === "auto" ? list : list.closest<HTMLElement>(".evidence-inbox-body");
}

const inboxControlClass: Record<InboxControl, string> = {
  open: "evidence-inbox-card__open-auto",
  batch: "evidence-inbox-card__batch",
  hash: "evidence-inbox-card__matching-hash",
};
const openButtonSelector = `.${inboxControlClass.open}`;

function inboxCardButton(list: HTMLDivElement | null, acquisition: number, control: InboxControl) {
  const card = list?.querySelector(`[data-acquisition="${acquisition}"]`);
  return card?.querySelector<HTMLButtonElement>(`.${inboxControlClass[control]}`)
    ?? card?.querySelector<HTMLButtonElement>(`.${inboxControlClass.open}`);
}

function inboxPageContaining(items: readonly EvidenceInboxItem[], location: InboxLocation | null, fallback: number) {
  const index = location ? items.findIndex(item => item.number === location.acquisition) : -1;
  return index < 0 ? Math.min(fallback, Math.max(1, Math.ceil(items.length / INBOX_PAGE_SIZE))) : Math.floor(index / INBOX_PAGE_SIZE) + 1;
}

function formatLoadedAt(ts: number, lang: Lang): string {
  try {
    return new Date(ts).toLocaleString(lang === "zh" ? "zh-CN" : "en-US");
  } catch {
    return String(ts);
  }
}

function sourceLabel(source: EvidenceInboxItem["source"], t: Translation) {
  if (source === "paste") return t.evidenceSourcePaste;
  if (source === "drop") return t.evidenceSourceDrop;
  return t.evidenceSourceUpload;
}

type EvidenceCardProps = {
  item: EvidenceInboxItem;
  t: Translation;
  lang: Lang;
  titleMap: Map<ToolId, string>;
  handoffOptions: { value: ToolId; label: string }[];
  opening: boolean;
  failed: boolean;
  hashMatches: number;
  recommendation?: Recommendation;
  onNavigate: React.KeyboardEventHandler<HTMLElement>;
  onOpenWith: (item: EvidenceInboxItem, target: OpenWithTarget) => void;
  onShowRelated: (item: EvidenceInboxItem, filter: RelatedFilter) => void;
};

function EvidenceCard({ item, t, lang, titleMap, handoffOptions, opening, failed, hashMatches, recommendation, onNavigate, onOpenWith, onShowRelated }: EvidenceCardProps) {
  const recommendationId = React.useId();
  const nameId = React.useId();
  const batchLabel = t.evidenceBatch.replace("{number}", String(item.batch));
  const { sha256 } = item;
  const { file: database, companionFiles } = evidenceInputFromAcquisition(item.file);
  const pairNote = recommendation && recommendation !== "unavailable" && recommendation.withCompanions && companionFiles?.length && (database === item.file
    ? t.evidenceWithSqliteCompanions.replace("{names}", () => companionFiles.map(file => file.name).join(" · "))
    : t.evidenceWithSqliteDatabase.replace("{name}", () => fileDisplayPath(database)));
  const openFile = <Button type="primary" className="evidence-inbox-card__open-auto" size="small" loading={opening}
    aria-label={t.evidenceOpenAutomatically} aria-describedby={`${nameId} ${recommendationId}`} aria-keyshortcuts={pagedRowShortcuts}
    onKeyDown={onNavigate} onClick={() => onOpenWith(item, "auto")}>{t.evidenceOpenFile}</Button>;
  return (
    <Card size="small" className="evidence-inbox-card" data-acquisition={item.number} data-batch={item.batch} styles={{ body: { padding: 12 } }}>
      <div className="evidence-inbox-card__heading">
        <span className="evidence-inbox-card__number" aria-label={t.evidenceAcquisition.replace("{number}", String(item.number))}>#{item.number}</span>
        <div id={nameId} className="evidence-inbox-card__name" title={item.name}>{item.name}</div>
        {openFile}
      </div>
      <div className="evidence-inbox-card__meta">
        <span>{formatBytes(item.size)}</span>
        <span className="evidence-inbox-card__dot">·</span>
        <span>{sourceLabel(item.source, t)}</span>
        <span className="evidence-inbox-card__dot">·</span>
        <span>{formatLoadedAt(item.acquiredAt, lang)}</span>
      </div>
      <p className="evidence-inbox-card__recommendation" id={recommendationId}
        data-recommended-tool={recommendation && recommendation !== "unavailable" ? recommendation.target : undefined}>
        {recommendation === "unavailable" ? t.evidenceRecommendationUnavailable : !recommendation ? t.evidenceDetecting : <>
          <strong>{t.evidenceSuggestedTool.replace("{tool}", () => titleMap.get(recommendation.target) ?? recommendation.target)}</strong>
          <span>{recommendation.fromContent ? t.evidenceFromContent
            : recommendation.target === "binary" ? t.evidenceGenericAnalysis : t.evidenceFromFileHint}</span>
        </>}
      </p>
      {(item.batchSize > 1 || (sha256 && hashMatches > 1)) && <div className="evidence-inbox-card__filters">
        {item.batchSize > 1 && <Button type="link" size="small" className="evidence-inbox-card__batch"
          onClick={() => onShowRelated(item, "batch")}>{batchLabel} · {t.evidenceBatchFiles.replace("{count}", String(item.batchSize))}</Button>}
        {sha256 && hashMatches > 1 && <Button type="link" size="small" className="evidence-inbox-card__matching-hash"
          onClick={() => onShowRelated(item, "hash")}>{t.evidenceMatchingHash.replace("{count}", String(hashMatches))}</Button>}
      </div>}
      {pairNote && <p className="evidence-inbox-card__pair">{pairNote}</p>}

      <div className="evidence-inbox-card__hash">
        <span className="evidence-inbox-card__hash-label">{t.evidenceSha256}</span>
        {sha256 && <Tooltip title={t.evidenceCopyHash}>
          <Button
            type="text"
            size="small"
            aria-label={t.evidenceCopyHash}
            icon={<CopyOutlined aria-hidden="true" />}
            onClick={() => { void copyText(sha256); }}
          />
        </Tooltip>}
        <code className="evidence-inbox-card__hash-value">
          {sha256 || (item.hashing ? t.evidenceHashing : t.evidenceUnverified)}
        </code>
      </div>

      {item.usedByTools.length > 0 && (
        <div className="evidence-inbox-card__used">
          <span className="evidence-inbox-card__used-label">{t.evidenceUsedBy}</span>
          {item.usedByTools.map((toolId) => {
            const title = titleMap.get(toolId) ?? toolId;
            if (!HANDOFF_TARGET_SET.has(toolId)) return <span key={toolId} className="evidence-inbox-card__trail">{title}</span>;
            const label = t.evidenceReopenWith.replace("{tool}", () => title);
            return <Button key={toolId} className="evidence-inbox-card__chip" size="small" aria-label={label} title={label}
              onClick={() => onOpenWith(item, toolId)}>{title}</Button>;
          })}
        </div>
      )}

      <div className="evidence-inbox-card__open">
        <Select<OpenWithTarget>
          size="small"
          value={null}
          aria-label={t.evidenceOpenWith}
          placeholder={t.evidenceOpenWith}
          onChange={(target) => onOpenWith(item, target)}
          showSearch
          optionFilterProp="label"
          className="evidence-inbox-card__select"
          popupMatchSelectWidth={false}
          options={handoffOptions}
        />
        <Button type="text" className="evidence-inbox-card__save" size="small"
          onClick={() => downloadBlob(item.file.name, item.file)}>{t.evidenceSaveOriginal}</Button>
      </div>
      {failed && <p className="evidence-inbox-card__error" role="alert">{t.evidenceOpenFailed}</p>}
    </Card>
  );
}

type EvidenceInboxProps = {
  open: boolean;
  scope: EvidenceInboxScope;
  reviewSelection: ReadonlySet<string> | null;
  unreadableEntries: number;
  onScopeChange: (scope: EvidenceInboxScope) => void;
  onClearReview: () => void;
  onClose: () => void;
  onAfterClose: () => void;
  t: Translation;
  lang: Lang;
  onOpenTool: (toolId: ToolId) => void;
};

export function EvidenceInbox({ open, scope, reviewSelection, unreadableEntries, onScopeChange, onClearReview, onClose, onAfterClose, t, lang, onOpenTool }: EvidenceInboxProps) {
  const { items, count } = useEvidenceInbox();
  const openGuard = useStaleRunGuard(open);
  const [openingKey, setOpeningKey] = React.useState<string | null>(null);
  const [failedKey, setFailedKey] = React.useState<string | null>(null);
  const [views, setViews] = React.useState<Record<EvidenceInboxScope, InboxView>>({ all: emptyView, import: emptyView });
  const [returnPoints, setReturnPoints] = React.useState<Record<EvidenceInboxScope, InboxReturnPoint[]>>({ all: [], import: [] });
  const positions = React.useRef<Record<EvidenceInboxScope, InboxPosition>>({ all: emptyPosition, import: emptyPosition });
  const [restorePosition, setRestorePosition] = React.useState<InboxRestore | null>(null);
  const previous = React.useRef({ scope, open });
  const searchRef = React.useRef<InputRef>(null);
  const pagerRef = React.useRef<HTMLElement>(null);
  const { query, source, toolFilter, batchFilter, page } = views[scope];
  const selectionFilter = scope === "import" ? reviewSelection : null;
  const importedItems = React.useMemo(() => reviewSelection ? items.filter(item => reviewSelection.has(item.key)) : [], [items, reviewSelection]);
  const scopeItems = selectionFilter ? importedItems : items;
  const matches = React.useMemo(() => filterEvidenceInventory(scopeItems,
    { query, source, tool: toolFilter, batch: batchFilter }), [scopeItems, query, source, toolFilter, batchFilter]);
  const hashCounts = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const { sha256 } of scopeItems) {
      if (sha256) counts.set(sha256, (counts.get(sha256) ?? 0) + 1);
    }
    return counts;
  }, [scopeItems]);
  const hasFilter = Boolean(query.trim() || source !== "all" || toolFilter !== "all" || batchFilter !== null);
  const scopeCount = selectionFilter ? importedItems.length : count;
  const pageCount = Math.max(1, Math.ceil(matches.length / INBOX_PAGE_SIZE));
  const currentPage = Math.min(page, pageCount);
  const start = (currentPage - 1) * INBOX_PAGE_SIZE;
  const visibleItems = React.useMemo(() => matches.slice(start, start + INBOX_PAGE_SIZE), [matches, start]);
  // Fingerprinting updates card fields while the user is browsing the same file order.
  const rowOrder = React.useMemo(() => matches.map(item => item.number).join(","), [matches]);
  const { viewport: listRef, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage - 1, pageSize: INBOX_PAGE_SIZE, rows: matches, rowOrder,
    selector: openButtonSelector, onPageChange: next => jumpToPage(next + 1),
  });
  const { get: getRecommendation, record: recordRecommendation } = useEvidenceRecommendations(open, visibleItems);
  const pageScope = React.useMemo(() => ({ query, source, toolFilter, batchFilter, selectionFilter }),
    [query, source, toolFilter, batchFilter, selectionFilter]);
  const setScroll = ({ listTop, bodyTop }: InboxPosition) => {
    const list = listRef.current;
    if (!list) return;
    list.scrollTop = listTop;
    const body = list.closest<HTMLElement>(".evidence-inbox-body");
    if (body) body.scrollTop = bodyTop;
  };
  const readPosition = (location: InboxLocation | null = null): InboxPosition => {
    const list = listRef.current;
    return {
      listTop: list?.scrollTop ?? 0,
      bodyTop: list?.closest<HTMLElement>(".evidence-inbox-body")?.scrollTop ?? 0,
      location
    };
  };
  const storePosition = (location: InboxLocation | null = null) => { positions.current[scope] = readPosition(location); };
  const readLocation = (acquisition: number, control: InboxControl): InboxLocation => {
    const list = listRef.current;
    const scroller = list && inboxScroller(list);
    const button = inboxCardButton(list, acquisition, control);
    const offset = scroller && button ? Math.max(0, button.getBoundingClientRect().top - scroller.getBoundingClientRect().top) : 0;
    return { acquisition, control, offset };
  };
  const patchView = (changes: Partial<InboxView>) => {
    setViews(current => ({ ...current, [scope]: { ...current[scope], ...changes } }));
  };
  const updateView = (changes: Partial<InboxView>, nextPage = 1) => {
    positions.current[scope] = emptyPosition;
    patchView({ ...changes, page: nextPage });
    setScroll(emptyPosition);
  };
  const jumpToPage = (nextPage: number, focusPageField = false) => {
    updateView({}, nextPage);
    const pager = pagerRef.current;
    if (focusPageField) pager?.querySelector("input")?.focus({ preventScroll: true });
    if (document.activeElement && pager?.contains(document.activeElement)) {
      document.activeElement.scrollIntoView({ block: "nearest" });
    }
  };
  const navigateSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const openMatch = event.key === "Enter" && matches.length === 1;
    if ((!openMatch && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const first = listRef.current?.querySelector<HTMLButtonElement>(openButtonSelector);
    if (!first) return;
    event.preventDefault();
    first.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    first.focus({ preventScroll: true });
    if (openMatch) first.click();
  };
  const stopOpening = () => {
    openGuard.next();
    setOpeningKey(null);
    setFailedKey(null);
  };
  React.useLayoutEffect(() => {
    positions.current.import = emptyPosition;
    setViews(current => ({ ...current, import: emptyView }));
    setReturnPoints(current => ({ ...current, import: [] }));
    stopOpening();
    if (scope === "import") setScroll(emptyPosition);
    // A new intake replaces the import view. The global inbox keeps its own view.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reviewSelection]);
  React.useLayoutEffect(() => {
    if (!open || restorePosition?.scope !== scope) return;
    const list = listRef.current;
    const location = restorePosition.location;
    const button = location ? inboxCardButton(list, location.acquisition, location.control) : null;
    const scroller = list && inboxScroller(list);
    if (!location) {
      setScroll(restorePosition);
      if (restorePosition.focusSearch) searchRef.current?.focus({ preventScroll: true });
    } else if (button && scroller) {
      setScroll(restorePosition);
      const inset = restorePosition.preserveInset || scroller === list
        ? Math.min(location.offset, Math.max(0, scroller.clientHeight - button.offsetHeight)) : 0;
      scroller.scrollTop += button.getBoundingClientRect().top - scroller.getBoundingClientRect().top - inset;
      button.focus({ preventScroll: true });
    } else {
      setScroll(emptyPosition);
      searchRef.current?.focus({ preventScroll: true });
    }
    setRestorePosition(null);
  }, [open, restorePosition, scope]);
  React.useLayoutEffect(() => {
    const list = listRef.current;
    const button = document.activeElement;
    if (!open || !list || !(button instanceof HTMLElement) || !list.contains(button)
      || !button.matches(`${openButtonSelector}:focus-visible`)) return;
    const scroller = inboxScroller(list);
    if (!scroller) return;
    const viewportTop = scroller.getBoundingClientRect().top + scroller.clientTop;
    const viewportBottom = viewportTop + scroller.clientHeight;
    const target = button.getBoundingClientRect();
    // A digest or its accompanying actions can change the heights of earlier cards.
    if (target.top < viewportTop) scroller.scrollTop += target.top - viewportTop;
    else if (target.bottom > viewportBottom) scroller.scrollTop += target.bottom - viewportBottom;
  }, [open, listRef, visibleItems]);
  const restoreView = (focusSearch: boolean) => {
    const position = positions.current[scope];
    if (position.location) {
      positions.current[scope] = { ...position, location: null };
      patchView({ page: inboxPageContaining(matches, position.location, currentPage) });
    }
    setRestorePosition({ ...position, scope, focusSearch });
  };
  React.useLayoutEffect(() => {
    const before = previous.current;
    previous.current = { scope, open };
    if (!open || before.scope === scope) return;
    setScroll(emptyPosition);
    if (before.open) restoreView(true);
    // The switch uses the destination view from this render. Subsequent inbox updates keep the user's position.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, scope]);
  const switchScope = (next: EvidenceInboxScope) => {
    storePosition();
    stopOpening();
    onScopeChange(next);
  };
  const resetFilters = () => {
    setReturnPoints(current => ({ ...current, [scope]: [] }));
    updateView(emptyView);
  };
  const showRelated = (item: EvidenceInboxItem, filter: RelatedFilter) => {
    if (filter === "hash" && !item.sha256) return;
    const next: InboxView = { ...emptyView, ...(filter === "batch" ? { batchFilter: item.batch } : { query: `SHA-256:${item.sha256}` }) };
    if (query === next.query && source === next.source && toolFilter === next.toolFilter && batchFilter === next.batchFilter) return;
    const returnPoint = { view: { ...views[scope], page: currentPage }, position: readPosition(readLocation(item.number, filter)) };
    setReturnPoints(current => ({ ...current, [scope]: [returnPoint, ...current[scope]].slice(0, MAX_INBOX_RETURN_POINTS) }));
    stopOpening();
    updateView(next);
    searchRef.current?.focus({ preventScroll: true });
  };
  const backFromRelated = () => {
    const [returnPoint, ...remaining] = returnPoints[scope];
    if (!returnPoint) return;
    const { view, position } = returnPoint;
    const restoredMatches = filterEvidenceInventory(scopeItems, { query: view.query, source: view.source, tool: view.toolFilter, batch: view.batchFilter });
    stopOpening();
    patchView({ ...view, page: inboxPageContaining(restoredMatches, position.location, view.page) });
    setReturnPoints(current => ({ ...current, [scope]: remaining }));
    setRestorePosition({ ...position, scope, focusSearch: true, preserveInset: true });
  };
  const openWith = async (item: EvidenceInboxItem, selected: OpenWithTarget) => {
    const request = openGuard.next();
    setOpeningKey(selected === "auto" ? item.key : null);
    setFailedKey(null);
    try {
      const route = selected === "auto" ? await resolveEvidenceAcquisition(item.file)
        : { target: selected, input: selected === "sqlite" ? evidenceInputFromAcquisition(item.file) : { file: item.file } };
      openGuard.commit(request, () => {
        if ("fromContent" in route) recordRecommendation(item, route);
        const { target, input } = route;
        handoffEvidenceInput(input, "evidence-inbox", target);
        storePosition(readLocation(item.number, "open"));
        setOpeningKey(null);
        onOpenTool(target);
      });
    } catch {
      openGuard.commit(request, () => {
        setOpeningKey(null);
        setFailedKey(item.key);
      });
    }
  };

  const titleMap = React.useMemo(() => {
    const map = new Map<ToolId, string>();
    for (const tool of tools) map.set(tool.id, tool.id === "home" ? copy[lang].home : getToolTitle(tool, lang, copy[lang]));
    return map;
  }, [lang]);
  const handoffOptions = React.useMemo(() => HANDOFF_TARGETS.map(id => ({ value: id, label: titleMap.get(id) ?? id })), [titleMap]);
  const toolOptions = React.useMemo(() => {
    const known = new Set(items.flatMap(item => item.usedByTools));
    return [...known].map(id => ({ value: id, label: titleMap.get(id) ?? id }))
      .sort((a, b) => a.label.localeCompare(b.label, lang === "zh" ? "zh-CN" : "en"));
  }, [items, titleMap, lang]);
  const canResumeImport = !selectionFilter && importedItems.length > 0;

  return (
    <Drawer
      title={
        <span className="evidence-inbox-title">
          <InboxOutlined aria-hidden="true" />
          <span>{t.evidenceInbox}</span>
          {count > 0 && <Badge count={count} size="small" offset={[4, -2]} />}
        </span>
      }
      open={open}
      onClose={() => { storePosition(); stopOpening(); onClose(); }}
      afterOpenChange={(visible) => { if (visible) restoreView(false); else queueMicrotask(onAfterClose); }}
      width={440}
      classNames={{ header: "evidence-inbox-header", body: "evidence-inbox-body" }}
      extra={
        <Popconfirm
          title={t.evidenceClearInboxConfirm}
          okText={t.evidenceClearInbox}
          cancelText={t.cancelEdit}
          okButtonProps={{ danger: true }}
          disabled={!count}
          onConfirm={() => {
            stopOpening();
            clearEvidenceInbox();
            positions.current = { all: emptyPosition, import: emptyPosition };
            setViews({ all: emptyView, import: emptyView });
            setReturnPoints({ all: [], import: [] });
            setScroll(emptyPosition);
            onClearReview();
          }}
        >
          <Button type="text" size="small" danger disabled={!count} aria-label={t.evidenceClearInbox} icon={<DeleteOutlined />}>
            {t.evidenceClearInbox}
          </Button>
        </Popconfirm>
      }
    >
      {items.length === 0 ? (
        <Empty description={t.evidenceInboxEmpty} image={Empty.PRESENTED_IMAGE_SIMPLE} />
      ) : (
        <>
          <div className="evidence-inbox-toolbar">
            {(returnPoints[scope].length > 0 || canResumeImport) && <div className="evidence-inbox-actions">
              {returnPoints[scope].length > 0 && <Button size="small" type="text" className="evidence-inbox-return-related"
                icon={<ArrowLeftOutlined aria-hidden="true" />} onClick={backFromRelated}>{t.evidenceBackToResults}</Button>}
              {canResumeImport && <Button size="small" className="evidence-inbox-resume-import"
                onClick={() => switchScope("import")}>{t.evidenceResumeImport.replace("{count}", String(importedItems.length))}</Button>}
            </div>}
            <Input
              ref={searchRef}
              allowClear
              aria-label={t.evidenceSearch}
              aria-keyshortcuts="ArrowDown Enter"
              placeholder={t.evidenceSearch}
              prefix={<SearchOutlined aria-hidden="true" />}
              value={query}
              onChange={event => updateView({ query: event.target.value })}
              onKeyDown={navigateSearch}
            />
            <div className="evidence-inbox-filters">
              <Select<SourceFilter> size="small" value={source} aria-label={t.evidenceSourceFilter}
                onChange={value => updateView({ source: value })}
                options={[{ value: "all", label: t.evidenceAllSources },
                  ...(["upload", "paste", "drop"] as const).map(value => ({ value, label: sourceLabel(value, t) }))]} />
              <Select<ToolFilter> size="small" value={toolFilter} aria-label={t.evidenceToolFilter}
                onChange={value => updateView({ toolFilter: value })}
                options={[{ value: "all", label: t.evidenceAllTools }, { value: "unused", label: t.evidenceUnused }, ...toolOptions]} />
            </div>
            {batchFilter !== null && <Button size="small" className="evidence-inbox-batch-filter"
              aria-label={t.evidenceClearBatch} onClick={() => { updateView({ batchFilter: null }); searchRef.current?.focus({ preventScroll: true }); }}>
              {t.evidenceBatch.replace("{number}", String(batchFilter))} ×
            </Button>}
            {selectionFilter && <Button size="small" className="evidence-inbox-selection-filter"
              aria-label={t.evidenceClearImportSelection} onClick={() => switchScope("all")}>
              {t.evidenceImportSelection.replace("{count}", String(importedItems.length))} ×
            </Button>}
            {selectionFilter && unreadableEntries > 0 && <p className="evidence-inbox-import-warning" role="status">
              {t.evidenceUnreadableEntries.replace("{count}", String(unreadableEntries))}
            </p>}
            <div className="evidence-inbox-navigation">
              <span role="status">{(hasFilter ? t.evidenceFilteredCount : t.evidenceMatchCount)
                .replace("{count}", String(matches.length)).replace("{total}", String(scopeCount))}</span>
              <div className="evidence-inbox-actions">
                {hasFilter && <Button type="text" size="small"
                  onClick={() => { resetFilters(); searchRef.current?.focus({ preventScroll: true }); }}>{t.evidenceClearFilters}</Button>}
                <Button type="text" size="small" disabled={!matches.length} onClick={() => {
                  downloadJsonFile("evidence-inventory.json", createEvidenceInventory(matches));
                }}>{t.evidenceExportInventory}</Button>
              </div>
            </div>
            {pageCount > 1 && <nav ref={pagerRef} className="evidence-inbox-pager" aria-label={t.evidencePages}>
              <div className="evidence-inbox-step">
                <Button size="small" aria-label={t.previous_page} title={t.previous_page} icon={<LeftOutlined aria-hidden="true" />}
                  disabled={currentPage === 1} onClick={event => jumpToPage(currentPage - 1, event.detail === 0 && currentPage === 2)} />
                <Button size="small" aria-label={t.next_page} title={t.next_page} icon={<RightOutlined aria-hidden="true" />}
                  disabled={currentPage === pageCount} onClick={event => jumpToPage(currentPage + 1, event.detail === 0 && currentPage + 1 === pageCount)} />
              </div>
              <PageJump t={t} page={currentPage - 1} pageCount={pageCount} scope={pageScope} onPageChange={value => jumpToPage(value + 1)} />
            </nav>}
          </div>
          <div className="evidence-inbox-list" ref={listRef}>
            {matches.length === 0 && <Empty description={t.evidenceNoMatches} image={Empty.PRESENTED_IMAGE_SIMPLE} />}
            {visibleItems.map((item, index) => (
              <EvidenceCard
                key={item.key}
                item={item}
                t={t}
                lang={lang}
                titleMap={titleMap}
                handoffOptions={handoffOptions}
                opening={item.key === openingKey}
                failed={item.key === failedKey}
                hashMatches={item.sha256 ? hashCounts.get(item.sha256) ?? 0 : 0}
                recommendation={getRecommendation(item)}
                onNavigate={event => moveRowFocus(event, start + index)}
                onOpenWith={openWith}
                onShowRelated={showRelated}
              />
            ))}
          </div>
        </>
      )}
    </Drawer>
  );
}
