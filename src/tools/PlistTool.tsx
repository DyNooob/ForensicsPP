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

import { FileOpenFeedback } from "../components/AnalysisNotice";
import React from "react";
import { Modal } from "antd";
import { ArrowLeftOutlined, DownloadOutlined, FolderOpenOutlined, RightOutlined } from "@ant-design/icons";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ALinearProgress, ATextField, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import type { PlistWorkerRequest } from "../features/plist/plist.worker";
import { parseExactJsonPath } from "../features/json/lossless";
import { isBinaryPlist, parsePlist, plistChildren, plistJson, plistPreview, plistType, resolvePlistPath, type PlistEntry, type PlistValue } from "../features/plist/analyzer";
import { buildPlistEnvelope } from "../features/plist/envelope";
import { copy } from "../i18n";
import { copyText } from "../utils/clipboard";
import { downloadBlob, downloadTextFile, formatBytes } from "../utils/files";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";

const LIMIT = 64 * 1024 * 1024;
const MAX_PERSISTED_PLIST_BYTES = 8 * 1024 * 1024;
const PAGE_SIZE = 100;
type LevelReview = { path: string; query: string; page: number };
type BrowsePosition = { inner: number; outer: number };
type Level = LevelReview & { value: PlistValue; parentPosition?: BrowsePosition };
type PlistWorkspace = { format: string; root: PlistValue; stack: Array<{ path: string; value: PlistValue }>; query: string; fileName: string; fileSize: number };

function isPlistWorkspace(value: unknown): value is PlistWorkspace {
  return Boolean(value && typeof value === "object" && "format" in value && typeof value.format === "string" && "root" in value
    && "fileName" in value && typeof value.fileName === "string" && "fileSize" in value && typeof value.fileSize === "number"
    && "stack" in value && Array.isArray(value.stack));
}

function isPlistReview(value: unknown): value is LevelReview[] {
  return Array.isArray(value) && value.length > 0 && value[0]?.path === "$" && value.every(level => level && typeof level.path === "string"
    && typeof level.query === "string" && Number.isSafeInteger(level.page) && level.page >= 0);
}

function restoreLevels(restored: PlistWorkspace, review: LevelReview[] | null): Level[] {
  const root: Level = { path: "$", value: restored.root, query: "", page: 0 };
  if (!review) {
    const legacy = restored.stack.map(level => ({ ...level, query: "", page: 0 }));
    if (!legacy.length) return [root];
    legacy[legacy.length - 1].query = typeof restored.query === "string" ? restored.query : "";
    return legacy;
  }
  const levels = [{ ...root, ...review[0] }];
  for (const position of review.slice(1)) {
    const parent = levels[levels.length - 1];
    const child = plistChildren(parent.value, parent.path).find(entry => entry.path === position.path);
    if (!child || (child.type !== "dict" && child.type !== "array")) break;
    levels.push({ ...position, value: child.value });
  }
  return levels;
}

function listPreview(text: string) {
  return text.length <= 160 ? text : `${text.slice(0, 160).replace(/[\uD800-\uDBFF]$/, "")}…`;
}

export function PlistTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const pathRef = React.useRef<HTMLElement | null>(null);
  const dataPanel = React.useRef<HTMLDivElement>(null);
  const jumpForm = React.useRef<HTMLDetailsElement | null>(null);
  const restoredScroll = React.useRef<BrowsePosition | null>(null);
  const focusPath = React.useRef<string | null>(null);
  const pathErrorId = React.useId();
  const [format, setFormat] = React.useState("");
  const [root, setRoot] = React.useState<PlistValue | undefined>(undefined);
  const [stack, setStack] = React.useState<Level[]>([]);
  const [pathDraft, setPathDraft] = React.useState("");
  const [pathError, setPathError] = React.useState("");
  const [jumpOrigin, setJumpOrigin] = React.useState<{ stack: Level[]; scroll: BrowsePosition } | null>(null);
  const [valueEntry, setValueEntry] = React.useState<{ key: string; path: string; value: PlistValue } | null>(null);
  const [openingFile, setOpeningFile] = React.useState("");
  const runtime = useToolRuntime("plist", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = runtime.error?.error ?? "";
  const [fileMeta, setFileMeta] = React.useState<{ name: string; size: number } | null>(null);
  const review = React.useMemo(() => stack.length ? stack.map(({ path, query, page }) => ({ path, query, page })) : null, [stack]);
  const workspace = useAnalysisReview({
    id: "plist",
    version: 1,
    isValidAnalysis: isPlistWorkspace,
    isValidReview: isPlistReview,
    review,
    onRestore: (restored, position) => {
      setFileMeta({ name: restored.fileName, size: restored.fileSize });
      setFormat(restored.format);
      setRoot(restored.root);
      setStack(restoreLevels(restored, position));
    }
  });
  useWorkspaceSessionData(Boolean(runtime.retry || (fileMeta && (workspace.state !== "saved" || fileMeta.size > MAX_PERSISTED_PLIST_BYTES))));
  React.useEffect(() => {
    if (!active) setValueEntry(null);
  }, [active]);
  const current = stack[stack.length - 1] ?? null;
  const path = current?.path;
  const currentValue = current?.value;
  const query = current?.query ?? "";
  const entries = React.useMemo(() => currentValue === undefined ? [] : plistChildren(currentValue, path), [currentValue, path]);
  const children = React.useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle ? entries.filter(({ key, preview, type }) => `${key} ${preview} ${type}`.toLowerCase().includes(needle)) : entries;
  }, [entries, query]);
  const pageCount = Math.max(1, Math.ceil(children.length / PAGE_SIZE));
  const currentPage = Math.min(current?.page ?? 0, pageCount - 1);
  const pageStart = currentPage * PAGE_SIZE;
  const visibleChildren = children.slice(pageStart, pageStart + PAGE_SIZE);
  const updateLevel = (change: Partial<Pick<LevelReview, "page" | "query">>) => {
    if (current) setStack(items => [...items.slice(0, -1), { ...current, ...change }]);
  };
  const changePage = (page: number) => updateLevel({ page });
  const { viewport: scrollRef, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: PAGE_SIZE, rows: children, selector: "[data-plist-path]", onPageChange: changePage,
  });
  const readPosition = (): BrowsePosition => ({
    inner: scrollRef.current?.scrollTop ?? 0,
    outer: dataPanel.current?.closest(".tool-body")?.scrollTop ?? 0,
  });

  React.useLayoutEffect(() => {
    if (focusPath.current === null) return;
    const backTo = focusPath.current;
    focusPath.current = null;
    const buttons = scrollRef.current?.querySelectorAll<HTMLButtonElement>("[data-plist-path]") ?? [];
    const row = Array.from(buttons).find(button => button.dataset.plistPath === backTo);
    if (restoredScroll.current) {
      scrollRef.current?.scrollTo({ top: restoredScroll.current.inner, behavior: "instant" });
      dataPanel.current?.closest(".tool-body")?.scrollTo({ top: restoredScroll.current.outer, behavior: "instant" });
    }
    restoredScroll.current = null;
    const target = row ?? pathRef.current;
    target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    target?.focus({ preventScroll: true });
  }, [scrollRef, stack]);

  const resetPathJump = () => {
    setPathDraft("");
    setPathError("");
    setJumpOrigin(null);
    restoredScroll.current = null;
    focusPath.current = null;
    if (jumpForm.current) jumpForm.current.open = false;
  };

  const open = async (next: File | undefined) => {
    if (!next || !active) return;
    runtime.cancel();
    setOpeningFile(next.name);
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (next.size > LIMIT) throw new Error(t.plist_exceeds_the_64_mib_limit);
        const bytes = new Uint8Array(await next.arrayBuffer());
        signal.throwIfAborted();
        // DOMParser is available in the document, while binary decoding can stay in the worker.
        const parsed = isBinaryPlist(bytes) ? await runWorkerTask<PlistWorkerRequest, { format: string; value: PlistValue }>({
          createWorker: () => new Worker(new URL("../features/plist/plist.worker.ts", import.meta.url), { type: "module" }),
          request: { bytes: bytes.buffer },
          transfer: [bytes.buffer],
          signal,
          timeoutMs: 120_000
        }) : parsePlist(bytes);
        runtime.commit(requestId, () => {
          const result = buildPlistEnvelope({ format: parsed.format, value: parsed.value, name: next.name, size: next.size });
          const nextStack = [{ path: "$", value: parsed.value }];
          setFileMeta({ name: next.name, size: next.size });
          setFormat(parsed.format);
          setRoot(parsed.value);
          setStack(nextStack.map(level => ({ ...level, query: "", page: 0 })));
          setValueEntry(null);
          resetPathJump();
          publishAnalysisResult("plist", result, [next]);
          if (next.size <= MAX_PERSISTED_PLIST_BYTES) workspace.save({ format: parsed.format, root: parsed.value, stack: nextStack, query: "", fileName: next.name, fileSize: next.size });
          else workspace.clear();
        });
      }, { recovery: next.size > LIMIT ? "reset" : "retry", retry: () => void open(next) });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
    }
  };
  const openRef = React.useRef(open);
  openRef.current = open;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("plist");
      if (handoff) void openRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("plist", consume);
  }, [active]);
  const clear = () => {
    runtime.reset();
    clearAnalysisResult("plist");
    workspace.clear();
    setFileMeta(null);
    setRoot(undefined);
    setStack([]);
    setValueEntry(null);
    resetPathJump();
    setFormat("");
    setOpeningFile("");
    if (inputRef.current) inputRef.current.value = "";
  };
  const exportData = () => { if (root !== undefined) downloadTextFile(`${fileMeta?.name || "plist"}.json`, plistJson(root), "application/json;charset=utf-8"); };
  const exportCurrent = () => {
    if (!current) return;
    downloadTextFile("plist-selection.json", plistJson(current.value), "application/json;charset=utf-8");
  };
  const downloadValue = (value: PlistValue, key: string) => {
    if (!(value instanceof Uint8Array)) return;
    const bytes = value.slice();
    downloadBlob(key || "plist-data.bin", new Blob([bytes.buffer], { type: "application/octet-stream" }));
  };
  const openLevel = (entry: PlistEntry) => {
    focusPath.current = entry.path;
    const parentPosition = readPosition();
    setStack(items => [...items, { path: entry.path, value: entry.value, query: "", page: 0, parentPosition }]);
  };
  const back = () => {
    if (!current || stack.length <= 1) return;
    focusPath.current = current.path;
    restoredScroll.current = current.parentPosition ?? null;
    setStack(items => items.slice(0, -1));
  };
  const jumpToPath = () => {
    if (root === undefined) return;
    const steps = parseExactJsonPath(pathDraft);
    if (!steps) {
      setPathError(t.json_path_syntax);
      return;
    }
    const trail = resolvePlistPath(root, steps);
    if (!trail) {
      setPathError(t.plistPathNotFound);
      return;
    }
    const destination = trail[trail.length - 1];
    const type = plistType(destination.value);
    const openContainer = trail.length === 1 || type === "dict" || type === "array";
    const next = trail.slice(0, openContainer ? trail.length : -1).map(({ path, value }, index) => ({
      path, value, query: "", page: Math.floor((trail[index + 1]?.index ?? 0) / PAGE_SIZE),
    }));
    setJumpOrigin({ stack, scroll: readPosition() });
    setPathError("");
    if (jumpForm.current) jumpForm.current.open = false;
    focusPath.current = destination.path;
    setStack(next);
  };
  const undoPathJump = () => {
    if (!jumpOrigin) return;
    restoredScroll.current = jumpOrigin.scroll;
    focusPath.current = jumpOrigin.stack.at(-1)?.path ?? "$";
    setStack(jumpOrigin.stack);
    setJumpOrigin(null);
  };
  const valueText = valueEntry && plistPreview(valueEntry.value);

  return (
    <div className="tool-grid browser-tool-workbench plist-workbench">
      <div className="tool-panel wide-panel browser-source-panel">
        <ToolPanelHeader title={t.plist_browser} subtitle={fileMeta ? `${fileMeta.name} · ${format.toUpperCase()} · ${formatBytes(fileMeta.size)}` : undefined} />
        <input ref={inputRef} className="hidden-file-input" type="file" aria-hidden="true" tabIndex={-1} accept=".plist,.strings,.xml,application/x-plist" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void open(file); }} />
        {!current && !loading && <div className="desktop-drop-zone" role="button" tabIndex={0} onClick={() => inputRef.current?.click()} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }} onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
          const file = takeToolDropFiles(event)?.[0];
          if (file) void open(file);
        }}><strong>{t.open_a_plist_file}</strong><span>XML · bplist00</span></div>}
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}><FolderOpenOutlined /> {t.selectFile}</AButton>
          <AButton variant="outlined" disabled={root === undefined} onClick={exportData}><DownloadOutlined /> JSON</AButton>
          <AButton variant="text" disabled={!loading && !fileMeta && !error && !cancelled} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        <FileOpenFeedback fileName={openingFile} currentName={fileMeta?.name} loading={loading} cancelled={cancelled} error={error}
          onCancel={runtime.cancel} onRetry={runtime.retry} t={t} />
        {fileMeta && fileMeta.size > MAX_PERSISTED_PLIST_BYTES && <p className="tool-storage-note" role="status">{t.this_file_is_available_for_the_current_session_only_files_over_8_mib_are_not_restored_automatically}</p>}
        {workspace.state === "saved" && workspace.reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
      </div>
      {current && <div className="tool-panel wide-panel browser-data-panel" ref={dataPanel}>
        <div className="browser-toolbar plist-toolbar">
          <div className="plist-location">
            <AButton variant="text" disabled={stack.length <= 1} aria-label={t.back} icon={<ArrowLeftOutlined />} onClick={back} />
            <code className="browser-path" ref={pathRef} tabIndex={-1} title={current.path}>{current.path}</code>
          </div>
          {stack.length > 1 && <AButton variant="outlined" onClick={exportCurrent}>{t.plistExportSelected}</AButton>}
          {(entries.length > 0 || query) && <ATextField value={query} allowClear aria-label={t.filter_current_level} placeholder={t.filter_current_level}
            onChange={event => updateLevel({ query: event.currentTarget.value, page: 0 })} />}
        </div>
        <details ref={jumpForm} className="plist-path-jump">
          <summary>{t.plistGoToPath}</summary>
          <form onSubmit={event => { event.preventDefault(); jumpToPath(); }}>
            <ATextField value={pathDraft} aria-label={t.plistGoToPath} placeholder="$.items[0]" autoComplete="off" spellCheck={false}
              aria-invalid={Boolean(pathError)} aria-describedby={pathError ? pathErrorId : undefined} onChange={event => {
              setPathDraft(event.currentTarget.value);
              setPathError("");
            }} />
            <AButton htmlType="submit" variant="outlined">{t.plistGoToPath}</AButton>
            <AButton variant="text" onClick={() => void copyText(current.path)}>{t.json_copy_path}</AButton>
          </form>
          {pathError && <p className="analysis-text-warn" role="alert" id={pathErrorId}>{pathError}</p>}
        </details>
        {jumpOrigin && <div><AButton variant="text" size="small" className="plist-return-jump" onClick={undoPathJump}>{t.structuredReturnBeforeJump}</AButton></div>}
        {children.length > 0 && <PagedResults t={t} label={t.plist_browser} page={currentPage} total={children.length} pageSize={PAGE_SIZE}
          scope={children} onPageChange={changePage} className="plist-level-pager">
          <ResponsiveDataTable className="browser-data-table" scrollRef={scrollRef} label={t.plist_browser}
            headings={[t.key, t.componentType, t.httpHeaderValue]} pagination={{ first: pageStart, total: children.length }}
            rows={visibleChildren.map((entry, index) => {
              const container = entry.type === "dict" || entry.type === "array";
              const label = entry.key || '""';
              return { key: entry.path, cells: [
                entry.type === "data" ? <span className="structured-row-preview" title={label}>{listPreview(label)}</span>
                  : <AButton variant="text" className={container ? "plist-entry-action" : "plist-value-action"}
                    data-plist-path={entry.path} title={label} aria-label={container ? label : `${t.details} · ${label}`}
                    aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, pageStart + index)}
                    icon={container ? <RightOutlined /> : undefined} onClick={() => container ? openLevel(entry) : setValueEntry(entry)}>
                    <span className="structured-row-preview">{listPreview(label)}</span>
                  </AButton>,
                entry.type,
                <><span className="structured-row-preview">{listPreview(entry.preview)}</span>
                  {entry.type === "data" && <AButton variant="text" aria-label={`${t.download_data} · ${label}`} data-plist-path={entry.path}
                    aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, pageStart + index)}
                    icon={<DownloadOutlined />} onClick={() => downloadValue(entry.value, entry.key)} />}
                </>,
              ] };
            })} />
        </PagedResults>}
        {!children.length && (["dict", "array"].includes(plistType(current.value))
          ? <div className="empty-state">{t.no_matching_entries}</div>
          : <div className="plist-scalar-root">
            <span className="structured-row-preview">{listPreview(plistPreview(current.value))}</span>
            {current.value instanceof Uint8Array
              ? <AButton icon={<DownloadOutlined />} onClick={() => downloadValue(current.value, "")}>{t.download_data}</AButton>
              : <AButton onClick={() => setValueEntry({ key: current.path, path: current.path, value: current.value })}>{t.details}</AButton>}
          </div>)}
      </div>}
      <Modal title={<span className="structured-row-preview" title={valueEntry?.key}>{listPreview(valueEntry?.key || '""')}</span>}
        open={valueEntry !== null} onCancel={() => setValueEntry(null)} centered className="structured-value-modal plist-value-modal"
        footer={<div className="button-row compact-buttons plist-value-actions">
          <AButton variant="text" disabled={!valueEntry} onClick={() => { if (valueEntry) void copyText(valueEntry.path); }}>{t.json_copy_path}</AButton>
          <AButton variant="filled" disabled={!valueText} onClick={() => void copyText(valueText ?? "")}>{t.copy}</AButton>
        </div>}>
        <code className="plist-value-path">{valueEntry?.path}</code>
        <pre className="structured-full-value plist-full-value" tabIndex={0} aria-label={t.httpHeaderValue}>{valueText || '""'}</pre>
      </Modal>
    </div>
  );
}
