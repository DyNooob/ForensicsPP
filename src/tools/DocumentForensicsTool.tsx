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

import { AnalysisNotice, FileOpenFeedback, FileSelectionSummary, WarningNotice } from "../components/AnalysisNotice";
import { localizeAnalysisText } from "../core/analysisPresentation";
import React from "react";
import { Modal } from "antd";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { documentFindingByteRange, persistableDocumentAnalysis, type DocumentAnalysis, type DocumentByteRange, type DocumentExtract, type DocumentFinding } from "../features/document/analyzer";
import { DocumentFindingBytes } from "../features/document/DocumentFindingBytes";
import { PdfPages, pdfZoomLevels, type PdfPagePosition } from "../features/document/PdfPages";
import { copy } from "../i18n";
import { localizeRowLabel } from "../i18nRowLabels";
import { useUiLang } from "../uiLang";
import { copyText } from "../utils/clipboard";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes } from "../utils/files";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildDocumentForensicsEnvelope } from "../features/document/envelope";

const MAX_FILE_BYTES = 128 * 1024 * 1024;
const TABLE_VIEWS = ["findings", "metadata", "structure", "extracts"] as const;
const VIEWS = ["summary", ...TABLE_VIEWS, "pages"] as const;
type View = typeof VIEWS[number];
type TableView = typeof TABLE_VIEWS[number];
type BrowsePosition = { query: string; kind: string; page: number; exactPath?: boolean };
type DocumentReview = { view: View; tables: Record<TableView, BrowsePosition>; pages?: PdfPagePosition };
type DocumentWorkspace = DocumentAnalysis & { sourceSha256?: string };
type Detail = { label: string; text: string; displayText?: string; source?: string; extract?: DocumentExtract; byteRange?: DocumentByteRange };
type NavigateRow = (event: React.KeyboardEvent<HTMLButtonElement>) => void;
type StructureOrigin = { view: TableView; row: number; top: number; left: number; outer: number; lookup: BrowsePosition };
const blankTable: BrowsePosition = { query: "", kind: "all", page: 0 };
const firstPage: PdfPagePosition = { page: 0, zoom: 0 };
const defaultReview: DocumentReview = { view: "summary", tables: { findings: blankTable, metadata: blankTable, structure: blankTable, extracts: blankTable } };
const PAGE_SIZE = 50;
const formatOffset = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

function isDocumentWorkspace(value: unknown): value is DocumentWorkspace {
  return Boolean(value && typeof value === "object" && "name" in value && typeof value.name === "string" &&
    "entries" in value && Array.isArray(value.entries) && "findings" in value && Array.isArray(value.findings) &&
    "extracts" in value && Array.isArray(value.extracts) && "metadata" in value && Array.isArray(value.metadata));
}

function isDocumentReview(value: unknown): value is DocumentReview {
  if (!value || typeof value !== "object") return false;
  const { view, tables, pages } = value as Partial<DocumentReview>;
  return VIEWS.includes(view as View)
    && (pages === undefined || Boolean(pages && Number.isSafeInteger(pages.page) && pages.page >= 0 && pdfZoomLevels.includes(pages.zoom)
      && (pages.anchor === undefined || (pages.anchor && [pages.anchor.x, pages.anchor.y]
        .every(coordinate => Number.isFinite(coordinate) && coordinate >= 0 && coordinate <= 1)))))
    && Boolean(tables && TABLE_VIEWS.every(tab => {
    const table = tables[tab];
    return table && typeof table.query === "string" && typeof table.kind === "string"
      && Number.isSafeInteger(table.page) && table.page >= 0
      && (table.exactPath === undefined || typeof table.exactPath === "boolean");
  }));
}

function extractAvailable(extract: DocumentExtract) {
  return extract.bytes.byteLength === extract.size;
}

function preview(text: string) {
  return <span className="structured-row-preview">{text.length > 180 ? `${text.slice(0, 180).replace(/[\uD800-\uDBFF]$/, "")}…` : text}</span>;
}

function categoryLabel(category: string, english: boolean) {
  if (english) return category;
  return ({ metadata: "元数据", external: "外部关系", embedded: "嵌入内容", macro: "宏", action: "动作", structure: "结构" } as Record<string, string>)[category] ?? category;
}

function structureSearchText(item: DocumentAnalysis["entries"][number]) {
  return `${item.name} ${item.kind}`;
}

function extractSearchText(item: DocumentExtract) {
  return `${item.name} ${item.location ?? ""} ${item.kind}`;
}

function DocumentResultTable<T>({ t, label, source, tab, position, rows, headings, searchText, row, kindField, options, serialize, pathField, onChange }: {
  t: (typeof copy)["zh"];
  label: string;
  source: string;
  tab: TableView;
  position: BrowsePosition;
  rows: T[];
  headings: string[];
  searchText: (value: T) => string;
  row: (value: T, index: number, navigate: NavigateRow) => Parameters<typeof ResponsiveDataTable>[0]["rows"][number];
  kindField?: keyof T;
  options?: Array<{ value: string; label: string }>;
  serialize?: (value: T) => unknown;
  pathField?: keyof T;
  onChange: (update: Partial<BrowsePosition>) => void;
}) {
  const { query, kind, exactPath } = position;
  const filtered = React.useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (kind === "all" && !exactPath && !needle) return rows;
    return rows.filter(value => {
      if (kindField !== undefined && kind !== "all" && value[kindField] !== kind) return false;
      if (pathField !== undefined && exactPath) return value[pathField] === query;
      return !needle || searchText(value).toLowerCase().includes(needle);
    });
  }, [rows, query, kind, exactPath, kindField, pathField, searchText]);
  const page = Math.min(position.page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
  const first = page * PAGE_SIZE;
  const changePage = (nextPage: number) => onChange({ page: nextPage });
  const { viewport, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page, pageSize: PAGE_SIZE, rows: filtered, selector: "[data-document-row]", onPageChange: changePage,
  });
  const inputLabel = tab === "structure" ? t.filter_document_structure : t.documentFilterResults;
  return <>
    <div className={`document-forensics-filter ${options ? "document-structure-filter" : "document-simple-filter"}`}>
      <input className="text-input" value={query}
        onChange={event => onChange({ query: event.currentTarget.value, page: 0, exactPath: false })}
        placeholder={tab === "structure" ? t.filter_path_or_stream : inputLabel} aria-label={inputLabel} />
      {options && <ASelect aria-label={tab === "findings" ? t.filter_check_category : t.filter_structure_type}
        value={kind} onChange={value => onChange({ kind: value, page: 0 })} options={options} />}
      <span role="status">{filtered.length}/{rows.length}</span>
    </div>
    <div className="button-row compact-buttons document-table-actions">
      <AButton variant="text" disabled={!filtered.length} onClick={() => downloadJsonFile(`document-${tab}.json`,
        { source, items: serialize ? filtered.map(serialize) : filtered })}>{t.documentExportFiltered}</AButton>
    </div>
    {filtered.length ? <PagedResults t={t} label={label} page={page} pageSize={PAGE_SIZE} total={filtered.length}
      scope={filtered} onPageChange={changePage} className="document-table-pager">
      <ResponsiveDataTable label={label} scrollRef={viewport} scrollClassName="document-forensics-table" headings={headings}
        pagination={{ first, total: filtered.length }} rows={filtered.slice(first, first + PAGE_SIZE).map((value, offset) => {
          const index = first + offset;
          return row(value, index, event => moveRowFocus(event, index));
        })} />
    </PagedResults> : <div className="empty-state" role="status">{t.no_matching_entries}</div>}
  </>;
}

async function sourceDigest(file: File, signal: AbortSignal) {
  const { hashSelectedFile } = await import("../utils/hash");
  return (await hashSelectedFile(file, ["sha256"], { signal })).sha256;
}

function analyzeInWorker(file: File, signal: AbortSignal, sourceName = file.name) {
  return file.arrayBuffer().then(async (bytes) => {
    if (signal.aborted) throw new DOMException("Analysis cancelled", "AbortError");
    const signature = new TextDecoder("ascii").decode(new Uint8Array(bytes, 0, Math.min(8, bytes.byteLength)));
    if (signature.startsWith("%PDF-")) {
      return (await import("../features/document/pdf")).analyzePdf(new Uint8Array(bytes), sourceName, signal);
    }
    return runWorkerTask<{ name: string; bytes: ArrayBuffer }, DocumentAnalysis>({
      createWorker: () => new Worker(new URL("../features/document/document.worker.ts", import.meta.url), { type: "module" }),
      request: { name: sourceName, bytes },
      transfer: [bytes],
      signal,
      timeoutMs: 120_000
    });
  });
}

export function DocumentForensicsTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const lang = useUiLang();
  const english = lang === "en";
  const [file, setFile] = React.useState<File | null>(null);
  const inspectedFile = React.useRef<File | null>(null);
  useWorkspaceSessionData(Boolean(file || inspectedFile.current));
  const [analysis, setAnalysis] = React.useState<DocumentWorkspace | null>(null);
  const [review, setReview] = React.useState(defaultReview);
  const [previewedPdf, setPreviewedPdf] = React.useState<File | null>(null);
  const { view, tables } = review;
  const [detail, setDetail] = React.useState<(Detail & { row: number; showBytes: boolean }) | null>(null);
  const [structureOrigin, setStructureOrigin] = React.useState<StructureOrigin | null>(null);
  const [recovering, setRecovering] = React.useState(false);
  const [selectionError, setSelectionError] = React.useState("");
  const [attemptName, setAttemptName] = React.useState("");
  const [dragActive, setDragActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const restoreInputRef = React.useRef<HTMLInputElement | null>(null);
  const findingInputRef = React.useRef<HTMLInputElement | null>(null);
  const findingBytesRef = React.useRef<HTMLElement | null>(null);
  const resultsRef = React.useRef<HTMLElement | null>(null);
  const detailTrigger = React.useRef<HTMLElement | null>(null);
  const returnPosition = React.useRef<StructureOrigin | null>(null);
  const focusStructure = React.useRef(false);
  const runtime = useToolRuntime("documentforensics", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = selectionError || runtime.error?.error || "";
  const workspace = useAnalysisReview({
    id: "document-forensics",
    version: 2,
    isValidAnalysis: isDocumentWorkspace,
    isValidReview: isDocumentReview,
    review: analysis ? review : null,
    onRestore: (value, position) => {
      inspectedFile.current = null;
      setAnalysis(value);
      setReview(position ?? defaultReview);
    }
  });

  const pdfFile = analysis?.kind === "PDF" ? inspectedFile.current : null;
  React.useLayoutEffect(() => {
    if (active && view === "pages") setPreviewedPdf(pdfFile);
    else if (!active || previewedPdf !== pdfFile) setPreviewedPdf(null);
  }, [active, pdfFile, previewedPdf, view]);

  const choose = (next?: File) => {
    if (!next || !active) return;
    runtime.reset();
    setRecovering(false);
    setAttemptName(next.name);
    if (next.size <= 0 || next.size > MAX_FILE_BYTES) {
      setFile(null);
      setSelectionError(t.the_document_is_empty_or_exceeds_128_mib);
      return;
    }
    setFile(next);
    setSelectionError("");
    return next;
  };

  const analyze = async (targetFile: File | null = file, restoreOriginal = false) => {
    if (!active || !targetFile) return;
    const reconnectSource = restoreOriginal && (view === "pages" || detail?.showBytes) && analysis?.kind === "PDF"
      && analysis.extracts.every(extractAvailable);
    runtime.cancel();
    setRecovering(restoreOriginal);
    setAttemptName(targetFile.name);
    setSelectionError("");
    const startedAt = new Date().toISOString();
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (restoreOriginal && (!analysis?.sourceSha256 || targetFile.size !== analysis.size ||
          await sourceDigest(targetFile, signal) !== analysis.sourceSha256)) {
          throw new Error(t.documentSourceMismatch);
        }
        signal.throwIfAborted();
        if (reconnectSource) {
          runtime.commit(requestId, () => {
            inspectedFile.current = targetFile;
            setFile(targetFile);
          });
          return;
        }
        const result = await analyzeInWorker(targetFile, signal, restoreOriginal ? analysis?.name : undefined);
        signal.throwIfAborted();
        const snapshot = restoreOriginal ? null : persistableDocumentAnalysis(result);
        const needsSourceDigest = result.kind === "PDF" || snapshot?.extracts.some(extract => !extractAvailable(extract));
        const sourceSha256 = restoreOriginal ? analysis?.sourceSha256 : needsSourceDigest ? await sourceDigest(targetFile, signal) : undefined;
        signal.throwIfAborted();
        runtime.commit(requestId, () => {
          inspectedFile.current = targetFile;
          setAnalysis({ ...result, sourceSha256 });
          if (snapshot) {
            setDetail(null);
            workspace.save({ ...snapshot, sourceSha256 });
            setReview(defaultReview);
            setStructureOrigin(null);
            publishAnalysisResult("documentforensics", buildDocumentForensicsEnvelope(result, { startedAt, completedAt: new Date().toISOString() }), [targetFile]);
          } else {
            setFile(targetFile);
          }
        });
      }, { stage: restoreOriginal ? "document source restore" : "document analysis" });
    } catch {
      // The runtime owns failure and cancellation state for this attempt.
    }
  };

  const selectOriginal = (event: React.ChangeEvent<HTMLInputElement>) => {
    const original = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (original) void analyze(original, true);
  };

  const clear = () => {
    workspace.clear();
    runtime.reset();
    inspectedFile.current = null;
    setFile(null);
    setAnalysis(null);
    setReview(defaultReview);
    setStructureOrigin(null);
    setDetail(null);
    setRecovering(false);
    setSelectionError("");
    setAttemptName("");
    if (inputRef.current) inputRef.current.value = "";
    clearAnalysisResult("documentforensics");
  };

  React.useEffect(() => {
    if (!active) setDetail(null);
  }, [active]);
  const chooseRef = React.useRef(choose);
  chooseRef.current = choose;
  const analyzeRef = React.useRef(analyze);
  analyzeRef.current = analyze;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("documentforensics");
      if (!handoff) return;
      const candidate = chooseRef.current(handoff.file);
      if (candidate) void analyzeRef.current(candidate);
    };
    consume();
    return subscribeToolHandoff("documentforensics", consume);
  }, [active]);

  const setView = (tab: View) => {
    if (tab !== "structure") setStructureOrigin(null);
    setReview(current => ({ ...current, view: tab }));
  };
  const changeTable = (tab: TableView, update: Partial<BrowsePosition>) => {
    if (tab === "structure" && structureOrigin) {
      setStructureOrigin(current => current && { ...current, lookup: { ...current.lookup, ...update } });
      return;
    }
    setReview(current => ({ ...current, tables: { ...current.tables, [tab]: { ...current.tables[tab], ...update } } }));
  };
  const openStructure = (path: string) => {
    if (!detail || view === "summary" || view === "pages") return;
    const table = resultsRef.current?.querySelector<HTMLDivElement>(".document-forensics-table");
    setStructureOrigin({ view, row: detail.row, top: table?.scrollTop ?? 0, left: table?.scrollLeft ?? 0,
      outer: table?.closest(".tool-body")?.scrollTop ?? 0, lookup: { query: path, kind: "all", page: 0, exactPath: true } });
    focusStructure.current = true;
    setDetail(null);
    setView("structure");
  };
  const backToSource = () => {
    if (!structureOrigin) return;
    returnPosition.current = structureOrigin;
    setView(structureOrigin.view);
  };
  React.useLayoutEffect(() => {
    const position = returnPosition.current;
    if (!position) return;
    returnPosition.current = null;
    const table = resultsRef.current?.querySelector<HTMLDivElement>(".document-forensics-table");
    table?.scrollTo({ top: position.top, left: position.left, behavior: "instant" });
    table?.closest(".tool-body")?.scrollTo({ top: position.outer, behavior: "instant" });
    const row = table?.querySelector<HTMLButtonElement>(`[data-document-row="${position.row}"]`);
    row?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    row?.focus({ preventScroll: true });
  }, [review]);
  React.useLayoutEffect(() => {
    if (detail?.showBytes) findingBytesRef.current?.focus();
  }, [detail?.showBytes]);
  const findingCategories = React.useMemo(() => Array.from(new Set((analysis?.findings ?? []).map((item) => item.category))), [analysis]);
  const findingByteRanges = React.useMemo(() => {
    const ranges = new Map<DocumentFinding, DocumentByteRange>();
    if (analysis?.kind === "PDF") for (const finding of analysis.findings) {
      const range = documentFindingByteRange(finding, analysis.size);
      if (range) ranges.set(finding, range);
    }
    return ranges;
  }, [analysis]);
  const findingSearchText = React.useCallback((item: DocumentFinding) => {
    const range = findingByteRanges.get(item);
    return `${categoryLabel(item.category, english)} ${item.label} ${localizeAnalysisText(item.label, english)} ${item.location} ${item.detail} ${range ? formatOffset(range.offset) : ""}`;
  }, [english, findingByteRanges]);
  const searchMetadata = React.useCallback(([label, value]: DocumentAnalysis["metadata"][number]) =>
    `${label} ${localizeRowLabel(label, lang)} ${value}`, [lang]);
  const structureKinds = React.useMemo(() => Array.from(new Set((analysis?.entries ?? []).map((item) => item.kind))).sort(), [analysis]);
  const entryPaths = React.useMemo(() => new Set(analysis?.entries.map(entry => entry.name)), [analysis]);
  const counts = { findings: analysis?.findings.length ?? 0, metadata: analysis?.metadata.length ?? 0,
    structure: analysis?.entries.length ?? 0, extracts: analysis?.extracts.length ?? 0 };

  const downloadExtract = (extract: DocumentExtract) => {
    if (!extractAvailable(extract)) return;
    const bytes = extract.bytes.slice();
    downloadBlob(extract.name, new Blob([bytes.buffer], { type: "application/octet-stream" }));
  };

  const exportJson = () => {
    if (!analysis) return;
    const serializable = { ...analysis, extracts: analysis.extracts.map(({ bytes: _bytes, ...extract }) => extract) };
    downloadTextFile(`document-forensics-${Date.now()}.json`, JSON.stringify(serializable, null, 2), "application/json;charset=utf-8");
  };

  const labels: Record<View, [string, string]> = {
    summary: ["摘要", "Summary"], findings: ["检查结果", "Findings"], metadata: ["元数据", "Metadata"], structure: ["结构", "Structure"], extracts: ["可提取内容", "Extracts"],
    pages: [t.documentPdfPages, t.documentPdfPages],
  };
  const openDetail = (item: Detail, row: number, trigger: HTMLElement, showBytes = false) => {
    detailTrigger.current = trigger;
    setDetail({ ...item, row, showBytes });
  };
  const detailsButton = (item: Detail, row: number, navigate: NavigateRow) => <AButton variant="text" className="document-value-action" title={item.label}
    data-document-row={row} aria-label={`${t.details} · ${item.label}`} aria-keyshortcuts={pagedRowShortcuts}
    onKeyDown={navigate} onClick={event => openDetail(item, row, event.currentTarget)}>{preview(item.label)}</AButton>;
  const missingExtracts = analysis?.extracts.some(extract => !extractAvailable(extract));
  const needsPreviewSource = view === "pages" && !inspectedFile.current;
  const needsOriginal = needsPreviewSource || (view === "extracts" && missingExtracts);
  const detailLocation = detail?.source;
  const detailExtract = detail?.extract;
  const findingByteRange = detail?.showBytes ? detail.byteRange : undefined;

  return <div className={`tool-grid document-forensics-workbench ${analysis ? "has-document-forensics" : "empty-document-forensics"}`}>
    <section className="tool-panel wide-panel">
      <ToolPanelHeader title={t.office_pdf_source} actions={<AButton variant="text" disabled={!file && !analysis && !error} onClick={clear}>{t.clear}</AButton>} />
      <input className="hidden-file-input" ref={inputRef} type="file" accept=".pdf,.doc,.xls,.ppt,.docx,.xlsx,.pptx,.docm,.xlsm,.pptm,.dotm,.xlam" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; choose(file); }} />
      <div className={`desktop-drop-zone ${dragActive ? "active" : ""}`} role="button" tabIndex={0} onClick={() => inputRef.current?.click()} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }} onDragOver={(event) => { event.preventDefault(); setDragActive(true); }} onDragLeave={() => setDragActive(false)} onDrop={(event) => {
        setDragActive(false);
        const file = takeToolDropFiles(event)?.[0];
        if (file) choose(file);
      }}>
        <strong>{file?.name || (t.select_an_office_or_pdf_document)}</strong>
        <span>{file ? formatBytes(file.size) : "PDF · DOC/XLS/PPT · DOCX/XLSX/PPTX"}</span>
      </div>
      <div className="button-row"><AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.select_file}</AButton><AButton variant="filled" disabled={!file || loading} onClick={() => void analyze()}>{t.inspect_document}</AButton>{loading && <AButton variant="outlined" onClick={runtime.cancel}>{t.cancelEdit}</AButton>}</div>
      {file && file !== inspectedFile.current && <FileSelectionSummary names={[file.name]} label={t.pendingSourceFiles} />}
      {loading && !recovering && <ALinearProgress />}
      {!recovering && <FileOpenFeedback fileName={attemptName} currentName={analysis?.name} loading={loading} cancelled={cancelled} error={error} t={t} />}
      {workspace.state === "failed" && <div className="tool-storage-note" role="status">{t.automatic_restore_unavailable}</div>}
      {workspace.state === "saved" && workspace.reviewState === "failed" && <div className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</div>}
    </section>

    {analysis && <section ref={resultsRef} className="tool-panel wide-panel document-forensics-results">
      <ToolPanelHeader title={analysis.name} subtitle={`${analysis.kind} · ${analysis.subtype}`}
        actions={<AButton variant="outlined" onClick={exportJson}>JSON</AButton>} />
      <ASegmentedGroup className="document-forensics-tabs" value={view} selects="single">{VIEWS.filter(item => item !== "pages" || analysis.kind === "PDF").map(item =>
        <ASegmentedButton key={item} value={item} onClick={() => setView(item)}>{labels[item][english ? 1 : 0]}
          {item === "pages" ? ` (${analysis.pages})` : item !== "summary" ? ` (${counts[item]})` : ""}</ASegmentedButton>)}</ASegmentedGroup>

      {needsOriginal && <div className="document-recover-source">
        <p className="tool-storage-note">{needsPreviewSource
          ? (analysis.sourceSha256 ? t.documentPdfReopenHint : t.documentPdfInspectHint)
          : (analysis.sourceSha256 ? t.documentRecoverSourceHint : t.re_analyze_the_document_to_extract_this_item)}</p>
        <AButton variant="outlined" disabled={loading} onClick={() =>
          (analysis.sourceSha256 ? restoreInputRef : inputRef).current?.click()}>{analysis.sourceSha256 ? t.openOriginalFile : t.select_file}</AButton>
        <input className="hidden-file-input" ref={restoreInputRef} type="file" tabIndex={-1} aria-hidden="true" onChange={selectOriginal} />
      </div>}
      {recovering && (view === "pages" || view === "extracts") && <FileOpenFeedback fileName={attemptName} currentName={analysis.name}
        loading={loading} cancelled={cancelled} error={error} t={t} />}

      {active && pdfFile && (view === "pages" || previewedPdf === pdfFile) && <div hidden={view !== "pages"}>
        <PdfPages file={pdfFile} visible={view === "pages"} t={t}
          position={review.pages ?? firstPage} onChange={pages => setReview(current => ({ ...current, pages }))} />
      </div>}

      {view === "summary" && <>
        {analysis.findings.some(item => ["macro", "action", "external", "embedded"].includes(item.category)) && <AnalysisNotice level="warn" title={t.documentReviewTitle} english={english}>{t.documentReviewDetail}</AnalysisNotice>}
        {analysis.notes.map((note,index) => <WarningNotice key={index} text={note} level="info" english={english} />)}
        <InfoTable rows={[[t.container, `${analysis.kind} · ${analysis.subtype}`], [t.file_size, formatBytes(analysis.size)], [t.pages, analysis.pages ? String(analysis.pages) : "--"], [t.revisions, analysis.revisions ? String(analysis.revisions) : "--"], [t.package_parts_streams, String(analysis.entries.length)], [t.external_relationships, String(analysis.findings.filter((item) => item.category === "external").length)], [t.embedded_macro_items, String(analysis.findings.filter((item) => item.category === "embedded" || item.category === "macro").length)], [t.encrypted, analysis.encrypted ? (t.yes) : (t.no_indication)]]} /></>}

      {view === "findings" && (analysis.findings.length ? <DocumentResultTable
        t={t} label={labels.findings[english ? 1 : 0]} source={analysis.name} tab="findings" position={tables.findings}
        rows={analysis.findings} headings={[t.category, t.check, t.location, t.detail]} kindField="category"
        options={[{ value: "all", label: t.all_categories }, ...findingCategories.map(value => ({ value, label: categoryLabel(value, english) }))]}
        searchText={findingSearchText} onChange={update => changeTable("findings", update)}
        row={(item, index, navigate) => {
          const label = localizeAnalysisText(item.label, english);
          const text = localizeAnalysisText(item.detail, english);
          const byteRange = findingByteRanges.get(item);
          const finding = { label, text: item.detail, displayText: text, source: item.location, byteRange };
          const location = byteRange
            ? <AButton variant="text" className="document-value-action document-byte-location"
              aria-label={`${t.documentSourceBytes} · ${byteRange.offset}`}
              onClick={event => openDetail(finding, index, event.currentTarget, true)}
            >{formatOffset(byteRange.offset)}</AButton>
            : preview(item.location);
          return { key: index, severity: ["macro", "action", "external", "embedded"].includes(item.category) ? "warn" : "info",
            cells: [categoryLabel(item.category, english), detailsButton(finding, index, navigate), location, preview(text)] };
        }} /> : <div className="empty-state">{t.no_structural_issue_was_found_by_the_supported_checks}</div>)}

      {view === "metadata" && (analysis.metadata.length ? <DocumentResultTable
        t={t} label={labels.metadata[english ? 1 : 0]} source={analysis.name} tab="metadata" position={tables.metadata}
        rows={analysis.metadata} headings={[t.name, t.httpHeaderValue]} searchText={searchMetadata}
        onChange={update => changeTable("metadata", update)}
        row={([label, text], index, navigate) => ({ key: index,
          cells: [detailsButton({ label: localizeRowLabel(label, lang), text }, index, navigate), preview(text)] })} />
        : <div className="empty-state">{t.no_readable_document_metadata}</div>)}

      {view === "structure" && <>
        {structureOrigin && <AButton variant="text" className="document-back-source" onClick={backToSource}>{t.documentBackToSource}</AButton>}
        <DocumentResultTable t={t} label={labels.structure[english ? 1 : 0]} source={analysis.name} tab="structure"
          position={structureOrigin?.lookup ?? tables.structure} rows={analysis.entries} headings={[t.path_stream, t.kind, t.fileSize]}
          options={[{ value: "all", label: t.all_types }, ...structureKinds.map(value => ({ value, label: value }))]}
          kindField="kind" pathField="name" searchText={structureSearchText} onChange={update => changeTable("structure", update)}
          row={(item, index, navigate) => ({ key: index, cells: [detailsButton({ label: item.name, text: item.name }, index, navigate),
            item.kind, formatBytes(item.size)] })} />
      </>}

      {view === "extracts" && (analysis.extracts.length ? <DocumentResultTable
          t={t} label={labels.extracts[english ? 1 : 0]} source={analysis.name} tab="extracts" position={tables.extracts}
          rows={analysis.extracts} headings={[t.name, t.kind, t.fileSize, t.action]} searchText={extractSearchText}
          serialize={({ bytes: _bytes, ...extract }) => extract} onChange={update => changeTable("extracts", update)}
          row={(item, index, navigate) => ({ key: `${item.id}:${index}`, cells: [
            detailsButton({ label: item.name, text: item.name, source: item.location, extract: item }, index, navigate), item.kind, formatBytes(item.size),
            extractAvailable(item) ? <AButton variant="text" onClick={() => downloadExtract(item)}>{t.save}</AButton> : t.documentExtractNotInSnapshot,
          ] })} /> : <div className="empty-state">{t.no_extractable_embedded_item}</div>)}
    </section>}
    <Modal centered open={detail !== null} onCancel={() => setDetail(null)} className="structured-value-modal document-detail-modal"
      afterOpenChange={open => { if (open && detail?.showBytes) findingBytesRef.current?.focus(); }}
      title={detail ? preview(detail.label) : null} focusTriggerAfterClose={false} afterClose={() => {
        const destination = focusStructure.current
          ? resultsRef.current?.querySelector<HTMLButtonElement>("[data-document-row='0']")
          : detailTrigger.current;
        if (active && destination?.isConnected) destination.focus({ preventScroll: !focusStructure.current });
        focusStructure.current = false;
        detailTrigger.current = null;
      }}
      footer={<div className="button-row document-detail-actions">
        {detailLocation && entryPaths.has(detailLocation) && <AButton onClick={() => openStructure(detailLocation)}>{t.documentOpenLocation}</AButton>}
        {detailExtract && extractAvailable(detailExtract) && <AButton onClick={() => downloadExtract(detailExtract)}>{t.save}</AButton>}
        {detail?.byteRange && !detail.showBytes && <AButton onClick={() => setDetail({ ...detail, showBytes: true })}>{t.documentSourceBytes}</AButton>}
        <AButton variant="filled" disabled={!detail?.text} onClick={() => void copyText(detail?.text ?? "")}>{t.copy}</AButton>
      </div>}>
      {detail?.source && <code className="document-detail-source">{detail.source}</code>}
      <pre tabIndex={0} role="region" aria-label={t.detail} className="structured-full-value document-detail-value">{detail?.displayText ?? detail?.text}</pre>
      {findingByteRange && <section className="document-finding-bytes" aria-label={t.documentSourceBytes} tabIndex={-1} ref={findingBytesRef}>
        {inspectedFile.current ? <DocumentFindingBytes file={inspectedFile.current} range={findingByteRange} t={t} /> : <>
          <p className="tool-storage-note">{analysis?.sourceSha256 ? t.documentByteReopenHint : t.documentByteInspectHint}</p>
          <AButton variant="outlined" disabled={loading} onClick={() => {
            if (analysis?.sourceSha256) findingInputRef.current?.click();
            else {
              setDetail(null);
              inputRef.current?.click();
            }
          }}>{analysis?.sourceSha256 ? t.openOriginalFile : t.select_file}</AButton>
          <input className="hidden-file-input" ref={findingInputRef} type="file" tabIndex={-1} aria-hidden="true" onChange={selectOriginal} />
          {recovering && <FileOpenFeedback fileName={attemptName} currentName={analysis?.name}
            loading={loading} cancelled={cancelled} error={error} t={t} />}
          {recovering && loading && <AButton variant="text" onClick={runtime.cancel}>{t.cancelEdit}</AButton>}
        </>}
      </section>}
    </Modal>
  </div>;
}
