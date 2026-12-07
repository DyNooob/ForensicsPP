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

import { ErrorNotice, FileOpenFeedback } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import React from "react";
import { Modal } from "antd";
import { AutoTextarea } from "../components/AutoTextarea";
import { PageJump } from "../components/PageJump";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ALinearProgress, ASelect, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { iocRecordsToCsv, iocRecordsToStixBundle, iocSeverity } from "../features/ioc/analyzer";
import { buildIocEnvelope } from "../features/ioc/envelope";
import { IocSourceOccurrences } from "../features/ioc/SourceOccurrences";
import { useToolRuntime } from "../core/runtime";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { copy } from "../i18n";
import type { IocAnalysis, IocRecord } from "../models";
import { downloadTextFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { useStoredState } from "../utils/storage";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { takeToolDropFiles } from "../utils/droppedFiles";
import type { IocAnalysisRequest, IocAnalysisResult } from "../workers/ioc.worker";

const PAGE_SIZE = 200;
const FILE_PREVIEW_LENGTH = 64 * 1024;
const PASTED_SOURCE = "pasted text";
const EMPTY_ANALYSIS: IocAnalysis = { rows: [], records: [], findings: [], grouped: {} };
export const MAX_IOC_ANALYSIS_BYTES = 16 * 1024 * 1024;

type IocSnapshot = { text: string; source: string; size: number };

function isIocSnapshot(value: unknown): value is IocSnapshot {
  if (!value || typeof value !== "object") return false;
  const { text, source, size } = value as Partial<IocSnapshot>;
  return typeof text === "string" && text.length > 0 && text.length <= MAX_IOC_ANALYSIS_BYTES
    && typeof source === "string" && typeof size === "number" && Number.isSafeInteger(size)
    && size >= 0 && size <= MAX_IOC_ANALYSIS_BYTES;
}

function summarizeLines(lines: number[], limit: number) {
  if (lines.length <= limit) return lines.join(", ");
  return `${lines.slice(0, limit - 1).join(", ")} … ${lines.at(-1)}`;
}

function serializableRecords(records: IocRecord[]) {
  return records.map((record) => ({
    type: record.type,
    value: record.value,
    normalized: record.normalized,
    defanged: record.defanged,
    firstLine: record.line,
    lines: record.lines,
    count: record.count,
    severity: iocSeverity(record),
    risk: record.risk,
    contexts: record.contexts
  }));
}

const IOC_SAMPLE = `2026-03-14 08:21:11 连接 185.220.101.47:4444 尝试登录
恶意域名 callback.evil-c2.example 解析到 185.220.101.47
下载 http://185.220.101.47/payload.exe 后写入 C:\\\\Temp\\\\svchost.bin
样本 MD5 44d8869d6b6a0a33d9c6b8d2e2f0a1b2 SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
可疑发件人 attacker@spam.example 附件 invoice.js
`;

export function IocTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [text, setText, textReady] = useStoredState("ioc.text.v2", "");
  const [source, setSource] = useStoredState("ioc.source.v2", PASTED_SOURCE);
  const [legacyText, setLegacyText, legacyTextReady] = useStoredState("ioc.analyzedText.v2", "");
  const [legacySource, setLegacySource, legacySourceReady] = useStoredState("ioc.analyzedSource.v2", PASTED_SOURCE);
  const [pendingRestore, setPendingRestore] = React.useState<IocSnapshot>();
  const [report, setReport] = React.useState<{ snapshot: IocSnapshot; analysis: IocAnalysisResult }>();
  const restoreStarted = React.useRef(false);
  const { hydrated, state: workspaceState, save, clear: clearWorkspace } = useToolWorkspace({
    id: "ioc-analysis", version: 1, isValid: isIocSnapshot, onRestore: setPendingRestore,
  });
  const analysisRuntime = useToolRuntime("ioc", active, { background: true });
  const fileRuntime = useToolRuntime("ioc", active, { background: true });
  const { run: runAnalysis, commit: commitAnalysis } = analysisRuntime;
  const analyzing = analysisRuntime.status === "running";
  const loading = fileRuntime.status === "running";
  const [attempt, setAttempt] = React.useState<File>();
  const [imported, setImported] = React.useState<File>();
  const [editFullInput, setEditFullInput] = React.useState(false);
  const [filter, setFilter] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("");
  const [selectedId, setSelectedId] = React.useState("");
  const [indicatorView, setIndicatorView] = React.useState<"summary" | "source" | "returned">("summary");
  const [page, setPage] = React.useState(0);
  const [dropActive, setDropActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const resultsScroll = React.useRef<HTMLDivElement>(null);
  const analysis = report?.analysis ?? EMPTY_ANALYSIS;
  const analyzedSource = report?.snapshot.source ?? PASTED_SOURCE;
  const hasDraft = React.useMemo(() => text.trim().length > 0, [text]);
  const sourceSize = React.useMemo(() => imported?.size ?? (source === PASTED_SOURCE ? 0 : new Blob([text]).size), [imported, source, text]);
  const previewOnly = !editFullInput && text.length > FILE_PREVIEW_LENGTH && (imported !== undefined || source !== PASTED_SOURCE);
  const hasDraftChanges = Boolean(report && (report.snapshot.text !== text || analyzedSource !== source));
  const types = React.useMemo(() => Object.keys(analysis.grouped).sort(), [analysis.grouped]);
  const filteredRecords = React.useMemo(() => {
    const query = filter.trim().toLowerCase();
    return analysis.records.filter((record) => {
      if (typeFilter && record.type !== typeFilter) return false;
      if (!query) return true;
      return [record.type, record.value, record.normalized, record.defanged, record.context]
        .some(value => value.toLowerCase().includes(query))
        || (/^[\d ]+$/.test(query) && record.lines.join(" ").includes(query));
    });
  }, [analysis.records, filter, typeFilter]);
  const pageCount = Math.max(1, Math.ceil(filteredRecords.length / PAGE_SIZE));
  const visibleRecords = filteredRecords.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const selected = selectedId ? visibleRecords.find((record) => record.id === selectedId) ?? null : null;
  const totalSightings = React.useMemo(() => analysis.records.reduce((sum, record) => sum + record.count, 0), [analysis.records]);

  const changePage = React.useCallback((next: number) => {
    setPage(next);
    setSelectedId("");
    resultsScroll.current?.scrollTo({ top: 0 });
  }, []);

  const resetReview = React.useCallback(() => {
    setFilter("");
    setTypeFilter("");
    changePage(0);
  }, [changePage]);

  const handleText = (value: string) => {
    fileRuntime.reset();
    setAttempt(undefined);
    setImported(undefined);
    setText(value);
    setSource(PASTED_SOURCE);
  };
  useHomeToolDraft("ioc", active, {
    ready: textReady,
    hasExistingWork: Boolean(text || imported || loading),
    apply: handleText,
  });

  const handleFile = async (file?: File) => {
    if (!file || !active) return;
    fileRuntime.cancel();
    setAttempt(file);
    setDropActive(false);
    const oversized = file.size > MAX_IOC_ANALYSIS_BYTES;
    try {
      await fileRuntime.run(async ({ signal, requestId }) => {
        if (oversized) throw new Error(t.the_file_exceeds_the_16_mib_analysis_limit);
        const value = await file.text();
        signal.throwIfAborted();
        fileRuntime.commit(requestId, () => {
          setSource(file.name);
          setImported(file);
          setEditFullInput(false);
          setText(value);
          setAttempt(undefined);
        });
      }, { recovery: oversized ? "reset" : "retry" });
    } catch {
      // The runtime displays the attempt while retaining the current draft and report.
    }
  };

  const clear = () => {
    restoreStarted.current = true;
    analysisRuntime.reset();
    handleText("");
    clearWorkspace();
    setPendingRestore(undefined);
    setLegacyText("");
    setLegacySource(PASTED_SOURCE);
    setReport(undefined);
    clearAnalysisResult("ioc");
    setDropActive(false);
    setEditFullInput(false);
    if (inputRef.current) inputRef.current.value = "";
    resetReview();
  };

  const runSnapshot = React.useCallback(async (snapshot: IocSnapshot, mode: "extract" | "restore" | "migrate", file?: File) => {
    restoreStarted.current = true;
    setPendingRestore(undefined);
    const startedAt = new Date().toISOString();
    try {
      await runAnalysis(async ({ signal, requestId }) => {
        if (snapshot.size > MAX_IOC_ANALYSIS_BYTES) throw new Error(t.ioc_text_exceeds_the_16_mib_analysis_limit);
        const result = await runWorkerTask<IocAnalysisRequest, IocAnalysisResult>({
          createWorker: () => new Worker(new URL("../workers/ioc.worker.ts", import.meta.url), { type: "module" }),
          request: { text: snapshot.text, source: snapshot.source },
          signal,
          timeoutMs: 60_000,
        });
        commitAnalysis(requestId, () => {
          setReport({ snapshot, analysis: result });
          resetReview();
          if (mode !== "restore") save(snapshot);
          if (mode === "extract") publishAnalysisResult("ioc", buildIocEnvelope(result, {
            startedAt, sourceName: snapshot.source, sourceSize: file?.size ?? snapshot.size,
          }), [file]);
        });
      });
    } catch {
      // The runtime reports errors and leaves the previous report available.
    }
  }, [runAnalysis, commitAnalysis, resetReview, save, t.ioc_text_exceeds_the_16_mib_analysis_limit]);

  React.useEffect(() => {
    if (!active || restoreStarted.current || !hydrated) return;
    if (pendingRestore) {
      void runSnapshot(pendingRestore, "restore");
    } else if (legacyTextReady && legacySourceReady) {
      restoreStarted.current = true;
      if (legacyText.trim()) void runSnapshot({ text: legacyText, source: legacySource, size: new Blob([legacyText]).size }, "migrate");
    }
  }, [active, hydrated, pendingRestore, runSnapshot, legacyText, legacySource, legacyTextReady, legacySourceReady]);

  React.useEffect(() => {
    if (workspaceState !== "saved" || !report || !legacyTextReady || !legacySourceReady || !legacyText) return;
    setLegacyText("");
    setLegacySource(PASTED_SOURCE);
  }, [workspaceState, report, legacyText, legacyTextReady, legacySourceReady, setLegacyText, setLegacySource]);

  const analyze = () => {
    if (!active || !hasDraft || analyzing) return;
    void runSnapshot({ text, source, size: new Blob([text]).size }, "extract", imported);
  };

  const exportJson = () => downloadTextFile(
    `ioc-${Date.now()}.json`,
    JSON.stringify({ source: analyzedSource, generatedAt: new Date().toISOString(), records: serializableRecords(filteredRecords) }, null, 2),
    "application/json;charset=utf-8"
  );

  return (
    <div className={`tool-grid ioc-simple-workbench ioc-workbench ${report ? "has-ioc" : "empty-ioc"}`}>
      <section className="tool-panel wide-panel ioc-simple-source-panel">
        <ToolPanelHeader
          title={t.inputText}
          actions={<AButton variant="text" disabled={!text && !report && !attempt && !analysisRuntime.error && !analyzing} onClick={clear}>{t.clear}</AButton>}
        />
        <input className="hidden-file-input" ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".log,.txt,.csv,.json,text/*,application/json" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void handleFile(file); }} />
        <div
          className={`desktop-drop-zone text-tool-drop-zone ${dropActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }}
          onDragLeave={() => setDropActive(false)}
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void handleFile(file);
          }}
        >
          <strong>{source === PASTED_SOURCE ? t.dropFileTitle : source}</strong>
          <span>{source === PASTED_SOURCE ? t.dropFileHint : formatBytes(sourceSize)}</span>
        </div>
        <div className="button-row ioc-simple-source-actions">
          <AButton variant="outlined" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.uploadIocText}</AButton>
          <AButton variant="text" onClick={() => handleText(IOC_SAMPLE)}>{t.load_sample}</AButton>
          <AButton variant="filled" disabled={!hasDraft || analyzing} onClick={analyze}>{analyzing ? t.extracting : t.extract_indicators}</AButton>
          {analyzing && <AButton variant="outlined" onClick={analysisRuntime.cancel}>{t.iocCancelExtraction}</AButton>}
          {loading && <AButton variant="outlined" onClick={fileRuntime.cancel}>{t.iocCancelFileRead}</AButton>}
        </div>
        <FileOpenFeedback fileName={attempt?.name ?? ""} currentName={source === PASTED_SOURCE ? undefined : source}
          loading={loading} cancelled={fileRuntime.status === "cancelled"} error={fileRuntime.error?.error ?? ""}
          onRetry={attempt && (fileRuntime.status === "cancelled" || fileRuntime.error?.recovery === "retry")
            ? () => void handleFile(attempt) : undefined} t={t} />
        {analyzing && <ALinearProgress />}
        {analysisRuntime.status === "cancelled" && <p className="tool-storage-note" role="status">{t.iocExtractionCancelled}</p>}
        {analysisRuntime.error && <ErrorNotice message={analysisRuntime.error.error} english={t.waiting === "Waiting"} />}
        {previewOnly && <div className="button-row ioc-file-preview">
          <span>{t.iocFilePreview.replace("{count}", FILE_PREVIEW_LENGTH.toLocaleString())}</span>
          <AButton variant="text" onClick={() => setEditFullInput(true)}>{t.iocEditFullInput}</AButton>
        </div>}
        <AutoTextarea className="single-textarea ioc-simple-input" aria-label={t.text_to_scan_for_iocs}
          value={previewOnly ? text.slice(0, FILE_PREVIEW_LENGTH) : text} readOnly={previewOnly}
          onChange={(event) => handleText(event.target.value)} placeholder={t.textPlaceholder} spellCheck={false} />
      </section>

      {report && (
        <section className="tool-panel wide-panel ioc-simple-results-panel">
          <ToolPanelHeader
            title={t.indicators}
            subtitle={`${filteredRecords.length.toLocaleString()} / ${analysis.records.length.toLocaleString()}`}
            actions={<>
              <AButton variant="outlined" disabled={!filteredRecords.length} onClick={() => void copyText(filteredRecords.map((record) => record.normalized).join("\n"))}>{t.iocCopyNormalized}</AButton>
              <AButton variant="text" disabled={!filteredRecords.length} onClick={() => void copyText(filteredRecords.map((record) => record.defanged).join("\n"))}>{t.defangedUrl}</AButton>
            </>}
          />

          <div className="ioc-simple-summary">
            <span><small>{t.unique_indicators}</small><strong>{analysis.records.length}</strong></span>
            <span><small>{t.sightings}</small><strong>{totalSightings}</strong></span>
            <span><small>{t.types}</small><strong>{types.length}</strong></span>
            <span><small>{t.iocSource}</small><strong title={analyzedSource}>{analyzedSource}</strong></span>
          </div>
          {hasDraftChanges && <p className="tool-storage-note ioc-draft-notice" role="status">{t.iocPreviousResult}</p>}
          {workspaceState === "failed" && <p className="tool-storage-note" role="status">{t.automatic_restore_unavailable}</p>}

          <div className="ioc-simple-toolbar">
            <div className="ioc-simple-filters">
              <input className="text-input" aria-label={t.iocFilter} value={filter} onChange={(event) => {
                setFilter(event.target.value);
                changePage(0);
              }} placeholder={t.iocFilter} />
              <ASelect aria-label={t.ioc_type} value={typeFilter} onChange={(value) => {
                setTypeFilter(String(value));
                changePage(0);
              }} options={[{ value: "", label: t.regexTypeAll }, ...types.map((type) => ({ value: type, label: type }))]} />
            </div>
            <div className="button-row compact-buttons">
              <AButton variant="outlined" disabled={!filteredRecords.length} onClick={() => downloadTextFile(`ioc-${Date.now()}.csv`, iocRecordsToCsv(filteredRecords), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
              <AButton variant="text" disabled={!filteredRecords.length} onClick={exportJson}>{t.exportJson}</AButton>
              <AButton variant="text" disabled={!filteredRecords.length} onClick={() => downloadTextFile(`ioc-stix-${Date.now()}.json`, iocRecordsToStixBundle(filteredRecords, analyzedSource), "application/json;charset=utf-8")}>{t.iocExportStix}</AButton>
            </div>
          </div>

          {visibleRecords.length ? (
            <ResponsiveDataTable className="ioc-simple-table" scrollClassName="ioc-simple-table-scroll" scrollRef={resultsScroll}
              label={t.indicators} headings={[t.iocResultType, t.iocNormalized, t.iocCount, t.iocLine, t.defangedUrl, t.action]}
              pagination={{ first: page * PAGE_SIZE, total: filteredRecords.length }}
              rows={visibleRecords.map(record => ({
                key: record.id,
                cells: [
                  record.type,
                  <AButton variant="text" className="ioc-indicator-link" aria-haspopup="dialog" onClick={() => {
                    setIndicatorView("summary");
                    setSelectedId(record.id);
                  }}>
                    {record.normalized}
                  </AButton>,
                  record.count.toLocaleString(),
                  summarizeLines(record.lines, 4),
                  <code className="ioc-defanged-value">{record.defanged}</code>,
                  <AButton variant="text" aria-label={`${t.copy} ${record.normalized}`} onClick={() => void copyText(record.normalized)}>{t.copy}</AButton>,
                ],
              }))} />
          ) : <div className="empty-state">{t.no_matching_indicators}</div>}

          {filteredRecords.length > PAGE_SIZE && (
            <div className="ioc-simple-pagination">
              <AButton variant="outlined" disabled={page === 0} onClick={() => changePage(page - 1)}>{t.previous}</AButton>
              <PageJump t={t} page={page} pageCount={pageCount} scope={filteredRecords} onPageChange={changePage} />
              <AButton variant="outlined" disabled={page + 1 >= pageCount} onClick={() => changePage(page + 1)}>{t.next}</AButton>
            </div>
          )}
        </section>
      )}

      <Modal title={t.selected_indicator} open={active && !!selected} onCancel={() => setSelectedId("")}
        footer={selected && <AButton variant="outlined" onClick={() => setIndicatorView(indicatorView === "source" ? "returned" : "source")}>
          {indicatorView === "source" ? t.iocBackToIndicator : t.iocViewOriginalOccurrences}
        </AButton>} className="structured-value-modal ioc-detail-modal" width={640} centered destroyOnHidden>
        {selected && indicatorView !== "source" && <>
          <InfoTable rows={[
            [t.detectedType, selected.type],
            [t.sampleValue, selected.value],
            [t.iocNormalized, selected.normalized],
            [t.defangedUrl, selected.defanged],
            [t.iocCount, selected.count.toLocaleString()],
            [t.iocLine, summarizeLines(selected.lines, 20) || "--"],
          ]} />
          <div className="button-row ioc-detail-actions">
            <AButton variant="outlined" onClick={() => void copyText(selected.normalized)}>{t.iocCopyNormalized}</AButton>
            <AButton variant="text" onClick={() => void copyText(selected.defanged)}>{t.defangedUrl}</AButton>
            <AButton variant="text" onClick={() => void copyText(selected.lines.join(", "))}>{t.iocCopyAllLines}</AButton>
          </div>
          <label className="ioc-simple-context">
            <span>{t.iocContext}</span>
            <AutoTextarea className="single-textarea compact-textarea" value={selected.contexts.join("\n---\n") || selected.context || selected.value} readOnly />
          </label>
        </>}
        {selected && report && indicatorView !== "summary" && <div hidden={indicatorView !== "source"}>
          <IocSourceOccurrences key={selected.id} record={selected} text={report.snapshot.text} ranges={report.analysis.sourceRanges}
            source={analyzedSource === PASTED_SOURCE ? t.pasted_text : analyzedSource}
            active={active && indicatorView === "source"} t={t} />
        </div>}
      </Modal>
    </div>
  );
}
