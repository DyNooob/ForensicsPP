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

import { ErrorNotice } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ALinearProgress, ASelect, InfoTable, ToolPanelHeader } from "../components/ui";
import { analyzeIocs, iocRecordsToStixBundle } from "../features/ioc/analyzer";
import { buildIocEnvelope } from "../features/ioc/envelope";
import { useStaleRunGuard } from "../core/runtime";
import { publishAnalysisResult } from "../features/analysis/resultStore";
import { copy } from "../i18n";
import type { IocAnalysis, IocRecord } from "../models";
import { downloadTextFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { useStoredState } from "../utils/storage";

const PAGE_SIZE = 200;
export const MAX_IOC_ANALYSIS_BYTES = 16 * 1024 * 1024;

function recordsToCsv(records: IocRecord[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  return [
    ["type", "value", "normalized", "defanged", "first_line", "lines", "count", "context"].join(","),
    ...records.map((record) => [
      record.type,
      record.value,
      record.normalized,
      record.defanged,
      record.line,
      record.lines.join(";"),
      record.count,
      record.context
    ].map(escape).join(","))
  ].join("\n");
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
    contexts: record.contexts
  }));
}

const IOC_SAMPLE = `2026-03-14 08:21:11 连接 185.220.101.47:4444 尝试登录
恶意域名 callback.evil-c2.example 解析到 185.220.101.47
下载 http://185.220.101.47/payload.exe 后写入 C:\\\\Temp\\\\svchost.bin
样本 MD5 44d8869d6b6a0a33d9c6b8d2e2f0a1b2 SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
可疑发件人 attacker@spam.example 附件 invoice.js
`;

export function IocTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {  const [text, setText] = useStoredState("ioc.text.v2", "");
  const [source, setSource] = useStoredState("ioc.source.v2", "pasted text");
  const [analyzedText, setAnalyzedText] = useStoredState("ioc.analyzedText.v2", "");
  const [analyzedSource, setAnalyzedSource] = useStoredState("ioc.analyzedSource.v2", "pasted text");
  useHomeToolDraft("ioc", active, (draft) => {
    setText(draft);
    setSource("pasted text");
    setAnalyzedText("");
  });
  const [filter, setFilter] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("");
  const [selectedId, setSelectedId] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [dropActive, setDropActive] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [sourceSize, setSourceSize] = React.useState(() => new TextEncoder().encode(text).length);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);
  const fileReadRef = React.useRef(0);
  const guard = useStaleRunGuard(active);
  const hasInput = analyzedText.trim().length > 0;
  const [analysis, setAnalysis] = React.useState<IocAnalysis>(() => analyzeIocs("", "pasted text"));
  const types = React.useMemo(() => Object.keys(analysis.grouped).sort(), [analysis.grouped]);
  const filteredRecords = React.useMemo(() => {
    const query = filter.trim().toLowerCase();
    return analysis.records.filter((record) => {
      if (typeFilter && record.type !== typeFilter) return false;
      if (!query) return true;
      return [record.type, record.value, record.normalized, record.defanged, record.lines.join(" "), record.context]
        .join(" ")
        .toLowerCase()
        .includes(query);
    });
  }, [analysis.records, filter, typeFilter]);
  const pageCount = Math.max(1, Math.ceil(filteredRecords.length / PAGE_SIZE));
  const visibleRecords = filteredRecords.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const selected = selectedId ? visibleRecords.find((record) => record.id === selectedId) ?? null : null;
  const totalSightings = analysis.records.reduce((sum, record) => sum + record.count, 0);

  React.useEffect(() => {
    setPage(0);
  }, [filter, typeFilter]);

  React.useEffect(() => {
    if (page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);

  React.useEffect(() => {
    if (selectedId && !analysis.records.some((record) => record.id === selectedId)) setSelectedId("");
  }, [analysis.records, selectedId]);

  const resetReview = () => {
    setFilter("");
    setTypeFilter("");
    setSelectedId("");
    setPage(0);
  };

  React.useEffect(() => {
    if (!analyzedText.trim()) {
      setAnalysis(analyzeIocs("", analyzedSource));
      return;
    }
    setAnalysis(analyzeIocs(analyzedText, analyzedSource));
    resetReview();
  }, [analyzedSource, analyzedText]);

  const cancelAnalysis = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setAnalyzing(false);
  };

  React.useEffect(() => {
    if (active) return;
    fileReadRef.current += 1;
    cancelAnalysis();
    setLoading(false);
    setDropActive(false);
  }, [active]);

  const handleText = (value: string) => {
    fileReadRef.current += 1;
    cancelAnalysis();
    setLoading(false);
    setError("");
    setText(value);
    setSource("pasted text");
    setSourceSize(new TextEncoder().encode(value).length);
    setAnalyzedText("");
    resetReview();
  };

  const handleFile = async (file?: File) => {
    if (!file || !active) return;
    cancelAnalysis();
    const requestId = ++fileReadRef.current;
    setLoading(true);
    setError("");
    setDropActive(false);
    try {
      if (file.size > MAX_IOC_ANALYSIS_BYTES) {
        setError(t.the_file_exceeds_the_16_mib_analysis_limit);
        return;
      }
      const value = await file.text();
      if (!active || requestId !== fileReadRef.current) return;
      setSource(file.name);
      setSourceSize(file.size);
      setText(value);
      setAnalyzedText("");
      resetReview();
    } catch (caught) {
      if (requestId === fileReadRef.current) setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (requestId === fileReadRef.current) setLoading(false);
    }
  };

  const clear = () => {
    fileReadRef.current += 1;
    guard.next();
    cancelAnalysis();
    setLoading(false);
    setText("");
    setSource("pasted text");
    setSourceSize(0);
    setAnalyzedText("");
    setAnalyzedSource("pasted text");
    setAnalysis(analyzeIocs("", "pasted text"));
    setError("");
    setDropActive(false);
    if (inputRef.current) inputRef.current.value = "";
    resetReview();
  };

  const analyze = async () => {
    if (!active || !text.trim() || analyzing) return;
    if (new TextEncoder().encode(text).length > MAX_IOC_ANALYSIS_BYTES) {
      setError(t.ioc_text_exceeds_the_16_mib_analysis_limit);
      return;
    }
    cancelAnalysis();
    const requestId = guard.next();
    const controller = new AbortController();
    abortRef.current = controller;
    const nextText = text;
    const nextSource = source;
    setAnalyzing(true);
    setError("");
    try {
      const result = await runWorkerTask<{ text: string; source: string }, IocAnalysis>({
        createWorker: () => new Worker(new URL("../workers/ioc.worker.ts", import.meta.url), { type: "module" }),
        request: { text: nextText, source: nextSource },
        signal: controller.signal,
        timeoutMs: 60_000
      });
      if (!active || controller.signal.aborted || !guard.isCurrent(requestId)) return;
      setAnalyzedText(nextText);
      setAnalyzedSource(nextSource);
      guard.commit(requestId, () => {
        setAnalysis(result);
        publishAnalysisResult("ioc", buildIocEnvelope(result, { sourceName: nextSource, sourceSize: new TextEncoder().encode(nextText).length }));
        resetReview();
      });
    } catch (caught) {
      if (!(caught instanceof DOMException && caught.name === "AbortError")) setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setAnalyzing(false);
      }
    }
  };

  React.useEffect(() => () => {
    abortRef.current?.abort();
  }, []);

  const exportJson = () => downloadTextFile(
    `ioc-${Date.now()}.json`,
    JSON.stringify({ source: analyzedSource, generatedAt: new Date().toISOString(), records: serializableRecords(filteredRecords) }, null, 2),
    "application/json;charset=utf-8"
  );

  return (
    <div className={`tool-grid ioc-simple-workbench ioc-workbench ${hasInput ? "has-ioc" : "empty-ioc"}`}>
      {(loading || analyzing) && <div className="wide-panel"><ALinearProgress /></div>}
      {error && <div className="wide-panel"><ErrorNotice message={error} /></div>}

      <section className="tool-panel wide-panel ioc-simple-source-panel">
        <ToolPanelHeader
          title={t.inputText}
          actions={<AButton variant="text" disabled={!text && !hasInput && !error && !loading} onClick={clear}>{t.clear}</AButton>}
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
          onDrop={(event) => { event.preventDefault(); setDropActive(false); void handleFile(event.dataTransfer.files?.[0]); }}
        >
          <strong>{source === "pasted text" ? t.dropFileTitle : source}</strong>
          <span>{source === "pasted text" ? t.dropFileHint : formatBytes(sourceSize)}</span>
        </div>
        <div className="ioc-simple-source-actions">
          <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.uploadIocText}</AButton>
          <AButton variant="text" onClick={() => handleText(IOC_SAMPLE)}>{t.load_sample}</AButton>
          <AButton variant="filled" disabled={!text.trim() || analyzing} onClick={() => void analyze()}>{analyzing ? (t.extracting) : (t.extract_indicators)}</AButton>
        </div>
        <AutoTextarea className="single-textarea ioc-simple-input" aria-label={t.text_to_scan_for_iocs} value={text} onChange={(event) => handleText(event.target.value)} placeholder={t.textPlaceholder} />
      </section>

      {hasInput && (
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
            <span><small>{t.iocSource}</small><strong>{analyzedSource}</strong></span>
          </div>

          <div className="ioc-simple-toolbar">
            <div className="ioc-simple-filters">
              <input className="text-input" aria-label={t.iocFilter} value={filter} onChange={(event) => setFilter(event.target.value)} placeholder={t.iocFilter} />
              <span role="status">{filteredRecords.length.toLocaleString()} / {analysis.records.length.toLocaleString()}</span>
              <ASelect aria-label={t.ioc_type} value={typeFilter} onChange={(value) => setTypeFilter(String(value))} options={[{ value: "", label: t.regexTypeAll }, ...types.map((type) => ({ value: type, label: type }))]} />
            </div>
            <div className="button-row compact-buttons">
              <AButton variant="outlined" disabled={!filteredRecords.length} onClick={() => downloadTextFile(`ioc-${Date.now()}.csv`, recordsToCsv(filteredRecords), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
              <AButton variant="text" disabled={!filteredRecords.length} onClick={exportJson}>{t.exportJson}</AButton>
              <AButton variant="text" disabled={!filteredRecords.length} onClick={() => downloadTextFile(`ioc-stix-${Date.now()}.json`, iocRecordsToStixBundle(filteredRecords, analyzedSource), "application/json;charset=utf-8")}>{t.iocExportStix}</AButton>
            </div>
          </div>

          {visibleRecords.length ? (
            <div className="table-scroll ioc-simple-table-scroll">
              <table className="data-table ioc-simple-table">
                <thead><tr><th>{t.detectedType}</th><th>{t.iocNormalized}</th><th>{t.iocCount}</th><th>{t.iocLine}</th><th>Defanged</th><th /></tr></thead>
                <tbody>
                  {visibleRecords.map((record) => (
                    <tr className={selected?.id === record.id ? "selected-row" : ""} key={record.id} onClick={() => setSelectedId(record.id)}>
                      <td>{record.type}</td>
                      <td className="mono-cell ioc-simple-value">{record.normalized}</td>
                      <td>{record.count}</td>
                      <td>{record.lines.join(", ")}</td>
                      <td className="mono-cell ioc-simple-value">{record.defanged}</td>
                      <td><AButton variant="text" onClick={(event) => { event.stopPropagation(); void copyText(record.normalized); }}>{t.copy}</AButton></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="empty-state">{t.no_matching_indicators}</div>}

          {filteredRecords.length > PAGE_SIZE && (
            <div className="ioc-simple-pagination">
              <AButton variant="outlined" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>{t.previous}</AButton>
              <span>{page + 1} / {pageCount}</span>
              <AButton variant="outlined" disabled={page + 1 >= pageCount} onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))}>{t.next}</AButton>
            </div>
          )}
        </section>
      )}

      {selected && (
        <section className="tool-panel wide-panel ioc-simple-detail-panel">
          <ToolPanelHeader
            title={t.selected_indicator}
            actions={<>
              <AButton variant="outlined" onClick={() => void copyText(selected.normalized)}>{t.copy}</AButton>
              <AButton variant="text" onClick={() => void copyText(selected.defanged)}>{t.defangedUrl}</AButton>
            </>}
          />
          <InfoTable rows={[
            [t.detectedType, selected.type],
            [t.sampleValue, selected.value],
            [t.iocNormalized, selected.normalized],
            [t.defangedUrl, selected.defanged],
            [t.iocCount, String(selected.count)],
            [t.iocLine, selected.lines.join(", ") || "--"]
          ]} />
          <label className="ioc-simple-context">
            <span>{t.iocContext}</span>
            <AutoTextarea className="single-textarea compact-textarea" value={selected.contexts.join("\n---\n") || selected.context || selected.value} readOnly />
          </label>
        </section>
      )}
    </div>
  );
}
