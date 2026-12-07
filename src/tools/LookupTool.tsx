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
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { Dropdown } from "antd";
import { DownOutlined } from "@ant-design/icons";
import { AutoTextarea } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, ToolPanelHeader } from "../components/ui";
import { copyText } from "../utils/clipboard";
import { downloadBlob, downloadTextFile, formatBytes } from "../utils/files";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildLookupEnvelope } from "../features/lookup/envelope";
import { lookupFieldLabel, lookupFieldValue, lookupResultsToCsv, lookupResultsToXlsx } from "../features/lookup/export";
import { loadOfflineLookupPayload, lookupDataPackMessage, type LookupDataPackId } from "../features/lookup/dataPacks";
import { lookupResultStatus, normalizeLookupValue, splitLookupInput } from "../features/lookup/rules";
import type { LookupKind, LookupResult, ResolvedLookupKind } from "../features/lookup/rules";
import type { Translation } from "../i18n";
import type { Lang } from "../models";

const MAX_BATCH = 5000;
const PAGE_SIZE = 100;

type PackState = { state: "idle" | "loading" | "ready" | "error"; detail: string };
type WorkerMessage =
  | { type: "progress"; requestId: number; pack: LookupDataPackId; state: PackState["state"]; detail?: string }
  | { type: "offline-pack"; requestId: number; pack: LookupDataPackId; port: MessagePort }
  | { type: "batch-progress"; requestId: number; completed: number; total: number }
  | { type: "result"; requestId: number; results: LookupResult[] }
  | { type: "error"; requestId: number; error: string };

function displayFields(result: LookupResult, lang: Lang) {
  return Object.entries(result.fields).filter(([, value]) => value).map(([key, value]) => [lookupFieldLabel(key, lang), lookupFieldValue(key, value, lang)] as const);
}

export function LookupTool({ t, lang, active = true }: { t: Translation; lang: Lang; active?: boolean }) {
  const zh = lang === "zh";
  const labels = React.useMemo(() => zh ? {
    title: "归属地与规则核验",
    subtitle: "每行一条，最多 5,000 条。IP、手机号与行政区划数据按类型加载并缓存。",
    placeholder: "例如：\n113.118.113.77\n2001:4860:4860::8888\n13800138000\n11010519491231002X\n622202…",
    run: "开始查询",
    running: "正在查询",
    clear: "清空",
    sample: "载入示例",
    results: "查询结果",
    exportResults: "导出结果",
    exportXlsx: "Excel (.xlsx) · 保留号码原文",
    exportCsv: "CSV · 原始数据",
    exportTooLong: "部分内容超过 Excel 单元格容量，可改用原始 CSV 导出。",
    copyJson: "复制 JSON",
    searchResults: "搜索查询结果",
    allStatuses: "全部状态",
    failedOnly: "规则未通过",
    unmatchedOnly: "规则有效 / 库无记录",
    filterStatus: "筛选结果状态",
    resetFilter: "重置筛选",
    noMatches: "没有符合筛选条件的结果。",
    input: "输入",
    type: "类型",
    status: "状态",
    summary: "结果摘要",
    details: "详情与依据",
    originalInput: "原始输入",
    valid: "通过",
    invalid: "未通过",
    unconfirmed: "待核验",
    unmatched: "通过·未命中",
    empty: "输入后执行查询。自动模式按行识别 IP、手机号、身份证号和银行卡号。",
    source: "数据源",
    cached: "已加载",
    loadingPack: "正在加载数据包",
    error: "查询失败",
    unavailable: "查询未完成",
    limit: "超过 5,000 条，请拆分批次后查询。",
    auto: "自动识别",
    ip: "IP 地址",
    phone: "手机号",
    id: "身份证号",
    bank: "银行卡号"
  } : {
    title: "Local Attribution & Rule Checks",
    subtitle: "Enter one or many values, one per line. Processing stays in the browser; large static packs load only when their type is first used and are cached.",
    placeholder: "Examples:\n113.118.113.77\n2001:4860:4860::8888\n13800138000\n11010519491231002X\n622202…",
    run: "Run lookup",
    running: "Looking up",
    clear: "Clear",
    sample: "Load samples",
    results: "Results",
    exportResults: "Export results",
    exportXlsx: "Excel (.xlsx) · Keep identifiers as text",
    exportCsv: "CSV · Raw data",
    exportTooLong: "Some values exceed Excel’s cell limits. Export as raw CSV to keep the full text.",
    copyJson: "Copy JSON",
    searchResults: "Search results",
    allStatuses: "All statuses",
    failedOnly: "Rules failed",
    unmatchedOnly: "Rules pass; no database match",
    filterStatus: "Filter result status",
    resetFilter: "Reset filters",
    noMatches: "No results match the current filters.",
    input: "Input",
    type: "Type",
    status: "Status",
    summary: "Summary",
    details: "Details & basis",
    originalInput: "Original input",
    valid: "Pass",
    invalid: "Failed",
    unconfirmed: "Unconfirmed",
    unmatched: "Rules pass; no database match",
    empty: "Enter values to begin. Auto mode recognizes IPs, mobile numbers, Chinese IDs, and bank cards per line.",
    source: "Source",
    cached: "Loaded",
    loadingPack: "Loading data pack",
    error: "Lookup failed",
    unavailable: "Lookup incomplete",
    limit: "More than 5,000 values. Split the input into smaller batches.",
    auto: "Auto detect",
    ip: "IP address",
    phone: "Mobile",
    id: "Chinese ID",
    bank: "Bank card"
  }, [zh]);
  const [kind, setKind] = React.useState<LookupKind>("auto");
  const [input, setInput] = React.useState("");
  const [results, setResults] = React.useState<LookupResult[]>([]);
  const [resultQuery, setResultQuery] = React.useState("");
  const [resultStatus, setResultStatus] = React.useState("all");
  const [resultPage, setResultPage] = React.useState(0);
  const [exportLimit, setExportLimit] = React.useState(false);
  const resultIndex = React.useMemo(() => results.map((result) => {
    const fields = Object.entries(result.fields).flatMap(([key, value]) => {
      const displayed = lookupFieldValue(key, value, lang);
      return displayed === value ? [value] : [value, displayed];
    });
    return {
      result,
      status: lookupResultStatus(result),
      text: [result.input, result.normalized, result.summary, result.source, result.dataVersion, ...fields, ...result.notes].join(" ").toLowerCase(),
    };
  }), [results, lang]);
  const filteredResults = React.useMemo(() => {
    const query = normalizeLookupValue(resultQuery).toLowerCase();
    if (resultStatus === "all" && !query) return results;
    return resultIndex
      .filter(({ status, text }) => (resultStatus === "all" || status === resultStatus) && (!query || text.includes(query)))
      .map(({ result }) => result);
  }, [results, resultIndex, resultQuery, resultStatus]);
  const pageCount = Math.max(1, Math.ceil(filteredResults.length / PAGE_SIZE));
  const currentPage = Math.min(resultPage, pageCount - 1);
  const pageStart = currentPage * PAGE_SIZE;
  const visibleResults = filteredResults.slice(pageStart, pageStart + PAGE_SIZE);
  const { viewport: resultsScroll, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: PAGE_SIZE, rows: filteredResults, selector: ".lookup-row-details > summary", onPageChange: setResultPage,
  });
  const resultCount = filteredResults.length === results.length
    ? results.length.toLocaleString()
    : `${filteredResults.length.toLocaleString()} / ${results.length.toLocaleString()}`;
  const resetResultView = () => { setResultQuery(""); setResultStatus("all"); setResultPage(0); setExportLimit(false); };

  const exportResults = (format: string) => {
    const filename = `lookup-${Date.now()}`;
    setExportLimit(false);
    if (format === "csv") {
      downloadTextFile(`${filename}.csv`, lookupResultsToCsv(filteredResults), "text/csv;charset=utf-8");
      return;
    }
    const workbook = lookupResultsToXlsx(filteredResults, lang);
    if (!workbook) {
      setExportLimit(true);
      return;
    }
    downloadBlob(`${filename}.xlsx`, new Blob([workbook], { type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" }));
  };
  const [busy, setBusy] = React.useState(false);
  useWorkspaceSessionData(Boolean(input || results.length));
  const [error, setError] = React.useState("");
  const [progress, setProgress] = React.useState(0);
  const [packStates, setPackStates] = React.useState<Partial<Record<LookupDataPackId, PackState>>>({});
  const workerRef = React.useRef<Worker | null>(null);
  const packAbortRef = React.useRef<AbortController | null>(null);
  const workerBusyRef = React.useRef(false);
  const requestIdRef = React.useRef(0);
  const runContextRef = React.useRef<{ startedAt: string; kind: LookupKind; lang: Lang }>({ startedAt: "", kind: "auto", lang });

  const stop = React.useCallback((releaseWorker = false) => {
    requestIdRef.current += 1;
    if (releaseWorker || workerBusyRef.current) {
      packAbortRef.current?.abort();
      workerRef.current?.terminate();
      workerRef.current = null;
      packAbortRef.current = null;
    }
    workerBusyRef.current = false;
    setBusy(false);
    setProgress(0);
    setPackStates({});
  }, []);

  const ensureWorker = () => {
    if (workerRef.current) return workerRef.current;
    const worker = new Worker(new URL("../features/lookup/lookup.worker.ts", import.meta.url), { type: "module" });
    const packController = new AbortController();
    packAbortRef.current = packController;
    workerRef.current = worker;
    worker.onmessage = (event: MessageEvent<WorkerMessage>) => {
      const message = event.data;
      if (message.requestId !== requestIdRef.current) {
        if (message.type === "offline-pack") message.port.close();
        return;
      }
      if (message.type === "offline-pack") {
        void loadOfflineLookupPayload(message.pack, packController.signal).catch(() => null).then((payload) => {
          if (!packController.signal.aborted) message.port.postMessage(payload);
          message.port.close();
        });
      } else if (message.type === "progress") {
        setPackStates((current) => ({ ...current, [message.pack]: { state: message.state, detail: message.detail ?? "" } }));
      } else if (message.type === "batch-progress") {
        setProgress(Math.round(message.completed / Math.max(1, message.total) * 100));
      } else if (message.type === "result") {
        workerBusyRef.current = false;
        resetResultView();
        setResults(message.results);
        setProgress(100);
        setBusy(false);
        publishAnalysisResult("lookup", buildLookupEnvelope(message.results, {
          lang: runContextRef.current.lang,
          kind: runContextRef.current.kind,
          startedAt: runContextRef.current.startedAt || new Date().toISOString()
        }));
      } else if (message.type === "error") {
        workerBusyRef.current = false;
        setError(message.error);
        setBusy(false);
      }
    };
    worker.onerror = (event) => {
      stop(true);
      setError(event.message || "Lookup worker failed");
    };
    return worker;
  };

  React.useEffect(() => () => {
    requestIdRef.current += 1;
    packAbortRef.current?.abort();
    workerRef.current?.terminate();
    workerRef.current = null;
  }, []);

  useHomeToolDraft("lookup", active, {
    hasExistingWork: Boolean(input || results.length || busy),
    apply: (draft) => {
      stop();
      resetResultView();
      setResults((current) => current.length ? [] : current);
      setError("");
      clearAnalysisResult("lookup");
      setInput(draft);
      setKind("auto");
    },
  });

  React.useEffect(() => {
    if (active) return;
    stop(true);
  }, [active, stop]);

  const values = React.useMemo(() => splitLookupInput(input, MAX_BATCH + 1), [input]);
  const overLimit = values.length > MAX_BATCH;
  const run = () => {
    if (!values.length || overLimit) return;
    if (busy) stop();
    const requestId = requestIdRef.current + 1;
    requestIdRef.current = requestId;
    workerBusyRef.current = true;
    setBusy(true);
    setError("");
    resetResultView();
    setResults((current) => current.length ? [] : current);
    clearAnalysisResult("lookup");
    setProgress(0);
    setPackStates({});
    runContextRef.current = { startedAt: new Date().toISOString(), kind, lang };
    try {
      ensureWorker().postMessage({ requestId, kind, values, lang });
    } catch (caught) {
      stop();
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };
  const samples: Record<LookupKind, string> = {
    auto: "113.118.113.77\n13800138000\n11010519491231002X\n6222020000000000000",
    ip: "113.118.113.77\n8.8.8.8\n192.168.1.1\n2001:4860:4860::8888\n2001:db8::1",
    phone: "13800138000\n18957509123",
    id: "11010519491231002X\n110103198001010016",
    bank: "6222020000000000000\n4111111111111111"
  };
  const modeLabels: Record<LookupKind, string> = { auto: labels.auto, ip: labels.ip, phone: labels.phone, id: labels.id, bank: labels.bank };
  const kindLabels: Record<ResolvedLookupKind, string> = { ip: labels.ip, phone: labels.phone, id: labels.id, bank: labels.bank };
  const resultBadges = {
    matched: { label: labels.valid, tone: "ok" },
    unmatched: { label: labels.unmatched, tone: "partial" },
    invalid: { label: labels.invalid, tone: "bad" },
    unconfirmed: { label: labels.unconfirmed, tone: "partial" },
    unavailable: { label: labels.unavailable, tone: "partial" },
  };
  const activePacks = Object.entries(packStates).filter(([, state]) => state && state.state !== "idle") as Array<[LookupDataPackId, PackState]>;
  const packLabels: Record<LookupDataPackId, string> = { ip: "IPv4", ip6: "IPv6", phone: labels.phone, id: labels.id };

  return (
    <div className={`tool-grid lookup-workbench ${results.length ? "has-lookup" : "empty-lookup"}`}>
      <section className="tool-panel lookup-intake-panel">
        <ToolPanelHeader title={labels.title} subtitle={labels.subtitle} />
        <ASegmentedGroup className="lookup-mode-tabs" value={kind} selects="single" aria-label={labels.type}>
          {(Object.keys(modeLabels) as LookupKind[]).map((mode) => <ASegmentedButton key={mode} value={mode} onClick={() => { stop(); setKind(mode); resetResultView(); setResults((current) => current.length ? [] : current); setError(""); clearAnalysisResult("lookup"); }}>{modeLabels[mode]}</ASegmentedButton>)}
        </ASegmentedGroup>
        <AutoTextarea
          className="single-textarea lookup-input"
          value={input}
          onChange={(event) => { stop(); setInput(event.currentTarget.value); if (results.length) resetResultView(); setResults((current) => current.length ? [] : current); setError(""); clearAnalysisResult("lookup"); }}
          placeholder={labels.placeholder}
          spellCheck={false}
          aria-label={labels.input}
        />
        <div className="lookup-action-row">
          <div className="button-row">
            <AButton variant="filled" disabled={!values.length || overLimit || busy} loading={busy} onClick={run}>{busy ? labels.running : labels.run}</AButton>
            <AButton variant="outlined" disabled={busy} onClick={() => { stop(); setInput(samples[kind]); resetResultView(); setResults((current) => current.length ? [] : current); setError(""); clearAnalysisResult("lookup"); }}>{labels.sample}</AButton>
            <AButton variant="text" disabled={!input && !results.length && !busy} onClick={() => { stop(); setInput(""); resetResultView(); setResults((current) => current.length ? [] : current); setError(""); clearAnalysisResult("lookup"); }}>{labels.clear}</AButton>
          </div>
          <span>{overLimit ? "> 5,000" : values.length.toLocaleString()} / {MAX_BATCH.toLocaleString()}</span>
        </div>
        {busy && <ALinearProgress />}
        {busy && progress > 0 && <span className="lookup-progress-label">{progress}%</span>}
        {overLimit && <div className="error-banner" role="alert">{labels.limit}</div>}
        {error && <div className="error-banner" role="alert"><strong>{labels.error}</strong><span>{lookupDataPackMessage(error, lang)}</span></div>}
        <div className="lookup-pack-row" aria-live="polite">
          {activePacks.map(([pack, state]) => (
            <span key={pack} className={`lookup-pack lookup-pack--${state.state}`}>
              {packLabels[pack]} · {state.state === "loading" ? labels.loadingPack : state.state === "ready" ? `${labels.cached}${state.detail ? ` · ${pack === "id" ? `${Number(state.detail).toLocaleString()} codes` : formatBytes(Number(state.detail))}` : ""}` : lookupDataPackMessage(state.detail, lang)}
            </span>
          ))}
        </div>
      </section>

      <section className="tool-panel lookup-results-panel">
        <ToolPanelHeader
          title={results.length ? `${labels.results} · ${resultCount}` : labels.results}
          actions={
            <>
            <Dropdown placement="bottomRight" trigger={["click"]} autoFocus disabled={!filteredResults.length} menu={{
              items: [{ key: "xlsx", label: labels.exportXlsx }, { key: "csv", label: labels.exportCsv }],
              onClick: ({ key }) => exportResults(key),
            }}>
              <AButton variant="outlined" disabled={!filteredResults.length} aria-haspopup="menu" icon={<DownOutlined aria-hidden="true" />} iconPosition="end">{labels.exportResults}</AButton>
            </Dropdown>
            <AButton variant="text" disabled={!filteredResults.length} onClick={() => void copyText(JSON.stringify(filteredResults, null, 2))}>{labels.copyJson}</AButton>
            </>
          }
        />
        {exportLimit && <p className="empty-state" role="status">{labels.exportTooLong}</p>}
        {!results.length ? <div className="empty-state">{labels.empty}</div> : (
          <>
          <div className="lookup-result-controls">
            <input type="search" className="text-input lookup-result-search" aria-label={labels.searchResults} placeholder={labels.searchResults} value={resultQuery} onChange={(event) => { setResultQuery(event.currentTarget.value); setResultPage(0); setExportLimit(false); }} />
            <ASelect aria-label={labels.filterStatus} value={resultStatus} onChange={(value) => { setResultStatus(String(value)); setResultPage(0); setExportLimit(false); }} options={[
              { value: "all", label: labels.allStatuses },
              { value: "matched", label: labels.valid },
              { value: "invalid", label: labels.failedOnly },
              { value: "unconfirmed", label: labels.unconfirmed },
              { value: "unmatched", label: labels.unmatchedOnly },
              { value: "unavailable", label: labels.unavailable },
            ]} />
            {(resultQuery || resultStatus !== "all") && <AButton variant="text" onClick={resetResultView}>{labels.resetFilter}</AButton>}
          </div>
          {!filteredResults.length ? <div className="empty-state" role="status">{labels.noMatches}</div> :
          <PagedResults t={t} label={labels.results} page={currentPage} pageSize={PAGE_SIZE} total={filteredResults.length}
            scope={filteredResults} onPageChange={setResultPage}>
            <div className="table-scroll lookup-result-scroll" ref={resultsScroll}>
              <table className="data-table lookup-result-table" role="table" aria-label={labels.results} aria-rowcount={filteredResults.length + 1}>
                <thead role="rowgroup"><tr role="row" aria-rowindex={1}>
                  <th scope="col" role="columnheader">{labels.input}</th>
                  <th scope="col" role="columnheader">{labels.status}</th>
                  <th scope="col" role="columnheader">{labels.summary}</th>
                </tr></thead>
                <tbody role="rowgroup">{visibleResults.map((result, index) => {
                  const badge = resultBadges[lookupResultStatus(result)];
                  const value = result.normalized || result.input;
                  const fields = displayFields(result, lang);
                  return <tr key={result.input} role="row" aria-rowindex={pageStart + index + 2}>
                    <td className="lookup-result-input" role="cell">
                      <code>{value}</code>
                      <span className="lookup-kind-chip">{kindLabels[result.kind]}</span>
                    </td>
                    <td className="lookup-result-status" role="cell">
                      <span className={`lookup-status lookup-status--${badge.tone}`}>{badge.label}</span>
                    </td>
                    <td className="lookup-result-summary" role="cell">
                      <strong>{result.summary}</strong>
                      {result.notes[0] && <small>{result.notes[0]}</small>}
                      <details className="lookup-row-details" onKeyDown={event => {
                        const detail = event.currentTarget;
                        if (event.key !== "Escape" || !detail.open) return;
                        event.preventDefault();
                        event.stopPropagation();
                        detail.open = false;
                        detail.querySelector("summary")?.focus({ preventScroll: true });
                      }}>
                        <summary aria-keyshortcuts={pagedRowShortcuts}
                          onKeyDown={event => moveRowFocus(event, pageStart + index)}>{labels.details}</summary>
                        <dl>
                          {value !== result.input && <div><dt>{labels.originalInput}</dt><dd>{result.input}</dd></div>}
                          {fields.map(([name, field]) => <div key={name}><dt>{name}</dt><dd>{field}</dd></div>)}
                          <div><dt>{labels.source}</dt><dd>{result.source} · {result.dataVersion}</dd></div>
                        </dl>
                        {result.notes.slice(1).map((note) => <p key={note}>{note}</p>)}
                      </details>
                    </td>
                  </tr>;
                })}</tbody>
              </table>
            </div>
          </PagedResults>}
          </>
        )}
      </section>
    </div>
  );
}
