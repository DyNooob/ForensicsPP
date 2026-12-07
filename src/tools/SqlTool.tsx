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
import { forgetWorkspaceReview, useWorkspaceReview } from "../app/useWorkspaceReview";
import { FileOpenFeedback } from "../components/AnalysisNotice";
import { AutoTextarea } from "../components/AutoTextarea";
import { PageJump } from "../components/PageJump";
import { AButton, ALinearProgress, ASelect, ATextField, PanelTitle, ResponsiveDataTable, ToolFactGrid, ToolPanelHeader } from "../components/ui";
import { useWorkspaceSessionData, WorkspaceActivityContext, type WorkspaceActivity } from "../core/runtime/workspaceActivity";
import { SqlRowsPanel, type SqlRowReview } from "../features/sql/RowsPanel";
import type { SqlImportResult, SqlWorkerRequest, SqlWorkerResult } from "../features/sql/sql.worker";
import type { Translation } from "../i18n";
import type { SqlParseResult, SqlTable } from "../models";
import { copyText } from "../utils/clipboard";
import { downloadTextFile, formatBytes } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const MAX_SQL_FILE_BYTES = 32 * 1024 * 1024;
const TABLES_PER_PAGE = 18;
const SQL_DIALECTS = ["mysql", "postgresql", "sqlite", "transactsql", "mariadb", "plsql", "spark"];
const SQL_ENCODINGS = ["UTF-8", "UTF-16LE", "UTF-16BE", "GB18030", "Windows-1252"];

type SqlWorkspace = { result: SqlParseResult; reviewId?: string };
type SqlReview = {
  selectedTable: string;
  directorySearch: string;
  directoryPage: number;
  rowReviews: Array<SqlRowReview & { table: string }>;
};
const maxReviewedTables = 8;
const initialReview: SqlReview = { selectedTable: "", directorySearch: "", directoryPage: 0, rowReviews: [] };
const initialRowReview: SqlRowReview = { query: "", columnQuery: "", page: 0 };

function validPage(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isSqlReview(value: unknown): value is SqlReview {
  if (!value || typeof value !== "object") return false;
  const { selectedTable, directorySearch, directoryPage, rowReviews } = value as Partial<SqlReview>;
  return typeof selectedTable === "string" && typeof directorySearch === "string" && validPage(directoryPage)
    && Array.isArray(rowReviews) && rowReviews.length <= maxReviewedTables && rowReviews.every(row =>
      row && typeof row.table === "string" && typeof row.query === "string" && typeof row.columnQuery === "string" && validPage(row.page)
      && (row.columnPage === undefined || validPage(row.columnPage)));
}

function SqlTableDirectory({ tables, selected, search, page, onSelect, onBrowse, directoryRef, t }: {
  tables: SqlTable[];
  selected?: string;
  search: string;
  page: number;
  onSelect: (name: string) => void;
  onBrowse: (changes: Partial<Pick<SqlReview, "directoryPage" | "directorySearch">>) => void;
  directoryRef: React.RefObject<HTMLDivElement | null>;
  t: Translation;
}) {
  const listRef = React.useRef<HTMLDivElement>(null);
  const needle = search.trim().toLowerCase();
  const matching = React.useMemo(() => needle ? tables.filter(table => table.name.toLowerCase().includes(needle)) : tables, [tables, needle]);
  const pages = Math.ceil(matching.length / TABLES_PER_PAGE);
  const current = Math.min(page, Math.max(0, pages - 1));
  const offset = current * TABLES_PER_PAGE;
  React.useLayoutEffect(() => {
    if (listRef.current) listRef.current.scrollTop = 0;
  }, [needle, current, tables]);
  return <div className="tool-panel sql-table-panel" ref={directoryRef}>
    <PanelTitle title={t.tables + " (" + tables.length + ")"} />
    <ATextField type="search" clearable aria-label={t.sqlFindTable} placeholder={t.sqlFindTable} value={search}
      onChange={event => onBrowse({ directorySearch: event.currentTarget.value, directoryPage: 0 })} />
    <div className="sql-table-list" ref={listRef}>
      {matching.slice(offset, offset + TABLES_PER_PAGE).map(table =>
        <AButton key={table.name} aria-pressed={table.name === selected} title={table.name}
          variant={table.name === selected ? "tonal" : "outlined"} onClick={() => onSelect(table.name)}>
          <strong>{table.name}</strong>
          <span>{table.columns.length} {t.columns} / {table.insertRows} {t.rows}</span>
        </AButton>)}
      {!matching.length && <div className="empty-state">{t.no_matching_entries}</div>}
    </div>
    {pages > 1 && <div className="sql-browser-pagination" role="group" aria-label={t.tables}>
      <span role="status">{offset + 1}–{Math.min(offset + TABLES_PER_PAGE, matching.length)} / {matching.length}</span>
      <div className="button-row compact-buttons">
        <AButton variant="text" disabled={!current} onClick={() => onBrowse({ directoryPage: current - 1 })}>{t.previous}</AButton>
        <AButton variant="text" disabled={current + 1 >= pages} onClick={() => onBrowse({ directoryPage: current + 1 })}>{t.next}</AButton>
      </div>
      <PageJump t={t} page={current} pageCount={pages} scope={needle} onPageChange={directoryPage => onBrowse({ directoryPage })} />
    </div>}
  </div>;
}

export function SqlTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const reportActivity = React.useContext(WorkspaceActivityContext);
  const [analysis, setAnalysis] = React.useState<SqlWorkspace | null>(null);
  const result = analysis?.result;
  const reviewId = analysis?.reviewId ?? null;
  const [{ selectedTable, directorySearch, directoryPage, rowReviews }, patchReview] = useWorkspaceReview("sql", reviewId, initialReview, isSqlReview);
  const [error, setError] = React.useState("");
  const [openingFile, setOpeningFile] = React.useState("");
  const [formatInput, setFormatInput] = useStoredState("sql.formatInput.v2", "");
  const [formatOutput, setFormatOutput] = useStoredState("sql.formatOutput.v2", "");
  const [dialect, setDialect] = useStoredState("sql.dialect", "mysql");
  const [encoding, setEncoding] = useStoredState("sql.encoding", "auto");
  const [truncatedPreview, setTruncatedPreview] = useStoredState("sql.truncatedPreview", false);
  const [dropActive, setDropActive] = React.useState(false);
  const [operation, setOperation] = React.useState<"parse" | "format" | null>(null);
  const [detailsOpen, setDetailsOpen] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const directoryRef = React.useRef<HTMLDivElement | null>(null);
  const previewRef = React.useRef<HTMLDivElement | null>(null);
  const jumpToRows = React.useRef(false);
  const replacedDuringRestore = React.useRef(false);
  const requestRef = React.useRef(0);
  const taskAbortRef = React.useRef<AbortController | null>(null);
  const workspace = useToolWorkspace<SqlWorkspace>({
    id: "sql", version: 1,
    isValid: (value): value is SqlWorkspace => Boolean(
      value && typeof value === "object" && Array.isArray((value as SqlWorkspace).result?.tables)
    ),
    onRestore: (value, savedAt) => {
      if (replacedDuringRestore.current) return;
      const reviewId = typeof value.reviewId === "string" ? value.reviewId : savedAt && `legacy:${savedAt}`;
      setAnalysis({ result: value.result, reviewId });
    },
  });
  useWorkspaceSessionData(Boolean(analysis && workspace.state !== "saved"));

  React.useEffect(() => () => {
    if (taskAbortRef.current) {
      requestRef.current += 1;
      taskAbortRef.current.abort();
    }
    reportActivity(null);
  }, [reportActivity]);

  const table = result?.tables.find(item => item.name === selectedTable) ?? result?.tables[0] ?? null;
  const rowReview = rowReviews.find(item => item.table === table?.name) ?? initialRowReview;
  const { totalRows, totalColumns, retainedRows } = React.useMemo(() => {
    let totalRows = 0;
    let totalColumns = 0;
    let retainedRows = 0;
    for (const item of result?.tables ?? []) {
      totalRows += item.insertRows;
      totalColumns += item.columns.length;
      retainedRows += item.rows.length;
    }
    return { totalRows, totalColumns, retainedRows };
  }, [result]);
  const fieldSamples = React.useMemo(() => {
    const samples = new Map<string, string>();
    if (!detailsOpen || !table) return samples;
    for (const row of table.rows) {
      for (const [column, value] of Object.entries(row)) {
        if (value && !samples.has(column)) samples.set(column, value);
      }
      if (samples.size >= table.columns.length) break;
    }
    return samples;
  }, [detailsOpen, table]);

  React.useLayoutEffect(() => {
    if (!jumpToRows.current) return;
    jumpToRows.current = false;
    previewRef.current?.focus({ preventScroll: true });
    previewRef.current?.scrollIntoView({ block: "start" });
  }, [table?.name]);

  const cancel = (notify = false) => {
    const wasRunning = Boolean(taskAbortRef.current);
    requestRef.current += 1;
    taskAbortRef.current?.abort();
    taskAbortRef.current = null;
    setOperation(null);
    setOpeningFile("");
    reportActivity(notify && wasRunning ? { state: "cancelled" } : null);
  };

  const runSqlTask = async (request: SqlWorkerRequest, nextOperation: "parse" | "format") => {
    taskAbortRef.current?.abort();
    const controller = new AbortController();
    taskAbortRef.current = controller;
    setOperation(nextOperation);
    reportActivity({ state: "running", cancel: () => {
      if (taskAbortRef.current === controller) cancel(true);
    } });
    let completion: WorkspaceActivity | null = null;
    try {
      const response = await runWorkerTask<SqlWorkerRequest, SqlWorkerResult>({
        createWorker: () => new Worker(new URL("../features/sql/sql.worker.ts", import.meta.url), { type: "module" }),
        request,
        signal: controller.signal,
        timeoutMs: 120_000,
      });
      if ("result" in response && !response.result.tables.length) {
        throw new Error(response.result.unsupportedDataStatements
          ? t.sqlNoRecognizedTables + " " + t.sqlUnsupportedData.replace("{count}", String(response.result.unsupportedDataStatements))
          : t.sqlNoRecognizedTables);
      }
      completion = { state: "ready" };
      return response;
    } catch (caught) {
      if (!(caught instanceof DOMException && caught.name === "AbortError")) completion = { state: "failed" };
      throw caught;
    } finally {
      if (taskAbortRef.current === controller) {
        taskAbortRef.current = null;
        setOperation(null);
        reportActivity(completion);
      }
    }
  };

  const applyResult = (parsed: SqlImportResult, fromFile: boolean) => {
    replacedDuringRestore.current = true;
    const next = { result: parsed.result, reviewId: crypto.getRandomValues(new Uint32Array(4)).join("-") };
    patchReview(initialReview);
    setAnalysis(next);
    if (fromFile) {
      setFormatInput(parsed.editorPreview);
      setTruncatedPreview(parsed.truncatedPreview);
    }
    setFormatOutput("");
    setOpeningFile("");
    workspace.save(next);
  };

  const analyze = async (file?: File) => {
    if (!active) return;
    if (!file && (!formatInput.trim() || truncatedPreview)) return;
    cancel();
    const requestId = requestRef.current;
    setDropActive(false);
    setOpeningFile(file?.name ?? "");
    setError("");
    try {
      const size = file?.size ?? new TextEncoder().encode(formatInput).byteLength;
      if (size > MAX_SQL_FILE_BYTES) throw new Error(file ? t.the_sql_file_exceeds_the_32_mib_limit : t.sql_input_exceeds_the_32_mib_limit);
      const request: SqlWorkerRequest = file
        ? { mode: "parse-file", file, encoding }
        : { mode: "parse", text: formatInput, name: "pasted-sql.sql", size };
      const parsed = await runSqlTask(request, "parse");
      if (requestId === requestRef.current && "result" in parsed) applyResult(parsed, Boolean(file));
    } catch (caught) {
      if (requestId !== requestRef.current || (caught instanceof DOMException && caught.name === "AbortError")) return;
      const message = caught instanceof Error ? caught.message : String(caught);
      setError(message === "SQL_ENCODING" ? t.sqlEncodingError : message);
    }
  };

  const editInput = (value: string) => {
    cancel();
    setFormatInput(value);
    setFormatOutput("");
    setTruncatedPreview(false);
    setError("");
  };

  const runFormatter = async (mode: "format" | "minify") => {
    if (!active || !formatInput.trim()) return;
    const requestId = ++requestRef.current;
    setOpeningFile("");
    setError("");
    try {
      if (new TextEncoder().encode(formatInput).byteLength > MAX_SQL_FILE_BYTES) throw new Error(t.sql_input_exceeds_the_32_mib_limit);
      const formatted = await runSqlTask(mode === "minify" ? { mode, text: formatInput } : { mode, text: formatInput, dialect }, "format");
      if (requestId === requestRef.current && "text" in formatted) setFormatOutput(formatted.text);
    } catch (caught) {
      if (requestId === requestRef.current && !(caught instanceof DOMException && caught.name === "AbortError")) {
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    }
  };

  const clear = () => {
    cancel();
    replacedDuringRestore.current = true;
    workspace.clear();
    forgetWorkspaceReview("sql");
    patchReview(initialReview);
    setAnalysis(null);
    setFormatInput("");
    setFormatOutput("");
    setTruncatedPreview(false);
    setError("");
    setDropActive(false);
  };

  const selectTable = (name: string) => {
    if (name === table?.name) {
      if (window.matchMedia("(max-width: 980px)").matches) {
        previewRef.current?.focus({ preventScroll: true });
        previewRef.current?.scrollIntoView({ block: "start" });
      }
      return;
    }
    jumpToRows.current = window.matchMedia("(max-width: 980px)").matches;
    patchReview({ selectedTable: name });
  };

  const reviewRows = (changes: Partial<SqlRowReview>) => {
    if (!table) return;
    const remaining = rowReviews.filter(item => item.table !== table.name).slice(0, maxReviewedTables - 1);
    patchReview({ rowReviews: [{ ...rowReview, ...changes, table: table.name }, ...remaining] });
  };

  const returnToTables = () => {
    const directory = directoryRef.current;
    if (!directory) return;
    const focusTarget = directory.querySelector<HTMLElement>('.sql-table-list button[aria-pressed="true"]')
      ?? directory.querySelector<HTMLInputElement>('input[type="search"]');
    focusTarget?.focus({ preventScroll: true });
    (focusTarget ?? directory).scrollIntoView({ block: "nearest" });
  };

  const formatter = <>
    {truncatedPreview && <p className="status-note">{t.sqlEditorPreviewOnly}</p>}
    <div className="control-bar">
      <label>{t.sqlDialect}<ASelect aria-label={t.sqlDialect} value={dialect}
        onChange={(value) => { cancel(); setDialect(String(value)); setFormatOutput(""); }}
        options={SQL_DIALECTS.map(item => ({ value: item, label: item }))} /></label>
      <AButton disabled={Boolean(operation) || !formatInput.trim()} onClick={() => void runFormatter("format")}>{t.formatSql}</AButton>
      <AButton variant="outlined" disabled={Boolean(operation) || !formatInput.trim()} onClick={() => void runFormatter("minify")}>{t.minifySql}</AButton>
      <AButton variant="text" disabled={!formatInput} onClick={() => void copyText(formatInput)}>{t.copyInput}</AButton>
      <AButton variant="text" disabled={!formatOutput} onClick={() => void copyText(formatOutput)}>{t.copyOutput}</AButton>
      <AButton variant="outlined" disabled={!formatOutput} onClick={() => downloadTextFile("formatted.sql", formatOutput, "text/plain;charset=utf-8")}>{t.download}</AButton>
    </div>
    <div className="text-columns sql-format-columns">
      <AutoTextarea className="single-textarea sql-input-textarea" aria-label={t.sql_input}
        placeholder={t.paste_a_sql_dump_here} value={formatInput} onChange={event => editInput(event.currentTarget.value)} />
      {(result || formatOutput) && <AutoTextarea className="single-textarea" aria-label={t.formatted_sql_output} value={formatOutput} readOnly />}
    </div>
  </>;

  return <div className={"sql-workbench " + (result ? "has-sql" : "empty-sql")}>
    <div className="tool-panel upload-zone sql-upload">
      <PanelTitle title={t.sql_dump_source} />
      <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".sql,.txt,text/plain,application/sql"
        onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; if (file) void analyze(file); }} />
      <p>{t.physicalMysqlHint}</p>
      <div className={"desktop-drop-zone" + (dropActive ? " active" : "")} role="button" tabIndex={0}
        onClick={() => inputRef.current?.click()}
        onKeyDown={event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}
        onDragOver={event => { event.preventDefault(); setDropActive(true); }}
        onDragLeave={() => setDropActive(false)}
        onDrop={event => {
          setDropActive(false);
          const file = takeToolDropFiles(event)?.[0];
          if (file) void analyze(file);
        }}>
        <strong>{result?.name ?? t.dropFileTitle}</strong>
        <span>{result ? result.tables.length + " " + t.tables + " · " + totalRows + " " + t.rows + " · " + totalColumns + " " + t.columns : t.dropFileHint}</span>
        <em>{result ? formatBytes(result.size) : ".sql / .txt"}</em>
      </div>
      <label className="stack-label sql-encoding">{t.sqlFileEncoding}
        <ASelect aria-label={t.sqlFileEncoding} value={encoding} onChange={value => setEncoding(String(value))}
          options={[{ value: "auto", label: t.sqlDetectEncoding }, ...SQL_ENCODINGS.map(label => ({ value: label.toLowerCase(), label }))]} />
      </label>
      <div className="action-row">
        <AButton onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
        <AButton variant="outlined" disabled={!formatInput.trim() || truncatedPreview || Boolean(operation)} onClick={() => void analyze()}>{t.analyze_input}</AButton>
        {operation
          ? <AButton variant="text" onClick={() => cancel(true)}>{t.cancelEdit}</AButton>
          : <AButton variant="text" disabled={!result && !error && !formatInput} onClick={clear}>{t.clear}</AButton>}
      </div>
      {operation && <ALinearProgress label={t.calculating} />}
      <FileOpenFeedback fileName={openingFile} currentName={result?.name} loading={Boolean(openingFile && operation === "parse")} error={error} t={t} />
      {result && operation === "parse" && !openingFile && <p className="status-note">{t.retainedPreviousAnalysis}</p>}
      {result && workspace.state === "failed" && <p className="status-note" role="status">{t.not_saved}</p>}
      {!result && <div className="text-panel sql-input-stage">{formatter}</div>}
    </div>

    {result && <>
      <div className="tool-panel wide-panel sql-facts-panel">
        <ToolPanelHeader title={t.dump_overview}
          actions={<AButton variant="text" onClick={() => void copyText(JSON.stringify(result, null, 2))}>{t.copyJson}</AButton>} />
        <ToolFactGrid className="sql-facts-grid" copyLabel={t.copy} items={[
          [t.statements, String(result.statementCount)], [t.tables, String(result.tables.length)],
          [t.rows, String(totalRows)], [t.current_table, table?.name ?? "–"],
        ].map(([label, value]) => ({ label, value, copyValue: value }))} />
        {retainedRows < totalRows && <p className="status-note" role="status">
          {t.sqlRowCoverage.replace("{retained}", String(retainedRows)).replace("{total}", String(totalRows))}
        </p>}
        {Boolean(result.unsupportedDataStatements) && <p className="status-note" role="status">
          {t.sqlUnsupportedData.replace("{count}", String(result.unsupportedDataStatements))}
        </p>}
      </div>
      <div className="sql-browser">
        <SqlTableDirectory tables={result.tables} selected={table?.name} search={directorySearch} page={directoryPage}
          directoryRef={directoryRef} onBrowse={patchReview} onSelect={selectTable} t={t} />
        <div className="sql-preview-stage" tabIndex={-1} ref={previewRef}>
          <AButton variant="text" className="sql-back-to-tables" onClick={returnToTables}>{t.sqlBackToTables}</AButton>
          {table && <SqlRowsPanel key={JSON.stringify([reviewId, table.name])} table={table} t={t}
            review={rowReview} onReviewChange={reviewRows} />}
        </div>
      </div>

      <details className="tool-panel wide-panel sql-details sql-advanced-shell" onToggle={event => setDetailsOpen(event.currentTarget.open)}>
        <summary>{t.details}</summary>
        {detailsOpen && <><ToolPanelHeader title={t.sqlSummary} subtitle={result.name}
          actions={<AButton variant="outlined" onClick={() => downloadTextFile("sql-dump.json", JSON.stringify(result, null, 2), "application/json;charset=utf-8")}>
            {t.sqlExportDumpJson}</AButton>} />
        {table && <ResponsiveDataTable headings={[t.columns, t.detectedType, t.sampleValue]} label={t.tableStructure}
          rows={table.columns.map(column => ({ key: column.name, cells: [
            column.name, column.type || "–", <span className="sql-cell-preview">{fieldSamples.get(column.name)?.slice(0, 160) ?? "–"}</span>,
          ] }))} />}
        {result.findings.length > 0 && <ResponsiveDataTable headings={[t.tables, t.columns, t.detectedType, t.sampleValue]} label={t.sensitiveFields}
          rows={result.findings.map((finding, index) => ({ key: index, cells: [
            finding.table, finding.column, finding.type, <span className="sql-cell-preview">{finding.sample.slice(0, 160)}</span>,
          ] }))} />}</>}
      </details>

      <details className="tool-panel wide-panel sql-format-details" open>
        <summary><strong>{t.sqlFormatter}</strong></summary>
        {formatter}
      </details>
    </>}
  </div>;
}
