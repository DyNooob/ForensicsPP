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
import { copyText } from "../utils/clipboard";
import { ErrorNotice } from "../components/AnalysisNotice";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ToolPanelHeader } from "../components/ui";
import { SampleButton } from "../components/SampleButton";
import { jsonPathValue, MAX_JSON_BYTES, type JsonBasicPath } from "../features/json/basic";
import type { JsonBasicWorkerRequest, JsonBasicWorkerResult } from "../features/json/basic.worker";
import type { Translation } from "../i18n";
import { downloadJsonFile, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

const modes = ["format", "minify", "jsonl", "escape", "unescape"] as const;
type JsonMode = typeof modes[number];
const pageSize = 50;
const maxOutputPreview = 256 * 1024;
const maxValuePreview = 32 * 1024;
const emptyPaths: JsonBasicPath[] = [];
const rowId = (row: JsonBasicPath) => row.synthetic ? -1 : row.start;

function isJsonMode(value: unknown): value is JsonMode {
  return modes.some((mode) => mode === value);
}

function pathsToCsv(rows: JsonBasicPath[], input: string) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  };
  return [
    "path,type,length,value,occurrence,start,end",
    ...rows.map((row) => {
      const exact = row.type === "array" || row.type === "object" ? row.value : jsonPathValue(input, row);
      const value = row.type === "string" && /^\s*[=+@-]/.test(exact) ? "'" + exact : exact;
      return [row.path, row.type, row.length, value, row.occurrence ?? "", row.start, row.end].map(escape).join(",");
    })
  ].join("\n");
}

async function fileText(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le"
    : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(encoding, { fatal: true }).decode(bytes);
}

export function JsonTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [input, setInput] = useStoredState("json.input.v2", "");
  const [analyzedInput, setAnalyzedInput] = useStoredState("json.analyzedInput.v2", "");
  const [mode, setMode] = useStoredState<JsonMode>("json.outputMode", "format", isJsonMode);
  const [filter, setFilter] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("");
  const [pathPage, setPathPage] = React.useState(0);
  const [selectedOffset, setSelectedOffset] = React.useState<number | null>(null);
  const [error, setError] = React.useState("");
  const [finished, setFinished] = React.useState<{ request: JsonBasicWorkerRequest; result?: JsonBasicWorkerResult; error?: string } | null>(null);
  const fileInput = React.useRef<HTMLInputElement | null>(null);
  const editor = React.useRef<HTMLTextAreaElement | null>(null);
  const pathList = React.useRef<HTMLUListElement | null>(null);
  const fileRequest = React.useRef(0);
  const english = t.waiting === "Waiting";
  const textEscape = mode === "escape";
  const request = React.useMemo(() => ({ input: analyzedInput, escape: textEscape }), [analyzedInput, textEscape]);
  const current = finished?.request === request ? finished : null;
  const analyzing = active && Boolean(analyzedInput.length) && !current;
  const document = current?.result?.kind === "document" ? current.result.document : null;
  const parsed = document?.parsed;
  const paths = document?.paths ?? emptyPaths;

  const resetPaths = () => {
    setFilter("");
    setTypeFilter("");
    setPathPage(0);
    setSelectedOffset(null);
  };
  const start = (source: string) => {
    fileRequest.current += 1;
    if (source.length > MAX_JSON_BYTES) {
      setError(t.json_input_exceeds_the_16_mib_processing_limit);
      return;
    }
    setAnalyzedInput(source);
    setFinished(null);
    setError("");
    resetPaths();
  };

  useHomeToolDraft("json", active, (draft, action) => {
    fileRequest.current += 1;
    setInput(draft);
    setAnalyzedInput("");
    setError("");
    resetPaths();
    if (action === "processJson") start(draft);
  });

  React.useEffect(() => {
    if (!active) {
      fileRequest.current += 1;
      return;
    }
    if (!analyzing) return;
    const controller = new AbortController();
    void runWorkerTask<JsonBasicWorkerRequest, JsonBasicWorkerResult>({
      createWorker: () => new Worker(new URL("../features/json/basic.worker.ts", import.meta.url), { type: "module" }),
      request,
      signal: controller.signal,
      timeoutMs: 60_000
    }).then((result) => {
      if (!controller.signal.aborted) setFinished({ request, result });
    }).catch((caught) => {
      if (!controller.signal.aborted) setFinished({ request, error: caught instanceof Error ? caught.message : String(caught) });
    });
    return () => controller.abort();
  }, [active, analyzing, request]);

  const pathTypes = React.useMemo(() => Array.from(new Set(paths.map((row) => row.type))).sort(), [paths]);
  const visiblePaths = React.useMemo(() => {
    const value = filter.trim().toLowerCase();
    return paths.filter((row) => {
      if (typeFilter && row.type !== typeFilter) return false;
      return !value || [row.path, row.type, row.value].some((field) => field.toLowerCase().includes(value));
    });
  }, [filter, paths, typeFilter]);
  const pageCount = Math.max(1, Math.ceil(visiblePaths.length / pageSize));
  const page = Math.min(pathPage, pageCount - 1);
  const pagePaths = visiblePaths.slice(page * pageSize, (page + 1) * pageSize);
  const selected = selectedOffset == null ? undefined : pagePaths.find((row) => rowId(row) === selectedOffset);
  React.useLayoutEffect(() => {
    if (pathList.current) pathList.current.scrollTop = 0;
  }, [page, filter, typeFilter, paths]);

  const canUnescape = parsed?.ok && parsed.kind === "JSON";
  const output = current?.result?.kind === "escape" ? current.result.output : !parsed?.ok ? ""
    : mode === "minify" ? parsed.minified
      : mode === "jsonl" ? parsed.jsonl
        : mode === "unescape" ? (canUnescape ? parsed.stringValue ?? parsed.normalized : "")
          : parsed.normalized;
  const outputReady = Boolean(output) || !!(mode === "jsonl" && parsed?.ok && parsed.jsonl === "")
    || !!(mode === "unescape" && canUnescape && parsed.stringValue === "");
  const displayError = error || current?.error || (current?.result?.kind === "too-large" ? t.json_input_exceeds_the_16_mib_processing_limit
    : mode === "unescape" && parsed?.ok && !canUnescape ? t.json_unescape_single_document
      : parsed && !parsed.ok ? parsed.error : "");
  const prettyUnavailable = !!document?.prettyTruncated && (mode === "format" || (mode === "unescape" && canUnescape && parsed.stringValue == null));

  const openFile = async (file?: File) => {
    if (!file || !active) return;
    const loadId = ++fileRequest.current;
    if (file.size > MAX_JSON_BYTES) {
      setError(t.json_file_exceeds_the_16_mib_processing_limit);
      return;
    }
    try {
      const source = await fileText(file);
      if (fileRequest.current !== loadId) return;
      setInput(source);
      start(source);
    } catch (caught) {
      if (fileRequest.current === loadId) setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const changeInput = (source: string) => {
    fileRequest.current += 1;
    setInput(source);
    setAnalyzedInput("");
    setFinished(null);
    setError("");
    resetPaths();
  };

  const locate = (row: JsonBasicPath) => {
    if (!editor.current) return;
    const fromEditorOffset = (offset: number) => analyzedInput.length === editor.current?.value.length
      ? offset : offset - (analyzedInput.slice(0, offset).match(/\r\n/g)?.length ?? 0);
    const start = fromEditorOffset(row.start);
    const end = fromEditorOffset(row.end);
    if (analyzedInput.length <= maxOutputPreview) revealTextareaSelection(editor.current, start, end);
    else {
      editor.current.focus();
      editor.current.setSelectionRange(start, end);
    }
  };

  const raw = (row: JsonBasicPath) => row.synthetic && parsed?.ok ? parsed.minified : analyzedInput.slice(row.start, row.end);
  const copyValue = (row: JsonBasicPath) => void copyText(jsonPathValue(analyzedInput, row, parsed?.ok ? parsed.minified : undefined));
  const download = () => {
    const extension = mode === "jsonl" ? "jsonl" : mode === "escape" || mode === "unescape" ? "txt" : "json";
    const mime = extension === "json" ? "application/json" : extension === "jsonl" ? "application/x-ndjson" : "text/plain";
    downloadTextFile(`json-output-${Date.now()}.${extension}`, output, mime + ";charset=utf-8");
  };

  return (
    <div className={`tool-grid json-workbench json-simple-workbench ${analyzedInput ? "has-json" : "empty-json"}`}>
      <div className="tool-panel wide-panel json-simple-editor-panel">
        <ToolPanelHeader title={t.json} actions={<>
          <AButton variant="outlined" onClick={() => fileInput.current?.click()}>{t.jsonOpenFile}</AButton>
          <AButton variant="filled" disabled={textEscape ? !input.length : !input.trim()} onClick={() => start(input)}>{t.process_json}</AButton>
          {analyzing && <AButton variant="text" onClick={() => { setAnalyzedInput(""); setFinished(null); }}>{t.json_cancel_processing}</AButton>}
          <AButton variant="text" disabled={!input && !analyzedInput} onClick={() => changeInput("")}>{t.clear}</AButton>
        </>} />
        <input ref={fileInput} type="file" aria-hidden="true" tabIndex={-1} accept=".json,.jsonl,.ndjson,text/*,application/json"
          onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void openFile(file); }} />
        {analyzing && <div className="empty-state" role="status">{t.processing_json}</div>}
        <ASegmentedGroup className="json-simple-modes" value={mode} selects="single" aria-label={t.json_operation}>
          <ASegmentedButton value="format" onClick={() => setMode("format")}>{t.formatJson}</ASegmentedButton>
          <ASegmentedButton value="minify" onClick={() => setMode("minify")}>{t.minifyJson}</ASegmentedButton>
          <ASegmentedButton value="jsonl" onClick={() => setMode("jsonl")}>JSONL</ASegmentedButton>
          <ASegmentedButton value="escape" onClick={() => setMode("escape")}>{t.escapeString}</ASegmentedButton>
          <ASegmentedButton value="unescape" onClick={() => setMode("unescape")}>{t.unescapeString}</ASegmentedButton>
        </ASegmentedGroup>
        <div className="text-panel json-simple-text-panel">
          <div className="text-panel-title"><strong>{t.inputText}</strong><AButton variant="text" disabled={!input} onClick={() => void copyText(input)}>{t.copyInput}</AButton>
            <SampleButton toolId="json" english={english} onLoad={(text) => { setInput(text); start(text); }} /></div>
          <AutoTextarea ref={editor} className="json-simple-textarea" aria-label={t.json_input} value={input}
            onChange={(event) => changeInput(event.currentTarget.value)} placeholder={t.textPlaceholder} />
        </div>
        {displayError && <ErrorNotice message={displayError} />}
        {document && document.duplicateCount > 0 && <p className="inline-note json-duplicate-warning" role="status">
          {t.json_duplicate_keys.replace("{count}", String(document.duplicateCount))}
        </p>}
        {prettyUnavailable && <ErrorNotice message={t.json_pretty_too_large} />}
        <div className="text-panel json-simple-text-panel">
          <div className="text-panel-title">
            <strong>{t.outputText}</strong>
            <div className="mini-actions">
              {parsed?.ok && mode !== "unescape" && <span className="status-pill">{parsed.kind}</span>}
              <AButton variant="text" disabled={!output} onClick={() => void copyText(output)}>{t.copyOutput}</AButton>
              <AButton variant="text" disabled={!outputReady} onClick={download}>{t.save}</AButton>
            </div>
          </div>
          {output.length > maxOutputPreview && <p className="inline-note" role="status">{t.json_output_preview}</p>}
          <AutoTextarea className="json-simple-textarea" aria-label={t.json_output} value={output.slice(0, maxOutputPreview)} readOnly />
        </div>
      </div>

      {parsed?.ok && document && <div className="tool-panel wide-panel json-simple-path-panel">
        <ToolPanelHeader title={t.jsonPaths}
          subtitle={t.json_path_count.replace("{shown}", String(visiblePaths.length)).replace("{indexed}", String(paths.length)).replace("{total}", String(document.totalPaths))}
          actions={<>
            <AButton variant="outlined" disabled={!visiblePaths.length}
              onClick={() => downloadTextFile(`json-paths-${Date.now()}.csv`, pathsToCsv(visiblePaths, analyzedInput), "text/csv;charset=utf-8")}>{t.exportPathsCsv}</AButton>
            <AButton variant="text" disabled={!visiblePaths.length}
              onClick={() => downloadJsonFile(`json-paths-${Date.now()}.json`, visiblePaths.map((row) => ({
                ...row, value: row.type === "object" || row.type === "array" ? row.value : jsonPathValue(analyzedInput, row)
              })))}>{t.exportJson}</AButton>
          </>} />
        <div className="json-simple-filter-row">
          <input className="text-input" aria-label={t.filter_json_paths_or_values} value={filter}
            onChange={(event) => { setFilter(event.currentTarget.value); setPathPage(0); setSelectedOffset(null); }} placeholder={t.filter_path_or_value} />
          <ASelect aria-label={t.json_value_type} value={typeFilter} popupMatchSelectWidth
            onChange={(value) => { setTypeFilter(String(value)); setPathPage(0); setSelectedOffset(null); }}
            options={[{ value: "", label: t.jsonTypeAll }, ...pathTypes.map((type) => ({ value: type, label: type }))]} />
        </div>
        {visiblePaths.length ? <ul ref={pathList} className="json-simple-path-scroll json-path-list" role="list" data-report-output>
          {pagePaths.map((row) => {
            const isSelected = selected === row;
            const rawValue = isSelected ? raw(row) : "";
            return <li key={rowId(row)}>
            <button type="button" className="json-path-select" aria-expanded={isSelected}
              onClick={() => setSelectedOffset(isSelected ? null : rowId(row))}>
              <code>{row.path}</code>
              <span className="json-path-meta">{row.type}{row.occurrence != null && <> · {t.json_key_occurrence.replace("{index}", String(row.occurrence))}</>}</span>
              <code className="json-path-value">{row.value || '""'}</code>
            </button>
            {isSelected && <div className="json-simple-selected">
              <InfoTable rows={[[t.jsonPath, row.path], [t.jsonType, row.type], [t.json_source_span, `[${row.start}, ${row.end})`]]} />
              <div className="action-row">
                <AButton variant="text" onClick={() => locate(row)}>{t.json_locate_source}</AButton>
                <AButton variant="text" disabled={rawValue === '""'} onClick={() => copyValue(row)}>{t.json_copy_value}</AButton>
                <AButton variant="text" onClick={() => void copyText(rawValue)}>{t.json_copy_raw}</AButton>
              </div>
              <pre>{rawValue.slice(0, maxValuePreview)}</pre>
              {rawValue.length > maxValuePreview && <p className="inline-note">{t.json_value_preview}</p>}
            </div>}
          </li>;
          })}
        </ul> : <div className="empty-state">{t.no_matching_entries}</div>}
        {pageCount > 1 && <div className="action-row json-path-pagination">
          <span role="status">{page * pageSize + 1}–{Math.min((page + 1) * pageSize, visiblePaths.length)} / {visiblePaths.length}</span>
          <AButton variant="outlined" disabled={!page} onClick={() => { setPathPage(page - 1); setSelectedOffset(null); }}>{t.previous_page}</AButton>
          <AButton variant="outlined" disabled={page + 1 >= pageCount} onClick={() => { setPathPage(page + 1); setSelectedOffset(null); }}>{t.next_page}</AButton>
        </div>}
      </div>}
    </div>
  );
}
