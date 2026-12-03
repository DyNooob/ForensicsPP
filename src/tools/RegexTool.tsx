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
import { ErrorNotice } from "../components/AnalysisNotice";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { SampleButton } from "../components/SampleButton";
import { AButton, ASelect, InfoTable, ToolPanelHeader } from "../components/ui";
import { MAX_REGEX_SOURCE_CHARS, regexFailure, regexMatchesToCsv, regexMatchValue, type RegexAnalysis, type RegexMatch } from "../features/regex/analyzer";
import type { RegexWorkerRequest } from "../features/regex/regex.worker";
import type { Translation } from "../i18n";
import { copyText } from "../utils/clipboard";
import { decodeTextWithBom } from "../utils/textEncoding";
import { downloadJsonFile, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

const presets = [
  { label: "Email", pattern: "\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b", flags: "gi" },
  { label: "URL", pattern: "\\bhttps?:\\/\\/[^\\s\"'<>]+", flags: "gi" },
  { label: "IPv4", pattern: "\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b", flags: "g" },
  { label: "Domain", pattern: "\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}\\b", flags: "gi" },
  { label: "Hash", pattern: "\\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\\b", flags: "gi" },
  { label: "CVE", pattern: "\\bCVE-\\d{4}-\\d{4,7}\\b", flags: "gi" },
  { label: "Key=Value", pattern: "(?:^|[&\\s])([^=&\\s]+)=([^&\\s]+)", flags: "g" },
  { label: "Header", pattern: "^([A-Za-z0-9-]+):\\s*(.+)$", flags: "gim" }
];


const maxFileBytes = 16 * 1024 * 1024;
const pageSize = 50;
const outputPreviewLimit = 256 * 1024;
const captureRowsLimit = 100;
const noMatches: RegexMatch[] = [];

function printable(text: string | null, t: Translation) {
  if (text === null) return t.regex_capture_unmatched;
  return text.trim() ? text : JSON.stringify(text);
}

function RegexMatchDetails({ match, source, t, locate }: {
  match: RegexMatch; source: string; t: Translation; locate: (start: number, end: number) => void;
}) {
  const captures = [
    ...match.groups.map((value, index) => ({ name: "$" + (index + 1), value, range: match.groupRanges?.[index] })),
    ...Object.entries(match.namedGroups).map(([name, value]) => ({ name: "$<" + name + ">", value, range: match.namedGroupRanges?.[name] }))
  ];
  const value = regexMatchValue(match, source);
  return <div className="regex-inline-detail">
    <InfoTable rows={[
      [t.iocLine, String(match.line)], [t.regex_column, String(match.column)], [t.range, `[${match.index}, ${match.end})`],
      [t.stringLength, String(match.length)]
    ]} />
    <div className="action-row">
      <AButton variant="outlined" disabled={!value} onClick={() => void copyText(value)}>{t.copy}</AButton>
      <AButton variant="text" onClick={() => locate(match.index, match.end)}>{t.regexShowSource}</AButton>
    </div>
    <div className="regex-simple-context">
      <strong>{t.regexContext}</strong>
      <pre>{match.context}</pre>
    </div>
    {captures.length > 0 && <>
      <strong>{t.groups}</strong>
      {captures.length > captureRowsLimit && <p className="inline-note">{t.regex_capture_rows_limit}</p>}
      {match.capturesTruncated && <p className="inline-note">{t.regex_capture_preview}</p>}
      <ul className="regex-captures" role="list">
        {captures.slice(0, captureRowsLimit).map((capture) => {
          const range = capture.range;
          return <li key={capture.name}>
            <code>{capture.name}</code>
            <code>{printable(capture.value, t)}</code>
            {range && <div className="action-row">
              <AButton variant="text" aria-label={t.regex_locate_capture.replace("{name}", capture.name)}
                onClick={() => locate(range[0], range[1])}>{t.regex_locate}</AButton>
              <AButton variant="text" aria-label={t.regex_copy_capture.replace("{name}", capture.name)} disabled={range[0] === range[1]}
                onClick={() => void copyText(source.slice(range[0], range[1]))}>{t.copy}</AButton>
            </div>}
          </li>;
        })}
      </ul>
    </>}
  </div>;
}

export function RegexTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [pattern, setPattern] = useStoredState("regex.pattern.v3", "");
  const [flags, setFlags] = useStoredState("regex.flags.v3", "gi");
  const [source, setSource] = useStoredState("regex.source.v3", "");
  const [replacement, setReplacement] = useStoredState("regex.replacement", "[REDACTED]");
  const [filter, setFilter] = React.useState("");
  const [selectedOrder, setSelectedOrder] = React.useState<number | null>(null);
  const [page, setPage] = React.useState(0);
  const [preset, setPreset] = React.useState("");
  const [fileError, setFileError] = React.useState("");
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sourceRef = React.useRef<HTMLTextAreaElement | null>(null);
  const resultList = React.useRef<HTMLUListElement | null>(null);
  const fileRequest = React.useRef(0);
  const sourceTooLarge = source.length > MAX_REGEX_SOURCE_CHARS;
  const request = React.useMemo<RegexWorkerRequest>(() => ({ pattern, flags, source, replacement }), [pattern, flags, source, replacement]);
  const [paused, setPaused] = React.useState<RegexWorkerRequest | null>(null);
  const [completed, setCompleted] = React.useState<{ request: RegexWorkerRequest; result: RegexAnalysis } | null>(null);
  const result = completed?.request === request ? completed.result : null;
  const analyzing = active && Boolean(pattern) && !sourceTooLarge && !result && paused !== request;

  React.useEffect(() => {
    if (!active) fileRequest.current += 1;
    if (!analyzing) return;
    const controller = new AbortController();
    const finish = (result: RegexAnalysis) => {
      if (!controller.signal.aborted) setCompleted({ request, result });
    };
    const timer = window.setTimeout(() => {
      void runWorkerTask<RegexWorkerRequest, RegexAnalysis>({
        createWorker: () => new Worker(new URL("../features/regex/regex.worker.ts", import.meta.url), { type: "module" }),
        request, signal: controller.signal, timeoutMs: 5_000
      }).then(finish).catch((error) => finish(regexFailure(error instanceof Error ? error.message : String(error))));
    }, 90);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [active, analyzing, request]);

  const error = sourceTooLarge ? t.source_text_is_limited_to_16_mib : result?.error;
  const hasInput = Boolean(pattern || source);
  const all = result?.matches ?? noMatches;
  const visible = React.useMemo(() => {
    const search = filter.trim().toLowerCase();
    if (!search) return all;
    return all.filter((match) => [match.value, match.context, String(match.line), String(match.index), ...match.groups,
      ...Object.entries(match.namedGroups).flat()].some((part) => part?.toLowerCase().includes(search)));
  }, [all, filter]);
  const pageCount = Math.max(1, Math.ceil(visible.length / pageSize));
  const currentPage = Math.min(page, pageCount - 1);
  const pageRows = visible.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  const canSaveOutput = !!result && !result.error && !result.replacementLimited;
  const replacementText = canSaveOutput ? result.replaced : "";
  React.useLayoutEffect(() => {
    if (resultList.current) resultList.current.scrollTop = 0;
  }, [currentPage, filter, all]);

  const resetList = () => { setSelectedOrder(null); setPage(0); };
  const setSourceText = (value: string) => {
    fileRequest.current += 1;
    setSource(value);
    setFileError("");
    resetList();
  };
  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const loadId = ++fileRequest.current;
    if (file.size > maxFileBytes) {
      setFileError(t.the_file_exceeds_the_16_mib_limit);
      return;
    }
    try {
      const value = decodeTextWithBom(new Uint8Array(await file.arrayBuffer()));
      if (fileRequest.current !== loadId) return;
      setSourceText(value);
      setFilter("");
    } catch (error) {
      if (fileRequest.current === loadId) setFileError(error instanceof Error ? error.message : String(error));
    }
  };
  const applyPreset = (value: string) => {
    setPreset(value);
    const item = presets.find((candidate) => candidate.label === value);
    if (!item) return;
    setPattern(item.pattern);
    setFlags(item.flags);
    resetList();
  };
  const clear = () => {
    setSourceText("");
    setPattern("");
    setFilter("");
    setPreset("");
    setPaused(null);
    setCompleted(null);
  };
  const locate = (start: number, end: number) => {
    const editor = sourceRef.current;
    if (!editor) return;
    const displayOffset = (offset: number) => source.length === editor.value.length
      ? offset : offset - (source.slice(0, offset).match(/\r\n/g)?.length ?? 0);
    if (source.length <= outputPreviewLimit) revealTextareaSelection(editor, displayOffset(start), displayOffset(end));
    else {
      editor.focus();
      editor.setSelectionRange(displayOffset(start), displayOffset(end));
    }
  };
  const copiedMatches = () => visible.map((match) => regexMatchValue(match, source)).join("\n");

  return (
    <div className={`tool-grid regex-workbench regex-simple-workbench ${hasInput ? "has-regex" : "empty-regex"}`}>
      <div className="tool-panel wide-panel regex-simple-source-panel">
        <ToolPanelHeader title={t.regex} actions={<>
          <SampleButton toolId="regex" english={t.waiting === "Waiting"} onLoad={(text) => { setSourceText(text); applyPreset("URL"); }} />
          <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.uploadRegexText}</AButton>
          {analyzing && <AButton variant="text" onClick={() => setPaused(request)}>{t.regex_cancel_match}</AButton>}
          {paused === request && <AButton variant="outlined" onClick={() => setPaused(null)}>{t.regex_resume_match}</AButton>}
          <AButton variant="text" disabled={!hasInput} onClick={clear}>{t.clear}</AButton>
        </>} />
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".log,.txt,.csv,.json,.xml,.html,text/*,application/json"
          onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <div className="regex-simple-controls">
          <label className="stack-label regex-pattern-field">{t.pattern}<input className="text-input full-input" value={pattern}
            onChange={(event) => { setPattern(event.currentTarget.value); setPreset(""); resetList(); }} placeholder={t.regular_expression} /></label>
          <label className="stack-label regex-flags-field">{t.flags}<input className="text-input full-input" value={flags}
            onChange={(event) => { setFlags(event.currentTarget.value); setPreset(""); resetList(); }} placeholder="gim" /></label>
          <label className="stack-label">{t.regexExamples}<ASelect aria-label={t.regexExamples} value={preset} popupMatchSelectWidth
            onChange={(value) => applyPreset(String(value))}
            options={[{ value: "", label: t.choose_preset }, ...presets.map((item) => ({ value: item.label, label: item.label }))]} /></label>
        </div>
        <label className="stack-label">{t.source_text}<AutoTextarea ref={sourceRef} className="single-textarea regex-simple-source" value={source}
          onChange={(event) => setSourceText(event.currentTarget.value)} placeholder={t.textPlaceholder} /></label>
        {fileError && <ErrorNotice message={fileError} />}
        {error && <ErrorNotice message={error} />}
        {analyzing && <div className="empty-state" role="status">{t.matching}</div>}
      </div>

      {hasInput && <div className="tool-panel wide-panel regex-simple-results-panel">
        <ToolPanelHeader title={t.matches}
          subtitle={analyzing ? t.matching : t.regex_result_count.replace("{shown}", String(visible.length))
            .replace("{indexed}", String(all.length)).replace("{total}", String(result?.totalMatches ?? 0))}
          actions={<>
            <AButton variant="outlined" disabled={!visible.some((match) => match.length > 0) && visible.length < 2}
              onClick={() => void copyText(copiedMatches())}>{t.copy_matches}</AButton>
            <AButton variant="outlined" disabled={!visible.length}
              onClick={() => downloadTextFile(`regex-matches-${Date.now()}.csv`, regexMatchesToCsv(visible, source), "text/csv;charset=utf-8")}>{t.exportMatchesCsv}</AButton>
            <AButton variant="text" disabled={!visible.length}
              onClick={() => downloadJsonFile(`regex-matches-${Date.now()}.json`, visible.map((match) => ({
                ...match, value: regexMatchValue(match, source)
              })))}>{t.exportJson}</AButton>
          </>} />
        <input className="text-input regex-simple-filter" aria-label={t.filter_regex_matches} value={filter}
          onChange={(event) => { setFilter(event.currentTarget.value); resetList(); }} placeholder={t.filter_matches} />
        {visible.length ? <ul ref={resultList} className="regex-match-list" role="list" data-report-output>
          {pageRows.map((match) => {
            const opened = selectedOrder === match.order;
            return <li key={match.order}>
              <button type="button" className="regex-match-select" aria-expanded={opened}
                onClick={() => setSelectedOrder(opened ? null : match.order)}>
                <span className="regex-match-order">{match.order}</span>
                <code>{printable(match.value, t)}</code>
                <span className="regex-match-position">{t.iocLine} {match.line}:{match.column} · [{match.index}, {match.end})</span>
              </button>
              {opened && <RegexMatchDetails match={match} source={source} t={t} locate={locate} />}
            </li>;
          })}
        </ul> : <div className="empty-state">{analyzing ? t.matching : paused === request ? t.regex_match_paused : t.no_matches}</div>}
        {pageCount > 1 && <div className="action-row regex-pagination">
          <span role="status">{currentPage * pageSize + 1}–{Math.min((currentPage + 1) * pageSize, visible.length)} / {visible.length}</span>
          <AButton variant="outlined" disabled={!currentPage} onClick={() => { setPage(currentPage - 1); setSelectedOrder(null); }}>{t.previous_page}</AButton>
          <AButton variant="outlined" disabled={currentPage + 1 === pageCount} onClick={() => { setPage(currentPage + 1); setSelectedOrder(null); }}>{t.next_page}</AButton>
        </div>}
      </div>}

      {hasInput && <div className="tool-panel wide-panel regex-simple-replace-panel">
        <ToolPanelHeader title={t.regexReplaceOutput} actions={<>
          <AButton variant="outlined" disabled={!replacementText} onClick={() => void copyText(replacementText)}>{t.copyOutput}</AButton>
          <AButton variant="text" disabled={!canSaveOutput} onClick={() => downloadTextFile("regex-replaced.txt", replacementText, "text/plain;charset=utf-8")}>{t.download}</AButton>
        </>} />
        <label className="stack-label">{t.regexReplacement}<input className="text-input full-input" value={replacement}
          onChange={(event) => setReplacement(event.currentTarget.value)} /></label>
        {result && !result.error && !result.flags.includes("g") && <p className="inline-note">{t.regex_first_match_only}</p>}
        {result?.replacementLimited && <ErrorNotice message={t.regex_output_limit} />}
        {replacementText.length > outputPreviewLimit && <p className="inline-note" role="status">{t.regex_output_preview}</p>}
        <AutoTextarea aria-label={t.replacement_result} className="single-textarea regex-simple-output"
          value={replacementText.slice(0, outputPreviewLimit)} readOnly />
      </div>}
    </div>
  );
}
