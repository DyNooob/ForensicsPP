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
import { AButton, PanelTitle, ResponsiveDataTable } from "../../components/ui";
import { ErrorNotice } from "../../components/AnalysisNotice";
import { useToolRuntime } from "../../core/runtime";
import type { Translation } from "../../i18n";
import type { YaraScanResult } from "../../models";
import { downloadJsonFile, downloadTextFile, formatBytes } from "../../utils/files";
import { runWorkerTask } from "../../utils/workerTask";
import { MAX_BINARY_BYTES } from "../file/binaryWorkspace";
import { MAX_YARA_BATCH_FILES, MAX_YARA_SAMPLE_BYTES, yaraBatchResultsToCsv } from "./analyzer";
import { YaraResults } from "./YaraResults";
import type { YaraBatchProgress, YaraBatchResult, YaraBatchWorkerRequest, YaraWorkerRequest } from "./yara.worker";

type Props = {
  rules: string;
  t: Translation;
  active: boolean;
  onOpenSource: (range: { start: number; end: number }) => void;
  onOpenOffset: (file: File, offset: number) => void;
};
type BatchRun = { rules: string; files: readonly File[]; result: YaraBatchResult };
type BatchProgress = { completed: number; total: number; name: string };

export function YaraBatchPanel({ rules, t, active, onOpenSource, onOpenOffset }: Props) {
  const { status, error, reset, cancel, run, commit } = useToolRuntime("binary", active, { background: true });
  const [files, setFiles] = React.useState<File[]>([]);
  const [omitted, setOmitted] = React.useState(false);
  const [batch, setBatch] = React.useState<BatchRun | null>(null);
  const [partialBatch, setPartialBatch] = React.useState<BatchRun | null>(null);
  const [showPrevious, setShowPrevious] = React.useState(false);
  const [detail, setDetail] = React.useState<{ file: File; index: number; result: YaraScanResult } | null>(null);
  const [progress, setProgress] = React.useState<BatchProgress | null>(null);
  const [inputError, setInputError] = React.useState("");
  const fileInput = React.useRef<HTMLInputElement>(null);
  const detailPanel = React.useRef<HTMLElement>(null);
  const scannedRules = React.useRef<string | null>(null);
  const busy = status === "running";
  const completed = batch?.rules === rules ? batch : null;
  const partial = !(busy && progress) && partialBatch?.rules === rules ? partialBatch : null;
  const currentRun = showPrevious ? completed ?? partial : partial ?? completed;
  const report = currentRun?.result;
  const isPartial = currentRun !== null && currentRun === partial;

  React.useEffect(() => {
    if (scannedRules.current === null || scannedRules.current === rules) return;
    scannedRules.current = null;
    reset();
    setBatch(null);
    setPartialBatch(null);
    setShowPrevious(false);
    setDetail(null);
    setProgress(null);
    setInputError("");
  }, [rules, reset]);

  React.useEffect(() => {
    if (!active || !detail) return;
    detailPanel.current?.focus({ preventScroll: true });
    detailPanel.current?.scrollIntoView({ block: "start" });
  }, [active, detail]);

  const scan = async (selected: File[]) => {
    if (!active || !selected.length || !rules.trim()) return;
    scannedRules.current = rules;
    reset();
    setShowPrevious(false);
    setDetail(null);
    setInputError("");
    if (new TextEncoder().encode(rules).byteLength > 2 * 1024 * 1024) {
      setProgress(null);
      setInputError(t.yara_rules_are_limited_to_2_mib);
      return;
    }
    setProgress({ completed: 0, total: selected.length, name: "" });
    try {
      await run(async ({ requestId, signal }) => {
        const rows: YaraBatchResult["rows"] = [];
        const result = await runWorkerTask<YaraBatchWorkerRequest, YaraBatchResult, YaraBatchProgress>({
          createWorker: () => new Worker(new URL("./yara.worker.ts", import.meta.url), { type: "module" }),
          request: { ruleText: rules, files: selected },
          signal,
          timeoutMs: 20_000 * (selected.length + 1),
          onProgress: ({ completed, total, row, warnings }) => commit(requestId, () => {
            rows.push(row);
            setProgress({ completed, total, name: row.name });
            setPartialBatch({ rules, files: selected, result: { rows: rows.slice(), warnings } });
          }),
        });
        commit(requestId, () => {
          setBatch({ rules, files: selected, result });
          setPartialBatch(null);
        });
      });
    } catch {
      // The tool runtime reports worker errors and suppresses cancelled results.
    }
  };

  const inspect = async (index: number) => {
    const file = currentRun?.files[index];
    if (!active || !file || !report || busy) return;
    reset();
    setProgress(null);
    setDetail(null);
    try {
      await run(async ({ requestId, signal }) => {
        const bytes = await file.slice(0, MAX_YARA_SAMPLE_BYTES).arrayBuffer();
        signal.throwIfAborted();
        const result = await runWorkerTask<YaraWorkerRequest, YaraScanResult>({
          createWorker: () => new Worker(new URL("./yara.worker.ts", import.meta.url), { type: "module" }),
          request: { ruleText: rules, name: file.name, data: bytes, sample: { sourceBytes: file.size, sampleOffset: 0 } },
          transfer: [bytes], signal, timeoutMs: 20_000,
        });
        commit(requestId, () => setDetail({ file, index, result }));
      });
    } catch {
      // The batch summary stays available if opening a file detail fails.
    }
  };

  const headings = [t.name, t.scope, t.status, t.matched, t.yara_reported_hits, t.commandGroupActions];

  return <section className="binary-yara-batch" aria-label={t.yara_batch_title}>
    <PanelTitle title={t.yara_batch_title} />
    <p className="tool-storage-note">{t.yara_batch_scope}</p>
    <input ref={fileInput} className="hidden-file-input" type="file" multiple tabIndex={-1} aria-label={t.yara_batch_choose} onChange={(event) => {
      const chosen = Array.from(event.currentTarget.files ?? []);
      event.currentTarget.value = "";
      if (!chosen.length) return;
      const selected = chosen.slice(0, MAX_YARA_BATCH_FILES);
      setFiles(selected);
      setOmitted(chosen.length > selected.length);
      void scan(selected);
    }} />
    <div className="action-row">
      <AButton variant="outlined" disabled={busy || !rules.trim()} onClick={() => fileInput.current?.click()}>{t.yara_batch_choose}</AButton>
      {files.length > 0 && <AButton variant="text" disabled={busy || !rules.trim()} onClick={() => void scan(files)}>{t.yara_batch_rescan}</AButton>}
      {files.length > 0 && !busy && <AButton variant="text" onClick={() => {
        reset();
        scannedRules.current = null;
        setFiles([]);
        setBatch(null);
        setPartialBatch(null);
        setShowPrevious(false);
        setDetail(null);
        setOmitted(false);
        setProgress(null);
        setInputError("");
      }}>{t.yara_batch_clear}</AButton>}
      {busy && <AButton variant="text" onClick={cancel}>{t.binary_strings_cancel}</AButton>}
    </div>
    {omitted && <p className="tool-storage-note" role="status">{t.only_the_first_25_files_were_scanned}</p>}
    {busy && <div className="binary-yara-batch-progress" role="status">
      {progress ? <>
        <progress value={progress.completed} max={progress.total} aria-label={t.yara_batch_title} />
        <span>{progress.completed} / {progress.total} {t.totalFiles}{progress.name && ` · ${progress.name}`}</span>
      </> : t.scanning}
    </div>}
    {status === "cancelled" && <p className="tool-storage-note" role="status">{t.workspaceTaskCancelled}</p>}
    {(inputError || error) && <ErrorNotice message={inputError || error?.error || ""} />}
    {currentRun && report && <>
      {partial && completed && <div className="action-row">
        <AButton variant={isPartial ? "filled" : "outlined"} aria-pressed={isPartial} disabled={busy}
          onClick={() => { setShowPrevious(false); setDetail(null); }}>{t.yara_batch_partial_results}</AButton>
        <AButton variant={isPartial ? "outlined" : "filled"} aria-pressed={!isPartial} disabled={busy}
          onClick={() => { setShowPrevious(true); setDetail(null); }}>{t.yara_batch_previous_results}</AButton>
      </div>}
      {isPartial && <p className="tool-storage-note" role="status">{t.yara_batch_partial_scope
        .replace("{scanned}", String(report.rows.length)).replace("{total}", String(currentRun.files.length))}</p>}
      <div className="action-row">
        <AButton variant="text" onClick={() => downloadTextFile("yara-batch.csv", yaraBatchResultsToCsv(report.rows), "text/csv;charset=utf-8")}>{t.batch_csv}</AButton>
        <AButton variant="text" onClick={() => downloadJsonFile("yara-batch.json", isPartial
          ? { ...report, coverage: { completedFiles: report.rows.length, totalFiles: currentRun.files.length } } : report)}>{t.exportJson}</AButton>
      </div>
      {report.warnings.length > 0 && <details>
        <summary>{t.yara_warnings} ({report.warnings.length})</summary>
        <ul>{report.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>
      </details>}
      <ResponsiveDataTable headings={headings} label={t.yara_batch_title} rows={report.rows.map((row, index) => ({
        key: index,
        cells: [
          row.name,
          `${formatBytes(row.scannedBytes)} / ${formatBytes(row.size)}`,
          row.error ? <span className="analysis-text-warn">{row.error}</span> : row.matchCount ? t.yara_batch_match : t.yara_batch_no_match,
          row.error ? "—" : row.matchedRules.join(", ") || "—",
          row.error ? "—" : `${row.stringHits.toLocaleString()}${row.countIsLowerBound ? "+" : ""}`,
          <AButton variant="text" aria-label={`${t.yara_batch_view} · ${row.name}`} disabled={busy || Boolean(row.error)} onClick={() => void inspect(index)}>{t.yara_batch_view}</AButton>,
        ],
      }))} />
    </>}
    {report && detail && <section ref={detailPanel} tabIndex={-1} className="binary-yara-batch-detail" aria-label={detail.file.name}>
      <PanelTitle title={detail.file.name} />
      <YaraResults key={detail.index} result={detail.result} t={t} onOpenSource={onOpenSource}
        onSelect={detail.file.size <= MAX_BINARY_BYTES ? (offset) => onOpenOffset(detail.file, offset) : undefined} />
    </section>}
  </section>;
}
