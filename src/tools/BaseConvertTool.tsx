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
import { AutoTextarea } from "../components/AutoTextarea";
import { SampleButton } from "../components/SampleButton";
import { AButton, ALinearProgress, ASelect, ToolPanelHeader } from "../components/ui";
import {
  BASE_CONVERT_WIDTHS, MAX_BASE_CONVERT_DIGITS, MAX_BASE_CONVERT_INPUT_CHARS,
  baseRowsToCsv, convertBaseBatch, isBaseConvertWidth, isInputRadix,
  type BaseConvertBatchResult, type BaseConvertOptions, type BaseConvertRow, type IndexedBaseRow
} from "../features/baseconvert/analyzer";
import type { BaseConvertWorkerRequest } from "../features/baseconvert/baseconvert.worker";
import type { Translation } from "../i18n";
import { copyText } from "../utils/clipboard";
import { downloadJsonFile, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

export { analyzeValue } from "../features/baseconvert/analyzer";

const WORKER_THRESHOLD = 4096;
const PAGE_SIZE = 50;
const commonBases = [2, 8, 10, 16];
const allBases = Array.from({ length: 35 }, (_, index) => index + 2);
const emptyRows: BaseConvertRow[] = [];

function isBaseMode(value: unknown): value is BaseConvertOptions["mode"] {
  return value === "auto" || isInputRadix(value);
}

function baseLabel(t: Translation, radix: number) {
  if (radix === 2) return t.binaryBase;
  if (radix === 8) return t.octal;
  if (radix === 10) return t.decimal;
  if (radix === 16) return t.hexadecimal;
  return t.base_radix_number.replace("{base}", String(radix));
}

function inputError(t: Translation, row: Extract<BaseConvertRow, { error: string }>) {
  if (row.error === "digits") return t.base_digits_limit.replace("{limit}", String(MAX_BASE_CONVERT_DIGITS));
  if (row.error === "empty") return t.base_digits_missing;
  return t.base_digits_invalid.replace("{base}", String(row.radix));
}

function inputDescription(t: Translation, row: Exclude<BaseConvertRow, { error: string }>) {
  if (row.method === "binary-bytes") return t.base_binary_sequence;
  if (row.method === "hex-bytes") return t.base_hex_sequence;
  const base = baseLabel(t, row.radix);
  if (row.method === "prefix") return `${base} · ${row.radix === 2 ? "0b" : row.radix === 8 ? "0o" : "0x"}`;
  return row.method === "fallback" ? `${base} · ${t.base_fallback_used}` : base;
}

function BaseValueDetails({ row, t, showInput = false }: {
  row: BaseConvertRow; t: Translation; showInput?: boolean;
}) {
  const formatting: Array<[string, string]> = showInput ? [[t.inputText, row.input]] : [];
  if (!row.error) {
    formatting.push([t.decimal, row.decimal], [t.hexadecimal, row.hex], [t.binaryBase, row.binary], [t.octal, row.octal]);
    if (!row.widthError) {
      formatting.push([t.bytesBigEndian, row.bytesBE], [t.bytesLittleEndian, row.bytesLE], [t.asciiBytes, row.ascii]);
    }
    if (row.signedWidth != null && row.unsignedWidth != null) {
      formatting.push([t.base_signed_width_value, row.signedWidth], [t.base_unsigned_width_value, row.unsignedWidth]);
    }
    formatting.push([t.base_low_signed_bits, `i8 = ${row.signed8} · i16 = ${row.signed16} · i32 = ${row.signed32} · i64 = ${row.signed64}`]);
  }
  return <div className="baseconvert-result-detail">
    {row.error ? <ErrorNotice message={inputError(t, row)} />
      : row.widthError ? <ErrorNotice message={t.base_width_out_of_range.replace("{bits}", String(row.width))} />
      : row.representation !== "bytes" && <p className="inline-note">
        {row.representation === "magnitude" ? t.base_magnitude_bytes : t.base_twos_complement.replace("{bits}", String(row.width))}
      </p>}
    {formatting.length > 0 && <table className="info-table baseconvert-values"><tbody>
      {formatting.map(([label, value]) => <tr key={label}>
        <th scope="row">{label}</th>
        <td><code>{value}</code></td>
        <td><AButton variant="text" aria-label={t.base_copy_field.replace("{field}", label)}
          onClick={() => void copyText(value)}>{t.copy}</AButton></td>
      </tr>)}
    </tbody></table>}
  </div>;
}

function BaseBatchItem({ item, t }: { item: IndexedBaseRow; t: Translation }) {
  const [open, setOpen] = React.useState(false);
  const { row, index } = item;
  return <li>
    <details className="baseconvert-batch-item" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <span className="baseconvert-row-index">{index + 1}</span>
        <code className="baseconvert-preview">{row.input.length > 120 ? row.input.slice(0, 120) + "…" : row.input}</code>
        {row.error
          ? <span className="baseconvert-row-warning">{t.invalid_value}</span>
          : <span className="baseconvert-row-value">
            <code className="baseconvert-preview">{row.decimal.length > 120 ? row.decimal.slice(0, 120) + "…" : row.decimal}</code>
            <small>{row.widthError ? t.base_width_error_short : inputDescription(t, row)}</small>
          </span>}
      </summary>
      {open && <BaseValueDetails row={row} t={t} showInput />}
    </details>
  </li>;
}

export function BaseConvertTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [value, setValue] = useStoredState("baseconvert.value.v3", "");
  const [fallbackBase, setFallbackBase] = useStoredState("baseconvert.base", 16, isInputRadix);
  const [mode, setMode] = useStoredState<BaseConvertOptions["mode"]>("baseconvert.mode.v1", "auto", isBaseMode);
  const [width, setWidth] = useStoredState<BaseConvertOptions["width"]>("baseconvert.width.v1", 0, isBaseConvertWidth);
  const [filter, setFilter] = React.useState("all");
  const [page, setPage] = React.useState(0);
  const request = React.useMemo<BaseConvertWorkerRequest>(() => ({ input: value, options: { mode, fallbackBase, width } }), [value, mode, fallbackBase, width]);
  const [paused, setPaused] = React.useState<BaseConvertWorkerRequest | null>(null);
  const [completed, setCompleted] = React.useState<{
    request: BaseConvertWorkerRequest; result?: BaseConvertBatchResult; workerError?: string;
  } | null>(null);
  const hasInput = Boolean(value.trim());
  const inputTooLarge = value.length > MAX_BASE_CONVERT_INPUT_CHARS;
  const inWorker = hasInput && !inputTooLarge && value.length > WORKER_THRESHOLD;
  const current = completed?.request === request ? completed : null;
  const pending = active && inWorker && paused !== request && !current;
  const inlineResult = React.useMemo(() => active && !inWorker && (hasInput || inputTooLarge)
    ? convertBaseBatch(request.input, request.options) : null, [active, inWorker, hasInput, inputTooLarge, request]);
  const result = inWorker ? current?.result : inlineResult;
  const batchResult = result?.rows ? result : null;

  React.useEffect(() => {
    if (!pending) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void runWorkerTask<BaseConvertWorkerRequest, BaseConvertBatchResult>({
        createWorker: () => new Worker(new URL("../features/baseconvert/baseconvert.worker.ts", import.meta.url), { type: "module" }),
        request,
        signal: controller.signal,
        timeoutMs: 60_000
      }).then((result) => {
        if (!controller.signal.aborted) setCompleted({ request, result });
      }).catch((error) => {
        if (!controller.signal.aborted) setCompleted({ request, workerError: error instanceof Error ? error.message : String(error) });
      });
    }, 80);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [pending, request]);
  React.useEffect(() => {
    setPage(0);
  }, [request, filter]);

  const items = React.useMemo(() => (batchResult?.rows ?? emptyRows).map((row, index) => ({ row, index })), [batchResult]);
  const filtered = React.useMemo(() => items.filter(({ row }) => {
    const hasIssue = row.error || row.widthError;
    return filter === "all" || (filter === "attention" ? hasIssue : !hasIssue);
  }), [filter, items]);
  const start = page * PAGE_SIZE;
  const end = Math.min(filtered.length, start + PAGE_SIZE);
  const single = items.length === 1 ? items[0].row : null;
  const conversionError = result?.error === "input-limit" ? t.input_is_limited_to_1_000_000_characters
    : result?.error === "row-limit" ? t.batch_conversion_is_limited_to_10_000_values : current?.workerError;
  const baseOptions = allBases.map((radix) => ({ value: radix, label: baseLabel(t, radix) }));

  return (
    <div className={`tool-grid baseconvert-workbench baseconvert-simple-workbench ${hasInput ? "has-baseconvert" : "empty-baseconvert"}`}>
      <div className="tool-panel wide-panel baseconvert-simple-input-panel">
        <ToolPanelHeader title={t.base_conversion} actions={<>
          <SampleButton toolId="baseconvert" english={t.waiting === "Waiting"} onLoad={(text) => { setMode("auto"); setValue(text); }} />
          {pending && <AButton variant="text" onClick={() => setPaused(request)}>{t.base_cancel_conversion}</AButton>}
          {(paused === request || current?.workerError) && <AButton variant="outlined"
            onClick={() => { setPaused(null); setCompleted(null); }}>{t.convert}</AButton>}
          <AButton variant="text" disabled={!value} onClick={() => { setValue(""); setPaused(null); setCompleted(null); }}>{t.clear}</AButton>
        </>} />
        <label className="stack-label">{t.inputText}
          <AutoTextarea className="single-textarea baseconvert-simple-input" value={value}
            onChange={(event) => setValue(event.currentTarget.value)} placeholder={t.enter_one_value_or_one_value_per_line} />
        </label>
        <div className="baseconvert-simple-base-row">
          <label className="stack-label">
            {t.base_input_mode}
            <ASelect aria-label={t.base_input_mode} value={mode} showSearch optionFilterProp="label" popupMatchSelectWidth
              onChange={(next) => { if (isBaseMode(next)) setMode(next); }}
              options={[{ value: "auto", label: t.base_auto_mode }, ...baseOptions]} />
          </label>
          {mode === "auto" && <label className="stack-label">
            {t.default_input_base}
            <ASelect aria-label={t.default_input_base} value={fallbackBase} popupMatchSelectWidth
              onChange={(next) => { if (isInputRadix(next)) setFallbackBase(next); }}
              options={(commonBases.includes(fallbackBase) ? commonBases : [...commonBases, fallbackBase])
                .map((radix) => ({ value: radix, label: baseLabel(t, radix) }))} />
          </label>}
          <label className="stack-label">
            {t.base_byte_width}
            <ASelect aria-label={t.base_byte_width} value={width} popupMatchSelectWidth
              onChange={(next) => { if (isBaseConvertWidth(next)) setWidth(next); }}
              options={[{ value: 0, label: t.base_auto_width },
                ...BASE_CONVERT_WIDTHS.map((bits) => ({ value: bits, label: t.base_bits_unit.replace("{bits}", String(bits)) }))]} />
          </label>
        </div>
        {pending && <ALinearProgress />}
        {conversionError && <ErrorNotice message={conversionError} />}
      </div>

      {single && <div className="tool-panel wide-panel baseconvert-simple-result-panel">
        <ToolPanelHeader title={t.conversion_result} subtitle={single.error ? t.invalid_value : inputDescription(t, single)} />
        <BaseValueDetails row={single} t={t} />
      </div>}

      {items.length > 1 && <div className="tool-panel wide-panel baseconvert-simple-batch-panel">
        <ToolPanelHeader title={t.batch_results}
          subtitle={`${batchResult?.converted ?? 0}/${items.length} ${t.converted}`}
          actions={<>
            <AButton variant="outlined" disabled={!filtered.length}
              onClick={() => downloadTextFile(`base-convert-${Date.now()}.csv`, baseRowsToCsv(filtered), "text/csv;charset=utf-8")}>{t.exportBaseCsv}</AButton>
            <AButton variant="text" disabled={!filtered.length}
              onClick={() => downloadJsonFile(`base-convert-${Date.now()}.json`, {
                options: request.options, filter, total: items.length,
                rows: filtered.map(({ row, index }) => ({ position: index + 1, ...row }))
              })}>{t.exportJson}</AButton>
          </>} />
        <div className="baseconvert-batch-filter">
          <ASelect aria-label={t.base_filter_results} value={filter} popupMatchSelectWidth
            onChange={(value) => setFilter(String(value))} options={[
              { value: "all", label: t.all },
              { value: "success", label: t.base_filter_success },
              { value: "attention", label: t.base_filter_attention }
            ]} />
          {batchResult && batchResult.widthWarnings > 0 && <span className="muted">
            {t.base_width_warning_count.replace("{count}", String(batchResult.widthWarnings))}
          </span>}
        </div>
        {filtered.length ? <ul className="baseconvert-simple-scroll baseconvert-batch-list" role="list" data-report-output>
          {filtered.slice(start, end).map((item) => <BaseBatchItem key={item.index} item={item} t={t} />)}
        </ul> : <div className="empty-state">{t.base_no_filter_matches}</div>}
        {filtered.length > PAGE_SIZE && <div className="action-row baseconvert-pagination">
          <span role="status">{start + 1}–{end} / {filtered.length}</span>
          <AButton variant="outlined" disabled={page === 0} onClick={() => setPage(page - 1)}>{t.previous_page}</AButton>
          <AButton variant="outlined" disabled={end === filtered.length} onClick={() => setPage(page + 1)}>{t.next_page}</AButton>
        </div>}
      </div>}
    </div>
  );
}
