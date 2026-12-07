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
import { AButton, ALinearProgress, ASelect, ATextField, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import {
  BASE_CONVERT_WIDTHS, MAX_BASE_CONVERT_DIGITS, MAX_BASE_CONVERT_INPUT_CHARS,
  baseRowsToCsv, convertBaseBatch, isBaseConvertWidth, isBaseInputMode, isInputRadix,
  type BaseConvertBatchResult, type BaseConvertOptions, type BaseConvertRow, type BaseInputByteOrder, type IndexedBaseRow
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

function isByteOrder(value: unknown): value is BaseInputByteOrder {
  return value === "big" || value === "little";
}

function isAdditionalOutputRadix(value: unknown): value is number {
  return value === 0 || (isInputRadix(value) && !commonBases.includes(value));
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
  if (row.error === "byte-length") return t.base_incomplete_byte.replace("{digits}", row.radix === 2 ? "8" : "2");
  return t.base_digits_invalid.replace("{base}", String(row.radix));
}

function inputDescription(t: Translation, row: Exclude<BaseConvertRow, { error: string }>) {
  if (row.inputBytes) {
    const { order, signed, bits } = row.inputBytes;
    return [row.method === "binary-bytes" ? t.base_binary_sequence : t.base_hex_sequence,
      order === "little" ? t.base_little_input : t.base_big_input,
      signed ? t.base_signed_input : /^[+-]/.test(row.input.trim()) ? t.base_explicit_sign : t.base_unsigned_input,
      t.base_bits_unit.replace("{bits}", String(bits))].join(" · ");
  }
  const base = baseLabel(t, row.radix);
  if (row.method === "prefix") return `${base} · ${row.radix === 2 ? "0b" : row.radix === 8 ? "0o" : "0x"}`;
  return row.method === "fallback" ? `${base} · ${t.base_fallback_used}` : base;
}

function BaseValueDetails({ row, t, onLocate }: {
  row: BaseConvertRow; t: Translation; onLocate?: () => void;
}) {
  const formatting: Array<[string, string]> = onLocate ? [[t.inputText, row.input]] : [];
  if (!row.error) {
    if (row.customOutput) formatting.push([baseLabel(t, row.customOutput.radix), row.customOutput.value]);
    formatting.push([t.decimal, row.decimal], [t.hexadecimal, row.hex], [t.binaryBase, row.binary], [t.octal, row.octal]);
    if (row.inputBytes && row.inputBytes.hex !== row.bytesBE) {
      formatting.push([t.base_original_bytes, row.inputBytes.hex], [t.base_original_ascii, row.inputBytes.ascii]);
    }
    if (!row.widthError) {
      formatting.push([t.bytesBigEndian, row.bytesBE], [t.bytesLittleEndian, row.bytesLE], [t.base_output_ascii, row.ascii]);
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
    {onLocate && <div className="action-row"><AButton variant="outlined" onClick={onLocate}>{t.base_locate_input}</AButton></div>}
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

function BaseBatchItem({ item, t, onLocate, onNavigate }: {
  item: IndexedBaseRow; t: Translation; onLocate: () => void; onNavigate: (event: React.KeyboardEvent<HTMLElement>) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const { row, index } = item;
  return <li>
    <details className="baseconvert-batch-item" data-base-row={index + 1} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary aria-keyshortcuts={pagedRowShortcuts} onKeyDown={onNavigate}>
        <span className="baseconvert-row-index">{index + 1}</span>
        <span className="baseconvert-row-input">
          <code className="baseconvert-preview">{row.input.length > 120 ? row.input.slice(0, 120) + "…" : row.input}</code>
          {!row.error && <small>{inputDescription(t, row)}</small>}
        </span>
        {row.error
          ? <span className="baseconvert-row-warning">{t.invalid_value}</span>
          : <span className="baseconvert-row-value">
            <code className="baseconvert-preview">{row.decimal.length > 120 ? row.decimal.slice(0, 120) + "…" : row.decimal}</code>
            <small>{t.decimal}{row.widthError && <> · <span className="baseconvert-row-warning">{t.base_width_error_short}</span></>}</small>
          </span>}
      </summary>
      {open && <BaseValueDetails row={row} t={t} onLocate={onLocate} />}
    </details>
  </li>;
}

export function BaseConvertTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [value, setValue] = useStoredState("baseconvert.value.v3", "");
  const [fallbackBase, setFallbackBase] = useStoredState("baseconvert.base", 16, isInputRadix);
  const [mode, setMode] = useStoredState<BaseConvertOptions["mode"]>("baseconvert.mode.v1", "auto", isBaseInputMode);
  const [width, setWidth] = useStoredState<BaseConvertOptions["width"]>("baseconvert.width.v1", 0, isBaseConvertWidth);
  const [byteOrder, setByteOrder] = useStoredState<BaseInputByteOrder>("baseconvert.byteOrder.v1", "big", isByteOrder);
  const [signedBytes, setSignedBytes] = useStoredState("baseconvert.signedBytes.v1", false);
  const [outputRadix, setOutputRadix] = useStoredState("baseconvert.outputRadix.v1", 0, isAdditionalOutputRadix);
  const [filter, setFilter] = React.useState("all");
  const [search, setSearch] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [returnRow, setReturnRow] = React.useState<number | null>(null);
  const inputRef = React.useRef<HTMLTextAreaElement>(null);
  const request = React.useMemo<BaseConvertWorkerRequest>(() => ({ input: value, options: { mode, fallbackBase, width, byteOrder, signedBytes,
    ...(isInputRadix(outputRadix) ? { outputRadix } : {}) } }), [value, mode, fallbackBase, width, byteOrder, signedBytes, outputRadix]);
  const needle = search.trim().toLowerCase();
  const deferredNeedle = React.useDeferredValue(needle);
  const searching = deferredNeedle !== needle;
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
  }, [request, filter, deferredNeedle]);
  React.useLayoutEffect(() => {
    setReturnRow(null);
  }, [request, filter, deferredNeedle, page]);

  const items = React.useMemo(() => (batchResult?.rows ?? emptyRows).map((row, index) => ({ row, index })), [batchResult]);
  const filtered = React.useMemo(() => items.filter(({ row }) => {
    const hasIssue = row.error || row.widthError;
    if (filter !== "all" && (filter === "attention" ? !hasIssue : hasIssue)) return false;
    if (!deferredNeedle || row.input.toLowerCase().includes(deferredNeedle)) return true;
    if (row.error) return false;
    return [row.decimal, row.hex, row.octal, row.binary, row.customOutput?.value, row.bytesBE, row.bytesLE, row.ascii,
      row.inputBytes?.hex, row.inputBytes?.ascii, row.signedWidth, row.unsignedWidth]
      .some((value) => value?.toLowerCase().includes(deferredNeedle));
  }), [deferredNeedle, filter, items]);
  const displayedPage = Math.min(page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
  const start = displayedPage * PAGE_SIZE;
  const { viewport: listRef, moveRowFocus } = usePagedRowNavigation<HTMLUListElement>({
    page: displayedPage, pageSize: PAGE_SIZE, rows: filtered, selector: ".baseconvert-batch-item > summary", onPageChange: setPage,
  });
  const single = items.length === 1 ? items[0].row : null;
  const conversionError = result?.error === "input-limit" ? t.input_is_limited_to_1_000_000_characters
    : result?.error === "row-limit" ? t.batch_conversion_is_limited_to_10_000_values : current?.workerError;
  const baseOptions = allBases.map((radix) => ({ value: radix, label: baseLabel(t, radix) }));
  const allowByteOptions = !isInputRadix(mode);
  const exportItems = single ? items : filtered;
  const exportActions = <>
    <AButton variant="outlined" disabled={!exportItems.length || (!single && searching)}
      onClick={() => downloadTextFile(`base-convert-${Date.now()}.csv`, baseRowsToCsv(exportItems), "text/csv;charset=utf-8")}>{t.exportBaseCsv}</AButton>
    <AButton variant="text" disabled={!exportItems.length || (!single && searching)}
      onClick={() => downloadJsonFile(`base-convert-${Date.now()}.json`, {
        options: request.options,
        filter: single ? "all" : filter,
        ...(!single && needle ? { query: search.trim() } : {}),
        total: items.length,
        rows: exportItems.map(({ row, index }) => ({ position: index + 1, inputRange: batchResult?.inputRanges[index], ...row }))
      })}>{t.exportJson}</AButton>
  </>;

  const locateInput = (index: number) => {
    const range = batchResult?.inputRanges[index];
    if (!range || !inputRef.current || searching) return;
    revealTextareaSelection(inputRef.current, range.start, range.end);
    setReturnRow(index + 1);
  };
  const returnToResult = () => {
    const summary = listRef.current?.querySelector<HTMLElement>(`[data-base-row="${returnRow}"] > summary`);
    summary?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    summary?.focus({ preventScroll: true });
    setReturnRow(null);
  };
  const navigateSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const inspect = event.key === "Enter" && filtered.length === 1;
    if (searching || (!inspect && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing
      || event.nativeEvent.keyCode === 229 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const summary = listRef.current?.querySelector<HTMLElement>(".baseconvert-batch-item > summary");
    if (!summary) return;
    event.preventDefault();
    summary.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    summary.focus({ preventScroll: true });
    if (inspect && summary.parentElement instanceof HTMLDetailsElement) summary.parentElement.open = true;
  };
  const replaceInput = (text: string) => {
    setValue(text);
    setSearch("");
    setFilter("all");
    setPaused(null);
    setCompleted(null);
  };

  return (
    <div className={`tool-grid baseconvert-workbench baseconvert-simple-workbench ${hasInput ? "has-baseconvert" : "empty-baseconvert"}`}>
      <div className="tool-panel wide-panel baseconvert-simple-input-panel">
        <ToolPanelHeader title={t.base_conversion} actions={<>
          <SampleButton toolId="baseconvert" english={t.waiting === "Waiting"} onLoad={(text) => { setMode("auto"); replaceInput(text); }} />
          {returnRow != null && <AButton variant="outlined" onClick={returnToResult}>{t.base_return_to_result}</AButton>}
          {pending && <AButton variant="text" onClick={() => setPaused(request)}>{t.base_cancel_conversion}</AButton>}
          {(paused === request || current?.workerError) && <AButton variant="outlined"
            onClick={() => { setPaused(null); setCompleted(null); }}>{t.convert}</AButton>}
          <AButton variant="text" disabled={!value} onClick={() => replaceInput("")}>{t.clear}</AButton>
        </>} />
        <label className="stack-label">{t.inputText}
          <AutoTextarea ref={inputRef} className="single-textarea baseconvert-simple-input" value={value}
            aria-keyshortcuts={returnRow !== null ? "Escape" : undefined}
            onKeyDown={event => {
              if (returnRow === null || event.key !== "Escape" || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
                || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
              event.preventDefault();
              event.stopPropagation();
              returnToResult();
            }}
            onChange={(event) => setValue(event.currentTarget.value)} placeholder={t.enter_one_value_or_one_value_per_line} />
        </label>
        <div className="baseconvert-simple-base-row">
          <label className="stack-label">
            {t.base_input_mode}
            <ASelect aria-label={t.base_input_mode} value={mode} showSearch optionFilterProp="label" popupMatchSelectWidth
              onChange={(next) => { if (isBaseInputMode(next)) setMode(next); }}
              options={[{ value: "auto", label: t.base_auto_mode }, { value: "hex-bytes", label: t.base_hex_sequence },
                { value: "binary-bytes", label: t.base_binary_sequence }, ...baseOptions]} />
          </label>
          {mode === "auto" && <label className="stack-label">
            {t.default_input_base}
            <ASelect aria-label={t.default_input_base} value={fallbackBase} showSearch optionFilterProp="label" popupMatchSelectWidth
              onChange={(next) => { if (isInputRadix(next)) setFallbackBase(next); }}
              options={baseOptions} />
          </label>}
          <label className="stack-label">
            {t.base_byte_width}
            <ASelect aria-label={t.base_byte_width} value={width} popupMatchSelectWidth
              onChange={(next) => { if (isBaseConvertWidth(next)) setWidth(next); }}
              options={[{ value: 0, label: t.base_auto_width },
                ...BASE_CONVERT_WIDTHS.map((bits) => ({ value: bits, label: t.base_bits_unit.replace("{bits}", String(bits)) }))]} />
          </label>
        </div>
        <details className="baseconvert-representation">
          <summary>{t.base_representation_options}</summary>
          {allowByteOptions && mode === "auto" && <p className="inline-note">{t.base_input_byte_hint}</p>}
          <div className="baseconvert-simple-base-row">
            {allowByteOptions && <>
              <label className="stack-label">{t.base_input_byte_order}
                <ASelect aria-label={t.base_input_byte_order} value={byteOrder} popupMatchSelectWidth
                  onChange={(next) => { if (isByteOrder(next)) setByteOrder(next); }}
                  options={[{ value: "big", label: t.base_big_input }, { value: "little", label: t.base_little_input }]} />
              </label>
              <label className="stack-label">{t.base_input_signedness}
                <ASelect aria-label={t.base_input_signedness} value={signedBytes ? "signed" : "unsigned"} popupMatchSelectWidth
                  onChange={(next) => setSignedBytes(next === "signed")}
                  options={[{ value: "unsigned", label: t.base_unsigned_input }, { value: "signed", label: t.base_signed_input }]} />
              </label>
            </>}
            <label className="stack-label">{t.base_additional_output}
              <ASelect aria-label={t.base_additional_output} value={outputRadix} showSearch optionFilterProp="label" popupMatchSelectWidth
                onChange={(next) => { if (isAdditionalOutputRadix(next)) setOutputRadix(next); }}
                options={[{ value: 0, label: t.base_standard_outputs }, ...baseOptions.filter(({ value }) => !commonBases.includes(value))]} />
            </label>
          </div>
        </details>
        {pending && <ALinearProgress />}
        {conversionError && <ErrorNotice message={conversionError} />}
      </div>

      {single && <div className="tool-panel wide-panel baseconvert-simple-result-panel">
        <ToolPanelHeader title={t.conversion_result} subtitle={single.error ? t.invalid_value : inputDescription(t, single)} actions={exportActions} />
        <BaseValueDetails row={single} t={t} />
      </div>}

      {items.length > 1 && <div className="tool-panel wide-panel baseconvert-simple-batch-panel">
        <ToolPanelHeader title={t.batch_results}
          subtitle={`${batchResult?.converted ?? 0}/${items.length} ${t.converted}`}
          actions={exportActions} />
        <div className="baseconvert-batch-filter">
          <ATextField className="app-filter-input" type="search" clearable value={search} onChange={event => setSearch(event.currentTarget.value)}
            aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateSearch}
            aria-label={t.base_search_results} placeholder={t.base_search_results} />
          <ASelect aria-label={t.base_filter_results} value={filter} popupMatchSelectWidth
            onChange={(value) => setFilter(String(value))} options={[
              { value: "all", label: t.all },
              { value: "success", label: t.base_filter_success },
              { value: "attention", label: t.base_filter_attention }
            ]} />
          <span role="status" className="muted">{t.base_search_count.replace("{matching}", String(filtered.length)).replace("{total}", String(items.length))}</span>
          {batchResult && batchResult.widthWarnings > 0 && <span className="muted">
            {t.base_width_warning_count.replace("{count}", String(batchResult.widthWarnings))}
          </span>}
        </div>
        {filtered.length ? <PagedResults t={t} label={t.batch_results} page={displayedPage} pageSize={PAGE_SIZE}
          total={filtered.length} scope={filtered} onPageChange={setPage}>
          <ul ref={listRef} className="baseconvert-simple-scroll baseconvert-batch-list" role="list" data-report-output>
            {filtered.slice(start, start + PAGE_SIZE).map((item, index) => <BaseBatchItem key={item.index} item={item} t={t}
              onLocate={() => locateInput(item.index)} onNavigate={event => moveRowFocus(event, start + index)} />)}
          </ul>
        </PagedResults> : <div className="empty-state">{t.base_no_filter_matches}</div>}
      </div>}
    </div>
  );
}
