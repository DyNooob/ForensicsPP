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
import { Modal } from "antd";
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { AutoTextarea } from "../components/AutoTextarea";
import { SampleButton } from "../components/SampleButton";
import { decodeUrlPreview, defangUrl, parseUrlInput, readUrlQuery, sortUrlQuery, UrlInputError, type UrlQueryEncoding } from "../utils/url";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ASelect, ATextField, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { filterUrlParameters, indexUrlParameters, URL_QUERY_ENCODINGS, URL_QUERY_FILTERS, urlParametersToCsv, type UrlQueryFilter, type UrlQueryRow } from "../features/url/queryResults";
import { copy } from "../i18n";
import { downloadJsonFile, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";

const queryPageSize = 25;
const querySegmentLimit = 50_000;
const rowPreviewChars = 180;

function isQueryEncoding(value: unknown): value is UrlQueryEncoding {
  return URL_QUERY_ENCODINGS.some((encoding) => encoding === value);
}

function visibleQueryText(value: string) {
  if (value.trim() !== value || /[\p{Cc}\p{Cf}]/u.test(value)) {
    return JSON.stringify(value).replace(/[\p{Cc}\p{Cf}]/gu, (character) => {
      const point = character.codePointAt(0)!;
      return point > 0xffff ? `\\u{${point.toString(16)}}` : `\\u${point.toString(16).padStart(4, "0")}`;
    });
  }
  return value;
}

export function UrlTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [input, setInput, inputReady] = useStoredState("url.input.v4", "");
  const [baseUrl, setBaseUrl, baseReady] = useStoredState("url.base.v1", "");
  const [encoding, setEncoding] = useStoredState<UrlQueryEncoding>("url.queryEncoding.v1", "form", isQueryEncoding);
  const [querySearch, setQuerySearch] = React.useState("");
  const [filter, setFilter] = React.useState<UrlQueryFilter>("all");
  const [selectedPosition, selectPosition] = React.useState<number | null>(null);
  const [queryPage, setQueryPage] = React.useState(0);
  const [focusPosition, setFocusPosition] = React.useState<number | null>(null);
  const detailTrigger = React.useRef<HTMLElement | null>(null);
  const locateAfterClose = React.useRef<UrlQueryRow | null>(null);
  const detailsId = React.useId();
  const deferredInput = React.useDeferredValue(input);
  const deferredBase = React.useDeferredValue(baseUrl);
  const deferredSearch = React.useDeferredValue(querySearch);
  const parsing = input !== deferredInput || baseUrl !== deferredBase;
  const searching = querySearch !== deferredSearch;
  const showQueryPage = (page: number) => {
    setQueryPage(page);
    selectPosition(null);
  };
  const updateInput = (value: string) => {
    setInput(value);
    setQuerySearch("");
    setFilter("all");
    showQueryPage(0);
  };
  useHomeToolDraft("urltool", active, {
    ready: inputReady && baseReady,
    hasExistingWork: Boolean(input || baseUrl),
    apply: (text) => {
      updateInput(text);
      setBaseUrl("");
    },
  });
  const parsed = React.useMemo(() => {
    const raw = deferredInput.trim();
    if (!active || !raw) return null;
    try {
      const base = deferredBase.trim();
      const url = parseUrlInput(raw, base || undefined);
      const original = readUrlQuery(raw.startsWith("#") && base ? base : raw, querySegmentLimit);
      return { ok: true, url, query: original.present ? original : readUrlQuery(url, querySegmentLimit) } as const;
    } catch (caught) {
      return { ok: false, error: caught instanceof UrlInputError ? caught.code : "invalid" } as const;
    }
  }, [active, deferredInput, deferredBase]);

  const result = parsed?.ok ? parsed : null;
  const url = result?.url;
  const error = parsed?.ok === false ? parsed.error : undefined;
  const params = React.useMemo(() => indexUrlParameters(result?.query.fields ?? [], encoding), [result, encoding]);
  const matches = React.useMemo(() => filterUrlParameters(params, deferredSearch, filter), [params, deferredSearch, filter]);
  const currentPage = Math.min(queryPage, Math.max(0, Math.ceil(matches.length / queryPageSize) - 1));
  const pageStart = currentPage * queryPageSize;
  const { viewport: queryTableRef, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: queryPageSize, rows: matches, selector: "button[data-url-parameter]", onPageChange: showQueryPage,
  });
  const selectedIndex = selectedPosition == null ? -1 : matches.findIndex(({ position }) => position === selectedPosition);
  const selected = matches[selectedIndex];
  const decoded = React.useMemo(() => url ? decodeUrlPreview(url.href) : "", [url]);
  const sorted = React.useMemo(() => result && !result.query.exceedsLimit ? sortUrlQuery(result.url, result.query) : "", [result]);
  const defanged = React.useMemo(() => url ? defangUrl(url) : "", [url]);
  const busy = parsing || searching;
  React.useEffect(() => {
    if (!active) selectPosition(null);
  }, [active]);
  React.useLayoutEffect(() => {
    if (focusPosition === null) return;
    setFocusPosition(null);
    const row = queryTableRef.current?.querySelector<HTMLButtonElement>(`button[data-url-parameter="${focusPosition}"]`);
    row?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    row?.focus({ preventScroll: true });
  }, [focusPosition, queryTableRef]);

  const openParameter = (position: number, trigger: HTMLElement) => {
    detailTrigger.current = trigger;
    locateAfterClose.current = null;
    selectPosition(position);
  };
  const navigateQuerySearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const inspect = event.key === "Enter" && matches.length === 1;
    if (busy || (!inspect && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing
      || event.nativeEvent.keyCode === 229 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const row = queryTableRef.current?.querySelector<HTMLButtonElement>("button[data-url-parameter]");
    if (!row) return;
    event.preventDefault();
    row.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    row.focus({ preventScroll: true });
    if (inspect) openParameter(matches[0].position, row);
  };
  const moveInspection = (direction: -1 | 1) => {
    const row = matches[selectedIndex + direction];
    if (row && !busy) selectPosition(row.position);
  };
  const restoreQueryFocus = () => {
    const trigger = detailTrigger.current;
    const locate = locateAfterClose.current;
    detailTrigger.current = null;
    locateAfterClose.current = null;
    if (!active) return;
    const index = locate ? matches.indexOf(locate) : -1;
    if (locate && index >= 0) {
      setQueryPage(Math.floor(index / queryPageSize));
      setFocusPosition(locate.position);
    } else if (trigger?.isConnected) {
      trigger.focus({ preventScroll: true });
    }
  };

  const outputs: Array<[string, string]> = url ? [
    [t.normalizedUrl, url.href],
    [t.defangedUrl, defanged],
    [t.urlDecodedPreview, decoded],
    ...(sorted ? [[t.sorted_parameters, sorted] as [string, string]] : []),
  ] : [];

  const encodingLabels: Record<UrlQueryEncoding, string> = { encoded: t.urlEncodingRaw, percent: t.urlEncodingPercent, form: t.urlEncodingForm };
  const filterLabels: Record<UrlQueryFilter, string> = { all: t.all, repeated: t.urlFilterRepeated,
    empty: t.urlFilterEmpty, encoding: t.urlFilterEncoding };
  const parameterText = (value: string | null, truncate = false) => value === null
    ? <span className="url-query-empty">{t.urlMissingValue}</span>
    : value === "" ? <span className="url-query-empty">{t.urlEmptyParameter}</span>
      : <code>{visibleQueryText(truncate && value.length > rowPreviewChars ? value.slice(0, rowPreviewChars) + "…" : value)}</code>;


  return (
    <div className={`tool-grid url-workbench ${url ? "has-url" : "empty-url"}`}>
      <div className="tool-panel wide-panel url-source-panel">
        <div className="panel-heading-row"><PanelTitle title="URL" /><SampleButton toolId="urltool" english={t.waiting === "Waiting"} onLoad={updateInput} /></div>
        <AutoTextarea
          className="single-textarea url-source-textarea"
          aria-label={t.url_input}
          value={input}
          spellCheck={false}
          placeholder="https://example.com/path?key=value"
          onChange={(event) => updateInput(event.currentTarget.value)}
        />
        <label className="stack-label">{t.urlBaseOptional}
          <input className="text-input" value={baseUrl} onChange={(event) => { setBaseUrl(event.currentTarget.value); showQueryPage(0); }} placeholder="https://example.org/folder/" />
        </label>
        <div className="action-row">
          <AButton variant="outlined" onClick={() => { setBaseUrl(""); updateInput("https://example.com/download/report.pdf?source=email&lang=zh#page=2"); }}>{t.example}</AButton>
          <AButton variant="text" disabled={!input} onClick={() => void copyText(input)}>{t.urlCopyOriginalInput}</AButton>
          <AButton variant="text" disabled={!input && !baseUrl} onClick={() => { updateInput(""); setBaseUrl(""); }}>{t.clear}</AButton>
        </div>
        {!parsing && error && <ErrorNotice message={error === "base-required" ? t.urlErrorBase
          : error === "control-characters" ? t.urlErrorControl : t.urlErrorInvalid} />}
      </div>

      {!parsing && url && result && (
        <>
          <div className="tool-panel wide-panel url-structure-panel">
            <PanelTitle title={t.structure} />
            <InfoTable rows={[
              [t.urlScheme, url.protocol.replace(/:$/, "")],
              [t.username, url.username || "--"],
              [t.passwordValue, url.password || "--"],
              [t.host, url.hostname],
              [t.port, url.port || "--"],
              [t.urlPath, url.pathname || "--"],
              [t.query, result.query.present ? "?" + (result.query.raw.length > rowPreviewChars
                ? result.query.raw.slice(0, rowPreviewChars) + "…" : result.query.raw) : "--"],
              [t.fragment, url.hash || (url.href.endsWith("#") ? "#" : "--")]
            ]} />
          </div>

          {result.query.present && (
            <div className="tool-panel wide-panel url-params-panel">
              <ToolPanelHeader title={t.query_parameters}
                subtitle={result.query.exceedsLimit ? undefined : t.urlQueryCount.replace("{shown}", String(matches.length)).replace("{total}", String(params.length))}
                actions={<>
                  <AButton variant="text" disabled={busy} onClick={() => void copyText("?" + result.query.raw)}>{t.urlCopyOriginalQuery}</AButton>
                  <AButton variant="outlined" disabled={busy || !matches.length}
                    onClick={() => downloadTextFile(`url-query-${Date.now()}.csv`, urlParametersToCsv(matches, encoding), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
                  <AButton variant="text" disabled={busy || !matches.length}
                    onClick={() => downloadJsonFile(`url-query-${Date.now()}.json`, { encoding, filter, query: querySearch.trim(), totalSegments: params.length,
                      parameters: matches })}>{t.exportJson}</AButton>
                </>} />
              {params.length > 0 && <div className="url-query-filters">
                <ATextField className="app-filter-input" type="search" clearable aria-label={t.urlQuerySearch} placeholder={t.urlQuerySearch} value={querySearch}
                  aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateQuerySearch}
                  onChange={(event) => { setQuerySearch(event.currentTarget.value); showQueryPage(0); }} />
                <ASelect aria-label={t.urlQueryEncoding} value={encoding} popupMatchSelectWidth
                  onChange={(value) => { if (isQueryEncoding(value)) { setEncoding(value); showQueryPage(0); } }}
                  options={URL_QUERY_ENCODINGS.map((value) => ({ value, label: encodingLabels[value] }))} />
                <ASelect aria-label={t.urlQueryFilter} value={filter} popupMatchSelectWidth
                  onChange={(value) => { if (URL_QUERY_FILTERS.some((option) => option === value)) { setFilter(value as UrlQueryFilter); showQueryPage(0); } }}
                  options={URL_QUERY_FILTERS.map((value) => ({ value, label: filterLabels[value] }))} />
              </div>}
              {result.query.exceedsLimit ? <ErrorNotice message={t.urlQuerySegmentLimit.replace("{limit}", String(querySegmentLimit))} />
                : params.length === 0 && <p className="inline-note">{t.urlEmptyQuery}</p>}
              {params.length > 0 && !matches.length && <div className="empty-state">{t.no_matching_entries}</div>}
              {matches.length > 0 && <PagedResults t={t} label={t.query_parameters} page={currentPage} pageSize={queryPageSize}
                total={matches.length} scope={matches} onPageChange={showQueryPage}>
                <ResponsiveDataTable
                  label={t.query_parameters}
                  headings={["#", t.name, t.httpHeaderValue, t.urlQueryDetails]}
                  pagination={{ first: pageStart, total: matches.length }}
                  scrollClassName="url-query-table"
                  scrollRef={queryTableRef}
                  rows={matches.slice(pageStart, pageStart + queryPageSize).map((row, index) => ({
                    key: row.position,
                    selected: row.position === selectedPosition,
                    cells: [row.position, <>{row.kind === "separator" ? <span className="url-query-empty">{t.urlEmptySegment}</span>
                      : parameterText(row[encoding].name, true)}{row.occurrences > 1 && <small className="url-query-marker">
                        {t.urlQueryOccurrences.replace("{count}", String(row.occurrences))}</small>}</>,
                      <>{row.kind === "separator" ? "–" : parameterText(row[encoding].value, true)}
                        {row.problems.length > 0 && <small className="url-query-marker">{t.urlFilterEncoding}</small>}</>,
                      <AButton variant="text" data-url-parameter={row.position} disabled={busy} aria-haspopup="dialog"
                        aria-label={t.urlInspectParameter.replace("{index}", String(row.position))}
                        aria-expanded={row.position === selectedPosition} aria-controls={row.position === selectedPosition ? detailsId : undefined}
                        aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, pageStart + index)}
                        onClick={event => openParameter(row.position, event.currentTarget)}>{t.urlQueryDetails}</AButton>],
                  }))}
                />
              </PagedResults>}
            </div>
          )}

          <div className="tool-panel wide-panel url-output-panel">
            <PanelTitle title={t.representations} />
            <div className="url-output-list">
              {outputs.map(([label, value]) => (
                <div className="url-output-row" key={label}>
                  <div><strong>{label}</strong><code>{visibleQueryText(value)}</code></div>
                  <AButton variant="text" disabled={parsing} onClick={() => void copyText(value)}>{t.copy}</AButton>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
      <Modal centered destroyOnHidden width={720} open={active && Boolean(selected)} className="url-parameter-modal structured-value-modal"
        title={selected ? t.urlInspectParameter.replace("{index}", String(selected.position)) : undefined}
        onCancel={() => selectPosition(null)} focusTriggerAfterClose={false}
        afterClose={restoreQueryFocus}
        footer={<AButton variant="filled" disabled={busy || !selected} onClick={() => {
          locateAfterClose.current = selected ?? null;
          selectPosition(null);
        }}>{t.urlLocateInQuery}</AButton>}>
        {selected && <div id={detailsId} className="url-parameter-detail">
          {matches.length > 1 && <div className="button-row url-parameter-navigation" role="group" aria-label={t.query_parameters}>
            <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.urlPreviousSegment} title={t.urlPreviousSegment}
              aria-disabled={busy || selectedIndex === 0} onClick={() => moveInspection(-1)} />
            <span role="status">{selectedIndex + 1} / {matches.length}</span>
            <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.urlNextSegment} title={t.urlNextSegment}
              aria-disabled={busy || selectedIndex + 1 >= matches.length} onClick={() => moveInspection(1)} />
          </div>}
          {selected.kind !== "pair" && <p className="inline-note">{selected.kind === "separator" ? t.urlEmptySegment : t.urlMissingValue}</p>}
          {selected.problems.length > 0 && <p className="inline-note">{selected.problems.map((problem) =>
            problem === "malformed-percent" ? t.urlBadPercent : t.urlBadUtf8).join(" · ")}</p>}
          <div className="button-row url-query-copy">
            <AButton variant="outlined" disabled={busy || !selected.segment}
              onClick={() => void copyText(selected.segment)}>{t.urlCopyEncodedSegment}</AButton>
            <AButton variant="text" disabled={busy || !selected[encoding].name}
              onClick={() => void copyText(selected[encoding].name)}>{t.urlCopyQueryName}</AButton>
            <AButton variant="text" disabled={busy || !selected[encoding].value}
              onClick={() => void copyText(selected[encoding].value ?? "")}>{t.urlCopyQueryValue}</AButton>
          </div>
          <dl className="url-parameter-encodings">
            {URL_QUERY_ENCODINGS.map((mode) => <div key={mode}>
              <dt>{encodingLabels[mode]}</dt>
              <dd><span>{t.name}</span>{parameterText(selected[mode].name)}</dd>
              <dd><span>{t.httpHeaderValue}</span>{parameterText(selected[mode].value)}</dd>
            </div>)}
          </dl>
        </div>}
      </Modal>
    </div>
  );
}
