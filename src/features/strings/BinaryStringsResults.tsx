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
import { PagedResults } from "../../components/PageJump";
import { AButton, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import { copyText } from "../../utils/clipboard";
import { downloadJsonFile, downloadTextFile } from "../../utils/files";
import { stringsToCsv } from "./analyzer";
import type { BinaryStringsCoverage, BinaryStringsData } from "./binaryStrings";

type View = "strings" | "iocs" | "timeline";
type Review = { query: string; page: number };
const PAGE_SIZE = 50;
const INITIAL_REVIEW: Review = { query: "", page: 0 };
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

function SourceOffsets({ sources, jump, t }: {
  sources: NonNullable<BinaryStringsData["iocs"][number]["sourceStrings"]>;
  jump: (offset: number | undefined) => React.ReactNode;
  t: Translation;
}) {
  const [open, setOpen] = React.useState(false);
  if (sources.length < 2) return jump(sources[0]?.offset);
  return <details className="binary-string-sources" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t.binary_strings_source_count.replace("{count}", sources.length.toLocaleString())}</summary>
    {open && <ul className="binary-string-source-list">{sources.map(source => (
      <li key={source.stringId}>{jump(source.offset)} <small>{source.encoding}</small></li>
    ))}</ul>}
  </details>;
}

export function BinaryStringsResults({ data, coverage, sourceName, sourceBytes, savedScope, t, onSelect }: {
  data: BinaryStringsData;
  coverage?: BinaryStringsCoverage;
  sourceName: string;
  sourceBytes: number;
  savedScope: string;
  t: Translation;
  onSelect?: (offset: number, trigger: HTMLElement) => void;
}) {
  const [review, setReview] = React.useState<{ data: BinaryStringsData; view: View; views: Partial<Record<View, Review>> }>();
  const views = review?.data === data ? review.views : undefined;
  const view = review?.data === data ? review.view : "strings";
  const { query, page } = views?.[view] ?? INITIAL_REVIEW;
  const changeView = (view: View) => setReview({ data, view, views: views ?? {} });
  const updateReview = (next: Review) => setReview({ data, view, views: { ...views, [view]: next } });
  const needle = query.trim().toLowerCase();
  const { items, iocs, timeline } = React.useMemo(() => {
    const matches = (values: Array<string | number>) => values.some(value => String(value).toLowerCase().includes(needle));
    return {
      items: needle && view === "strings"
        ? data.items.filter(item => matches([item.value, item.detectedType, item.encoding, item.offset, hex(item.offset)])) : data.items,
      iocs: needle && view === "iocs"
        ? data.iocs.filter(item => matches([item.normalized, item.type, item.context]) || item.sourceStrings?.some(source => matches([hex(source.offset), source.offset]))) : data.iocs,
      timeline: needle && view === "timeline" ? data.timeline.filter(item => {
        const offset = item.byteOffset ?? item.sourceString?.offset;
        return matches([item.iso, item.raw, item.format, item.context]) || (offset !== undefined && matches([hex(offset), offset]));
      }) : data.timeline,
    };
  }, [data, needle, view]);
  const entries = view === "strings" ? items : view === "iocs" ? iocs : timeline;
  const label = view === "strings" ? t.strings_2 : view === "iocs" ? "IOC" : t.timestamps;
  const count = entries.length;
  const first = page * PAGE_SIZE;
  const pageSlice = <T,>(values: T[]) => values.slice(first, first + PAGE_SIZE);
  const pagination = { first, total: count };
  const jump = (offset: number | undefined) => offset === undefined ? "—" : !onSelect ? hex(offset) : (
    <AButton variant="text" aria-label={`${t.hex_viewer} · ${hex(offset)}`} onClick={event => onSelect(offset, event.currentTarget)}>{hex(offset)}</AButton>
  );

  const renderTable = () => {
    if (!count) return <div className="empty-state">{t.no_matching_entries}</div>;
    if (view === "iocs") {
      return <ResponsiveDataTable label={label} pagination={pagination} headings={[t.componentType, t.httpHeaderValue, t.binary_source_string_offset, t.iocCount, t.regexContext]}
        rows={pageSlice(iocs).map(item => ({
          key: item.id,
          cells: [item.type, item.normalized, <SourceOffsets sources={item.sourceStrings ?? []} jump={jump} t={t} />, item.count, item.context],
        }))} />;
    }
    if (view === "timeline") {
      return <ResponsiveDataTable label={label} pagination={pagination} headings={[t.stringOffset, t.binary_timestamp_utc, t.httpHeaderValue, t.regexContext]}
        rows={pageSlice(timeline).map(item => ({
          key: item.id, cells: [jump(item.byteOffset ?? item.sourceString?.offset), item.iso, item.raw, item.context]
        }))} />;
    }
    return <ResponsiveDataTable label={label} pagination={pagination} headings={[t.stringOffset, t.stringEncoding, t.componentType, t.httpHeaderValue, t.commandGroupActions]}
      rows={pageSlice(items).map(item => ({
        key: item.id,
        cells: [
          jump(item.offset), item.encoding, item.detectedType,
          item.value.length > 240
            ? <details className="binary-string-preview">
              <summary>{item.value.slice(0, 180)}…</summary><pre className="mono-block">{item.value}</pre>
            </details>
            : <code className="binary-string-value">{item.value}</code>,
          <AButton variant="text" onClick={() => void copyText(item.value)}>{t.copy}</AButton>
        ]
      }))} />;
  };
  const resultsScope = coverage ? (coverage.bytesScanned === sourceBytes ? "full-file" : "partial-file") : savedScope;
  const summary: Array<[string, string]> = coverage ? [
    [t.scope, `${coverage.bytesScanned.toLocaleString()} / ${sourceBytes.toLocaleString()} B`],
    [t.strings_2, `${coverage.stringsRetained} / ${coverage.stringsFound}`],
    [t.binary_strings_inspected, `${coverage.evidenceStringsInspected} / ${coverage.stringsRetained}`],
    ["IOC", `${data.iocs.length}${coverage.iocsFound > data.iocs.length ? ` / ${coverage.iocsFound}` : ""}`],
    [t.timestamps, `${data.timeline.length}${coverage.timelineTruncated ? "+" : ""}`]
  ] : [[t.scope, savedScope], [t.strings_2, String(data.items.length)], ["IOC", String(data.iocs.length)], [t.timestamps, String(data.timeline.length)]];

  return <div className="binary-strings-results">
    <InfoTable rows={summary} />
    {coverage && coverage.stringsRetained < coverage.stringsFound && (
      <p className="tool-storage-note">{t.binary_strings_result_limit}</p>
    )}
    {coverage && coverage.evidenceStringsInspected < coverage.stringsRetained && (
      <p className="tool-storage-note">{t.binary_strings_evidence_limit}</p>
    )}
    {coverage && (coverage.iocsFound > data.iocs.length || coverage.timelineTruncated) && (
      <p className="tool-storage-note">{t.binary_evidence_results_limit}</p>
    )}
    <div className="binary-strings-toolbar">
      <ASegmentedGroup value={view} selects="single" aria-label={t.strings_ioc_timeline}>
        <ASegmentedButton value="strings" onClick={() => changeView("strings")}>{t.strings_2}</ASegmentedButton>
        <ASegmentedButton value="iocs" onClick={() => changeView("iocs")}>IOC</ASegmentedButton>
        <ASegmentedButton value="timeline" onClick={() => changeView("timeline")}>{t.timestamps}</ASegmentedButton>
      </ASegmentedGroup>
      <div className="button-row compact-buttons">
        <input type="search" className="text-input" aria-label={t.filter_type_value} placeholder={t.filter_type_value}
          value={query} onChange={event => updateReview({ query: event.currentTarget.value, page: 0 })} />
        {view === "strings" && <AButton variant="outlined" disabled={!items.length}
          onClick={() => downloadTextFile("binary-strings.csv", stringsToCsv(items), "text/csv;charset=utf-8")}>{t.exportStringsCsv}</AButton>}
        <AButton variant="outlined" onClick={() => downloadJsonFile("binary-strings.json", {
          source: { name: sourceName, size: sourceBytes }, scope: resultsScope, coverage, ...data
        })}>{t.binary_strings_export_all}</AButton>
      </div>
    </div>
    <PagedResults key={view} t={t} label={label} page={page} total={count} pageSize={PAGE_SIZE}
      scope={entries} onPageChange={page => updateReview({ query, page })}>{renderTable()}</PagedResults>
  </div>;
}
