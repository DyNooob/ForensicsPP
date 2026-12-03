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
import { AButton, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import { copyText } from "../../utils/clipboard";
import { downloadJsonFile, downloadTextFile } from "../../utils/files";
import { stringsToCsv } from "./analyzer";
import type { BinaryStringsCoverage, BinaryStringsData } from "./binaryStrings";

type View = "strings" | "iocs" | "timeline";
const PAGE_SIZE = 50;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

export function BinaryStringsResults({ data, coverage, sourceName, sourceBytes, savedScope, t, onSelect }: {
  data: BinaryStringsData;
  coverage?: BinaryStringsCoverage;
  sourceName: string;
  sourceBytes: number;
  savedScope: string;
  t: Translation;
  onSelect?: (offset: number) => void;
}) {
  const [view, setView] = React.useState<View>("strings");
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const needle = query.trim().toLowerCase();
  const matches = (values: Array<string | number>) => !needle || values.some(value => String(value).toLowerCase().includes(needle));
  const items = needle && view === "strings"
    ? data.items.filter(item => matches([item.value, item.detectedType, item.encoding, item.offset, hex(item.offset)])) : data.items;
  const iocs = needle && view === "iocs"
    ? data.iocs.filter(item => matches([item.normalized, item.type, item.context, ...(item.sourceStrings ?? []).map(sighting => hex(sighting.offset))])) : data.iocs;
  const timeline = needle && view === "timeline"
    ? data.timeline.filter(item => {
      const offset = item.byteOffset ?? item.sourceString?.offset;
      return matches([item.iso, item.raw, item.format, item.context, offset === undefined ? "" : hex(offset)]);
    }) : data.timeline;
  const count = view === "strings" ? items.length : view === "iocs" ? iocs.length : timeline.length;
  const first = page * PAGE_SIZE;
  const pageSlice = <T,>(values: T[]) => values.slice(first, first + PAGE_SIZE);
  const changeView = (next: View) => {
    setView(next);
    setQuery("");
    setPage(0);
  };
  const jump = (offset: number | undefined) => offset === undefined ? "—" : !onSelect ? hex(offset) : (
    <AButton variant="text" aria-label={`${t.hex_viewer} · ${hex(offset)}`} onClick={() => onSelect(offset)}>{hex(offset)}</AButton>
  );

  const renderTable = () => {
    if (!count) return <div className="empty-state">{t.no_matching_entries}</div>;
    if (view === "iocs") {
      return <ResponsiveDataTable headings={[t.componentType, t.httpHeaderValue, t.binary_source_string_offset, t.iocCount, t.regexContext]}
        rows={pageSlice(iocs).map(item => {
          const [firstSource, ...otherSources] = item.sourceStrings ?? [];
          return {
            key: item.id,
            cells: [
              item.type, item.normalized,
              <>{jump(firstSource?.offset)}{otherSources.length > 0 && <small> +{otherSources.length}</small>}</>,
              item.count, item.context
            ]
          };
        })} />;
    }
    if (view === "timeline") {
      return <ResponsiveDataTable headings={[t.stringOffset, t.binary_timestamp_utc, t.httpHeaderValue, t.regexContext]}
        rows={pageSlice(timeline).map(item => ({
          key: item.id, cells: [jump(item.byteOffset ?? item.sourceString?.offset), item.iso, item.raw, item.context]
        }))} />;
    }
    return <ResponsiveDataTable headings={[t.stringOffset, t.stringEncoding, t.componentType, t.httpHeaderValue, t.commandGroupActions]}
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
        <input className="text-input" aria-label={t.filter_type_value} placeholder={t.filter_type_value}
          value={query} onChange={event => { setQuery(event.currentTarget.value); setPage(0); }} />
        {view === "strings" && <AButton variant="outlined" disabled={!items.length}
          onClick={() => downloadTextFile("binary-strings.csv", stringsToCsv(items), "text/csv;charset=utf-8")}>{t.exportStringsCsv}</AButton>}
        <AButton variant="outlined" onClick={() => downloadJsonFile("binary-strings.json", {
          source: { name: sourceName, size: sourceBytes }, scope: resultsScope, coverage, ...data
        })}>{t.binary_strings_export_all}</AButton>
      </div>
    </div>
    {renderTable()}
    {count > PAGE_SIZE && <div className="button-row compact-buttons binary-strings-pagination">
      <AButton variant="outlined" disabled={page === 0} onClick={() => setPage(page - 1)}>{t.previous}</AButton>
      <span role="status">{first + 1}–{Math.min(count, first + PAGE_SIZE)} / {count}</span>
      <AButton variant="outlined" disabled={first + PAGE_SIZE >= count} onClick={() => setPage(page + 1)}>{t.next}</AButton>
    </div>}
  </div>;
}
