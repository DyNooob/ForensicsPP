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
import { Modal } from "antd";
import { AButton, ResponsiveDataTable, ToolPanelHeader } from "../../components/ui";
import type { Translation } from "../../i18n";
import { copyText } from "../../utils/clipboard";
import { downloadBlob, downloadJsonFile } from "../../utils/files";
import { HttpPagination } from "./PayloadPanel";

const PAGE_SIZE = 100;
const CELL_PREVIEW_LENGTH = 160;
type FieldColumn = { id: string; label: string };
type FieldSource = { text: string | null; file?: { offset: number; bytes: Uint8Array }; locate?: (returnToField: () => void) => void };

export function HttpFieldsTable({ className, columns, rows, label, fileName, copyHeaderLines, sourceAt, t }: {
  className: string;
  columns: readonly FieldColumn[];
  rows: readonly string[][];
  label: string;
  fileName: string;
  copyHeaderLines?: boolean;
  sourceAt?: (index: number) => FieldSource;
  t: Translation;
}) {
  const [query, setQuery] = React.useState("");
  const deferredQuery = React.useDeferredValue(query);
  const updating = query !== deferredQuery;
  const [selectedPage, setPage] = React.useState(1);
  const [detail, setDetail] = React.useState<{ title: string; value: string; source?: FieldSource } | null>(null);
  const [showOriginal, setShowOriginal] = React.useState(false);
  const panel = React.useRef<HTMLElement>(null);
  const trigger = React.useRef<HTMLElement | null>(null);
  const afterLocate = React.useRef<(() => void) | undefined>(undefined);
  const matching = React.useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase();
    return rows.map((values, index) => ({ values, index }))
      .filter(({ values }) => !needle || values.some(value => value.toLowerCase().includes(needle)));
  }, [rows, deferredQuery]);
  const pageCount = Math.max(1, Math.ceil(matching.length / PAGE_SIZE));
  const nameColumn = columns.findIndex(column => column.id === "name");
  const page = Math.min(selectedPage, pageCount);
  const offset = (page - 1) * PAGE_SIZE;
  const exportRows = () => downloadJsonFile(fileName, {
    filter: deferredQuery.trim(),
    fields: matching.map(({ values }) => Object.fromEntries(columns.map(({ id }, index) => [id, values[index]]))),
  });
  const openValue = (value: string, title: string, origin: HTMLElement, index: number) => {
    trigger.current = origin;
    setShowOriginal(false);
    setDetail({ title, value, source: sourceAt?.(index) });
  };
  const source = detail?.source;
  const file = source?.file;
  const displayedValue = showOriginal ? source?.text : detail?.value;

  return <section ref={panel} className={`tool-panel http-field-panel ${className}`}>
    <ToolPanelHeader title={label} actions={<>
      {copyHeaderLines && <AButton variant="text" disabled={updating || !matching.length}
        onClick={() => void copyText(matching.map(({ values: [name, value] }) => name + ": " + value).join("\n"))}>
        {query.trim() ? t.httpCopyMatching : t.copy}
      </AButton>}
      <AButton variant="outlined" disabled={updating || !matching.length} onClick={exportRows}>{t.exportJson}</AButton>
    </>} />
    {rows.length > 0 && <div className="http-field-filter">
      <input className="text-input" type="search" value={query} placeholder={t.httpSearchFields}
        aria-label={t.httpSearchInPanel.replace("{panel}", label)}
        onChange={event => { setQuery(event.currentTarget.value); setPage(1); }} />
      <span role="status">{t.httpFieldMatches.replace("{shown}", matching.length.toLocaleString()).replace("{total}", rows.length.toLocaleString())}</span>
    </div>}
    <div className="http-field-results" aria-busy={updating}>
      {matching.length ? <>
        {pageCount > 1 && <div className="http-pagination">
          <span className="tool-storage-note" role="status">
            {(offset + 1).toLocaleString()}–{Math.min(offset + PAGE_SIZE, matching.length).toLocaleString()} / {matching.length.toLocaleString()}
          </span>
          <HttpPagination label={label} page={page} count={pageCount} onChange={setPage} t={t} />
        </div>}
        <ResponsiveDataTable className="http-field-table" label={label} pagination={{ first: offset, total: matching.length }}
          headings={columns.map(column => column.label)}
          rows={matching.slice(offset, offset + PAGE_SIZE).map(({ values, index }) => ({
            key: index,
            cells: values.map((value, columnIndex) => {
              const column = columns[columnIndex];
              const long = value.length > CELL_PREVIEW_LENGTH;
              const preview = long ? value.slice(0, CELL_PREVIEW_LENGTH) + "…" : value;
              const display = preview || <span className="http-empty-field">{t.httpEmptyFieldValue}</span>;
              if (column.id !== "value" && !(column.id === "attributes" && value) && !long) return display;
              const name = values[nameColumn]?.slice(0, CELL_PREVIEW_LENGTH);
              const title = [t.httpInspectField.replace("{field}", column.label), name, `#${index + 1}`].filter(Boolean).join(" · ");
              return <button type="button" className="http-field-value" aria-label={title} aria-haspopup="dialog"
                disabled={updating} onClick={event => openValue(value, title, event.currentTarget, index)}>
                {long ? <span className="structured-row-preview">{preview}</span> : display}
              </button>;
            }),
          }))} />
      </> : <p className="inline-note">{rows.length ? t.no_matching_entries : t.httpNoFields}</p>}
    </div>
    <Modal centered destroyOnHidden open={detail !== null} title={detail?.title} className="structured-value-modal http-field-modal"
      onCancel={() => setDetail(null)} focusTriggerAfterClose={false}
      afterClose={() => {
        if (afterLocate.current) afterLocate.current();
        else if (trigger.current?.isConnected) {
          trigger.current.scrollIntoView({ block: "nearest" });
          trigger.current.focus({ preventScroll: true });
        }
        else panel.current?.querySelector<HTMLInputElement>(".http-field-filter input")?.focus();
        afterLocate.current = undefined;
        trigger.current = null;
      }}
      footer={<div className="button-row http-field-detail-actions">
        {detail && source?.locate && <AButton variant="text" onClick={() => {
          const origin = trigger.current;
          afterLocate.current = () => source.locate?.(() => {
            if (origin?.isConnected) origin.scrollIntoView({ block: "center" });
            trigger.current = origin;
            setShowOriginal(showOriginal);
            setDetail(detail);
          });
          setDetail(null);
        }}>{t.httpLocateField}</AButton>}
        {showOriginal && file && <AButton variant="outlined" onClick={() =>
          downloadBlob("http-field.bin", new Blob([file.bytes.slice()], { type: "application/octet-stream" }))}>{t.httpDownloadFieldBytes}</AButton>}
        <AButton variant="filled" disabled={!displayedValue} onClick={() => void copyText(displayedValue ?? "")}>{t.copy}</AButton>
      </div>}>
      {source && <div className="button-row http-field-detail-views" role="group" aria-label={t.httpPreviewFormat}>
        <AButton variant={showOriginal ? "outlined" : "filled"} aria-pressed={!showOriginal} onClick={() => setShowOriginal(false)}>
          {t.httpHeaderValue}
        </AButton>
        <AButton variant={showOriginal ? "filled" : "outlined"} aria-pressed={showOriginal} onClick={() => setShowOriginal(true)}>
          {t.httpOriginalField}
        </AButton>
      </div>}
      {showOriginal && file && <p className="tool-storage-note">
        {t.httpFieldByteLocation.replace("{offset}", `0x${file.offset.toString(16).toUpperCase()}`)
          .replace("{length}", file.bytes.length.toLocaleString())}
      </p>}
      {displayedValue === null ? <p className="tool-storage-note">{t.httpBinaryField}</p>
        : <pre className="structured-full-value" tabIndex={0}>{displayedValue || (detail ? t.httpEmptyFieldValue : "")}</pre>}
    </Modal>
  </section>;
}
