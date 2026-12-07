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

import { bytesToHex } from "@noble/hashes/utils.js";
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import React from "react";
import { Modal } from "antd";
import { BytePageNavigation } from "../../components/BytePreview";
import { ResultPositionJump } from "../../components/PageJump";
import { AButton, ATextField } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { SqliteDataSet } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadBlob, formatBytes } from "../../utils/files";
import { ByteRangePreview } from "../file/ByteRangePreview";
import { displaySqliteCell, sqliteCellClipboardText, sqliteColumnLabels, sqliteRowJsonPayload, sqliteValueExportExtension, sqliteValueKind } from "./analyzer";

const FIELD_PREVIEW_LIMIT = 8192;
const FIELDS_PER_PAGE = 32;
const BLOB_PREVIEW_BYTES = 64;

function textBoundary(value: string, offset: number) {
  const previous = value.charCodeAt(offset - 1);
  const next = value.charCodeAt(offset);
  return previous >= 0xd800 && previous <= 0xdbff && next >= 0xdc00 && next <= 0xdfff ? offset - 1 : offset;
}

function SqliteFullText({ name, value, t }: { name: string; value: string; t: Translation }) {
  const [page, setPage] = React.useState(0);
  const preview = React.useRef<HTMLPreElement>(null);
  const escapeText = React.useMemo(() => value.includes("\0"), [value]);
  const pages = Math.ceil(value.length / FIELD_PREVIEW_LIMIT);
  const start = page * FIELD_PREVIEW_LIMIT;
  const first = textBoundary(value, start);
  const last = textBoundary(value, Math.min(start + FIELD_PREVIEW_LIMIT, value.length));
  const chunk = value.slice(first, last);
  React.useLayoutEffect(() => { preview.current?.scrollTo(0, 0); }, [page]);

  return <>
    <div className="sqlite-full-field-pagination">
      <span role="status">{t.sqliteFieldSegment.replace("{start}", (first + 1).toLocaleString())
        .replace("{end}", last.toLocaleString()).replace("{total}", value.length.toLocaleString())}</span>
      <BytePageNavigation t={t} page={page} count={pages} scope={value} onChange={setPage} label={name} />
      <AButton size="small" variant="text" onClick={() => void copyText(chunk)}>{t.byteRangeCopyText}</AButton>
    </div>
    <pre ref={preview} tabIndex={0} role="region" className="structured-full-value"
      aria-label={name}>{escapeText ? JSON.stringify(chunk) : chunk}</pre>
  </>;
}

function fieldFileStem(row: number, index: number, name: string) {
  const label = name.replace(/[^\w.-]+/g, "_").slice(0, 80) || "field";
  return `sqlite-row-${row}-${index + 1}-${label}`;
}

function downloadField(name: string, bytes: Uint8Array) {
  const extension = sqliteValueExportExtension(bytes);
  const binary = new Blob([new Uint8Array(bytes)], { type: "application/octet-stream" });
  downloadBlob(`${name}.${extension}`, binary);
}

type InspectionPage = { source: SqliteDataSet; offset: number };
export type SqliteRecordLocation = { offset: number; index: number; fieldIndex?: number };

export type SqliteRowSelection = SqliteRecordLocation & {
  source: SqliteDataSet;
  browse?: { pageSize: number; readPage: (offset: number) => SqliteDataSet };
  reveal: (location: SqliteRecordLocation, page: SqliteDataSet) => void;
};

type InspectionCursor = InspectionPage & {
  selection: SqliteRowSelection;
  index: number;
  adjacent?: InspectionPage;
  end?: number;
  readFailed?: boolean;
};

export function SqliteRowInspector({ t, selection, navigationLabel, onClose, onAfterClose }: {
  t: Translation;
  selection: SqliteRowSelection | null;
  navigationLabel: string;
  onClose: () => void;
  onAfterClose: (reveal?: () => void) => void;
}) {
  const [search, setSearch] = React.useState("");
  const [requestedFieldPage, setRequestedFieldPage] = React.useState<number | null>(null);
  const [fieldView, setFieldView] = React.useState<{ selection: SqliteRowSelection | null; index: number | null } | null>(null);
  const [cursor, setCursor] = React.useState<InspectionCursor | null>(null);
  const fullFieldId = React.useId();
  const focusedField = React.useRef<HTMLElement>(null);
  const fieldList = React.useRef<HTMLDListElement>(null);
  const revealAfterClose = React.useRef<(() => void) | undefined>(undefined);
  const openField = fieldView?.selection === selection ? fieldView.index : selection?.fieldIndex;
  const current = cursor?.selection === selection ? cursor : null;
  const view = current ?? selection;
  const source = view?.source;
  const count = source?.values.length ?? 0;
  const index = view?.index ?? 0;
  const offset = view?.offset ?? 0;
  const position = offset + index + 1;
  const row = source?.values[index];
  const title = row ? `${t.sqliteInspectRow} · ${t.row} ${position.toLocaleString()}` : t.sqliteInspectRow;
  const columns = source?.columns;
  const needle = search.trim().toLowerCase();
  const fields = React.useMemo(() => {
    const labels = columns ? sqliteColumnLabels(columns, t.column) : [];
    const entries = labels.map((label, index) => ({ label, index }));
    return needle ? entries.filter(({ label }) => label.toLowerCase().includes(needle)) : entries;
  }, [columns, t.column, needle]);
  const fieldPageCount = Math.ceil(fields.length / FIELDS_PER_PAGE);
  const initialFieldPage = needle ? 0 : Math.floor((selection?.fieldIndex ?? 0) / FIELDS_PER_PAGE);
  const fieldPage = Math.max(0, Math.min(requestedFieldPage ?? initialFieldPage, fieldPageCount - 1));
  const fieldStart = fieldPage * FIELDS_PER_PAGE;
  const visibleFields = fields.slice(fieldStart, fieldStart + FIELDS_PER_PAGE);
  const changeFieldPage = (page: number) => {
    if (page >= 0 && page < fieldPageCount) setRequestedFieldPage(page);
  };
  React.useLayoutEffect(() => {
    if (fieldList.current) fieldList.current.scrollTop = 0;
  }, [fieldPage, needle, selection]);
  const browse = selection?.browse;
  const end = current?.end ?? source?.totalRows;
  const first = index === 0 && (!browse || offset === 0);
  const hasNextPage = Boolean(browse && (end == null ? count === browse.pageSize : offset + count < end));
  const last = index + 1 >= count && !hasNextPage;
  const move = (step: -1 | 1) => {
    if (!selection || !source || (step === -1 ? first : last)) return;
    const next = index + step;
    const state: InspectionCursor = { ...current, selection, source, offset, index, readFailed: false };
    if (next >= 0 && next < count) {
      setCursor({ ...state, index: next });
      return;
    }
    if (!browse) return;

    const pageOffset = offset + step * browse.pageSize;
    try {
      const page = pageOffset === selection.offset ? selection.source
        : current?.adjacent?.offset === pageOffset ? current.adjacent.source : browse.readPage(pageOffset);
      const pageIndex = next + offset - pageOffset;
      if (!page.values[pageIndex]) {
        setCursor(step === 1 && end == null && page.values.length === 0
          ? { ...state, end: pageOffset } : { ...state, readFailed: true });
        return;
      }
      setCursor({ ...state, source: page, offset: pageOffset, index: pageIndex, adjacent: { source, offset } });
    } catch {
      setCursor({ ...state, readFailed: true });
    }
  };

  return (
    <Modal className="structured-value-modal sqlite-row-inspector" open={Boolean(row)} centered width={720}
      title={<span aria-live="polite">{title}</span>} onCancel={onClose} destroyOnHidden
      focusTriggerAfterClose={false} afterClose={() => {
        const reveal = revealAfterClose.current;
        revealAfterClose.current = undefined;
        setSearch("");
        setRequestedFieldPage(null);
        setFieldView(null);
        setCursor(null);
        onAfterClose(reveal);
      }}
      afterOpenChange={opened => {
        if (!opened) return;
        focusedField.current?.focus({ preventScroll: true });
        focusedField.current?.scrollIntoView({ block: "start", inline: "nearest" });
      }}
      footer={<div className="sqlite-inspector-footer">
        {(!first || !last) && <div className="sqlite-inspector-navigation" role="group" aria-label={navigationLabel}>
          <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.sqlitePreviousRecord}
            title={t.sqlitePreviousRecord} aria-disabled={first} onClick={() => move(-1)} />
          <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.sqliteNextRecord}
            title={t.sqliteNextRecord} aria-disabled={last} onClick={() => move(1)} />
        </div>}
        <AButton variant="outlined" onClick={() => {
          if (source && row) void copyText(JSON.stringify(sqliteRowJsonPayload(source.columns, row), null, 2));
        }}>{t.copy_row_json}</AButton>
      </div>}>
      <div className="sqlite-inspector-search">
        <div className="sqlite-inspector-tools">
          <ATextField type="search" clearable value={search} aria-label={t.sqliteFindField} placeholder={t.sqliteFindField}
            onChange={(event) => {
              setSearch(event.currentTarget.value);
              setRequestedFieldPage(null);
            }} />
          {row && source && selection && <AButton variant="text" size="small" onClick={() => {
            revealAfterClose.current = () => selection.reveal({ offset, index, fieldIndex: openField ?? selection.fieldIndex }, source);
            onClose();
          }}>{t.sqliteLocateRecord}</AButton>}
        </div>
        {fieldPageCount > 1 && <nav className="sqlite-field-pages" aria-label={t.sqliteFieldPages}>
          <span role="status" className="sqlite-field-page-range">
            {(fieldStart + 1).toLocaleString()}–{(fieldStart + visibleFields.length).toLocaleString()} / {fields.length.toLocaleString()}
          </span>
          <div className="sqlite-inspector-navigation">
            <AButton size="small" variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.previous_page}
              title={t.previous_page} aria-disabled={fieldPage === 0} onClick={() => changeFieldPage(fieldPage - 1)} />
            <AButton size="small" variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.next_page}
              title={t.next_page} aria-disabled={fieldPage + 1 === fieldPageCount} onClick={() => changeFieldPage(fieldPage + 1)} />
          </div>
          <ResultPositionJump className="result-page-jump" position={fieldPage} count={fieldPageCount} scope={fields}
            label={t.sqliteFieldPageNumber} action={t.sqliteJumpFieldPage} range={t.result_page_range} onJump={changeFieldPage} />
        </nav>}
        {current?.readFailed && <p className="analysis-text-warn" role="alert">{t.sqliteRecordPageReadFailed}</p>}
      </div>
      {fields.length ? (
        <dl className="sqlite-inspected-fields" ref={fieldList}>
          {visibleFields.map(({ index, label }) => {
            const value = row?.[index] ?? null;
            const bytes = value instanceof Uint8Array ? value : null;
            const kind = typeof value === "number" ? t.sqliteNumericValue : sqliteValueKind(value);
            const truncated = typeof value === "string" && value.length > FIELD_PREVIEW_LIMIT;
            const fullValue = truncated ? value : bytes?.length ? bytes : null;
            const expanded = openField === index && fullValue !== null;
            const filename = bytes ? fieldFileStem(position, index, source?.columns[index] ?? label) : "";
            const text = bytes
              ? bytesToHex(bytes.subarray(0, BLOB_PREVIEW_BYTES)) + (bytes.length > BLOB_PREVIEW_BYTES ? "…" : "")
              : displaySqliteCell(value, FIELD_PREVIEW_LIMIT);
            return (
              <div key={index} className={expanded ? "sqlite-inspected-field--expanded" : undefined}>
                <dt ref={selection?.fieldIndex === index ? focusedField : undefined} tabIndex={selection?.fieldIndex === index ? -1 : undefined}>{label}</dt>
                <dd>
                  <div className="sqlite-inspected-field-actions">
                    <span className="sqlite-value-kind" data-value-kind={kind}>{kind}{bytes && ` · ${formatBytes(bytes.length)}`}</span>
                    {fullValue !== null && <AButton size="small" variant="text" aria-expanded={expanded} aria-controls={expanded ? fullFieldId : undefined}
                      onClick={() => setFieldView({ selection, index: expanded ? null : index })}>{expanded ? t.sqliteCollapseField : t.sqliteReadFullField}</AButton>}
                    {value !== null && value !== "" && (!bytes || bytes.length > 0) &&
                      <AButton size="small" variant="text" onClick={() => void copyText(sqliteCellClipboardText(value))}>
                        {bytes ? t.sqliteCopyFullHex : truncated ? t.sqliteCopyFullField : t.copy}
                      </AButton>}
                    {bytes && <AButton size="small" variant="text" onClick={() => downloadField(filename, bytes)}>{t.download}</AButton>}
                  </div>
                  {expanded ? <div key={`${position}:${index}`} id={fullFieldId} className="sqlite-full-field">
                    {typeof fullValue === "string" ? <SqliteFullText name={label} value={fullValue} t={t} />
                      : <ByteRangePreview bytes={fullValue} name={filename} label={label} findLabel={t.sqliteFindInBlob}
                          offsetLabel={t.sqliteBlobOffset} initialMode="hex" active={Boolean(row)} t={t} />}
                  </div> : text && <pre>{text}</pre>}
                </dd>
              </div>
            );
          })}
        </dl>
      ) : <div className="empty-state">{t.no_matching_entries}</div>}
    </Modal>
  );
}
