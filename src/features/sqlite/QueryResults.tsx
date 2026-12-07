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

import { useId, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type RefObject } from "react";
import { FileSearchOutlined } from "@ant-design/icons";
import { Alert } from "antd";
import { PageJump, ResultPositionJump } from "../../components/PageJump";
import { AButton, ASelect, PanelTitle } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { SqliteDataSet, SqliteValue } from "../../models";
import { displaySqliteCell, sqliteColumnLabels } from "./analyzer";
import { SqliteColumnPicker, type SqliteColumnView } from "./ColumnPicker";
import { currentSqliteColumn, focusSqliteCells, focusSqliteColumn, focusSqliteRecord, handleSqliteCellKey, rememberSqliteCell, useSqliteCellEntry } from "./cellNavigation";
import type { SqliteRowSelection } from "./RowInspector";

const PAGE_SIZE = 100;

type Props = {
  data: SqliteDataSet;
  t: Translation;
  widths: number[];
  previewLimit: number;
  onInspect: (index: number, trigger: HTMLElement, fieldIndex: number | undefined,
    reveal: SqliteRowSelection["reveal"]) => void;
  onCopyCsv: () => void;
  onExportCsv: () => void;
  onExportJson: () => void;
};

export function SqliteColumnJump({ t, columns, visible, scroller }: {
  t: Translation;
  columns: string[];
  visible: readonly number[];
  scroller: RefObject<HTMLDivElement | null>;
}) {
  const options = useMemo(() => {
    const labels = sqliteColumnLabels(columns, t.column);
    return visible.map(index => ({ value: index, label: labels[index] }));
  }, [columns, t.column, visible]);
  if (visible.length < 2) return null;
  return <ASelect className="sqlite-jump-column" aria-label={t.sqliteJumpColumn} value={null} showSearch
    placeholder={t.sqliteJumpColumn} optionFilterProp="label" options={options} onChange={value => {
      const viewport = scroller.current;
      if (!viewport) return;
      const column = Number(value);
      requestAnimationFrame(() => {
        if (scroller.current !== viewport || !viewport.getClientRects().length || focusSqliteColumn(viewport, column)) return;
        // Empty results still have column headings that can be brought into view.
        const headers = viewport.querySelector("thead tr")?.children;
        const header = headers?.[visible.indexOf(column) + 1];
        if (header && headers?.[0]) viewport.scrollLeft += header.getBoundingClientRect().left - headers[0].getBoundingClientRect().right;
      });
    }} />;
}

export function SqliteCellShortcuts({ t, id, scroller, editable }: {
  t: Translation;
  id: string;
  scroller: RefObject<HTMLDivElement | null>;
  editable?: boolean;
}) {
  return <div className="sqlite-cell-shortcuts">
    <AButton variant="text" size="small" className="sqlite-focus-cells" onClick={() => focusSqliteCells(scroller.current)}>{t.sqliteFocusCells}</AButton>
    <span id={id} className={editable ? undefined : "sqlite-readonly-shortcuts"}>
      <span className="sqlite-keyboard-shortcuts">{t.sqliteCellNavigation}{editable && ` ${t.sqliteCellEditShortcut}`}</span>
      {!editable && <span className="sqlite-touch-shortcuts">{t.sqliteCellTap}</span>}
    </span>
  </div>;
}

export function SqliteRowJump({ t, count, scope, scroller, onJump }: {
  t: Translation;
  count: number | null;
  scope: unknown;
  scroller: RefObject<HTMLDivElement | null>;
  onJump: (index: number, fieldIndex?: number) => void;
}) {
  if (count === null || count < 2) return null;
  return <ResultPositionJump className="sqlite-row-jump" count={count} scope={scope} label={t.sqliteResultRowNumber}
    action={t.sqliteJumpRow} range={t.sqliteResultRowRange}
    onJump={index => onJump(index, currentSqliteColumn(scroller.current))} />;
}

export function SqliteRowLabel({ label, column, value, onInspect }: {
  label: string;
  column: number;
  value: SqliteValue;
  onInspect: (button: HTMLButtonElement) => void;
}) {
  const text = displaySqliteCell(value, 128);
  const description = `${label}: ${text}`;
  return <button type="button" className="sqlite-row-label" data-sqlite-label-column={column} aria-label={description} title={description}
    onClick={event => onInspect(event.currentTarget)}>{text}</button>;
}

export function SqliteQueryResults({ data, t, widths, previewLimit, onInspect, onCopyCsv, onExportCsv, onExportJson }: Props) {
  const [position, setPosition] = useState<{ data: SqliteDataSet; page: number } | null>(null);
  const [columnView, setColumnView] = useState<(SqliteColumnView & { columns: string[] }) | null>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const recordToReveal = useRef<{ data: SqliteDataSet; index: number; fieldIndex?: number } | null>(null);
  const shortcuts = useId();
  const page = position?.data === data ? position.page : 0;
  const pages = Math.ceil(data.values.length / PAGE_SIZE);
  const start = page * PAGE_SIZE;
  const end = Math.min(start + PAGE_SIZE, data.values.length);
  const allColumns = useMemo(() => data.columns.map((_, index) => index), [data.columns]);
  const labels = useMemo(() => sqliteColumnLabels(data.columns, t.column), [data.columns, t.column]);
  const currentView = columnView?.columns === data.columns ? columnView : null;
  const visibleIndices = currentView?.visible ?? allColumns;
  const rowLabel = currentView?.rowLabel ?? null;
  const rowLabelName = rowLabel === null ? undefined : labels[rowLabel];
  const fitted = visibleIndices.length < allColumns.length && visibleIndices.length <= 2;
  const width = 64 + visibleIndices.reduce((total, index) => total + widths[index], 0);
  useSqliteCellEntry(scroller, data, visibleIndices, page);
  const changePage = (page: number) => setPosition({ data, page });
  useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollLeft = 0;
  }, [data, visibleIndices]);
  useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [data, page]);
  useLayoutEffect(() => {
    const target = recordToReveal.current;
    recordToReveal.current = null;
    if (target?.data === data) focusSqliteRecord(scroller.current, target.index - start, target.fieldIndex);
  }, [data, position, start]);
  const revealRecord = (record: number, fieldIndex?: number) => {
    if (record < 0 || record >= data.values.length) return;
    recordToReveal.current = { data, index: record, fieldIndex };
    changePage(Math.floor(record / PAGE_SIZE));
  };
  const inspect = (index: number, trigger: HTMLElement, fieldIndex?: number) =>
    onInspect(index, trigger, fieldIndex, location => revealRecord(location.offset + location.index, location.fieldIndex));
  return <section className="sqlite-query-results">
    <div className="panel-heading-row">
      <PanelTitle title={t.sqliteQueryResult} />
      <div className="button-row compact-buttons">
        <AButton variant="outlined" disabled={!data.columns.length} onClick={onCopyCsv}>{t.copyCsv}</AButton>
        <AButton variant="outlined" disabled={!data.columns.length} onClick={onExportCsv}>{t.exportCsv}</AButton>
        <AButton variant="text" disabled={!data.columns.length} onClick={onExportJson}>{t.exportJson}</AButton>
      </div>
    </div>
    {data.truncated && <Alert type="info" showIcon message={t.sqlite_query_results_limited} />}
    {pages > 1 && <p className="sqlite-query-export-scope">{t.sqliteQueryCsvScope.replace("{count}", data.values.length.toLocaleString())}</p>}
    {(data.values.length > 1 || data.columns.length > 1) && <div className="sqlite-query-controls">
      {pages > 1 && <>
        <div className="button-row compact-buttons">
          <AButton variant="outlined" disabled={page === 0} onClick={() => changePage(page - 1)}>{t.previousPage}</AButton>
          <AButton variant="outlined" disabled={page >= pages - 1} onClick={() => changePage(page + 1)}>{t.nextPage}</AButton>
        </div>
        <span role="status">{start + 1}–{end} / {data.values.length}</span>
        <PageJump t={t} page={page} pageCount={pages} scope={data} onPageChange={changePage} />
      </>}
      <SqliteRowJump t={t} count={data.values.length} scope={data} scroller={scroller} onJump={revealRecord} />
      <SqliteColumnJump t={t} columns={data.columns} visible={visibleIndices} scroller={scroller} />
      <SqliteColumnPicker t={t} columns={data.columns} visible={visibleIndices} rowLabel={rowLabel}
        onApply={view => setColumnView({ columns: data.columns, ...view })} />
    </div>}
    {data.values.length > 0 && <SqliteCellShortcuts t={t} id={shortcuts} scroller={scroller} />}
    <div className="table-scroll sqlite-query-scroll" ref={scroller}>
      {data.columns.length ? <table className={`data-table sqlite-data-table sqlite-query-table${fitted ? " sqlite-data-table--fitted" : ""}`}
        aria-describedby={data.values.length ? shortcuts : undefined} onFocus={rememberSqliteCell}
        onKeyDown={event => handleSqliteCellKey(event, {
          inspect: (row, column, cell) => inspect(start + row, cell, column),
          readValue: (row, column) => data.values[start + row][column] ?? null,
          paging: { offset: start, pageSize: PAGE_SIZE, count: data.values.length, reveal: revealRecord },
        })}
        style={{ "--sqlite-table-width": `${width}px`, "--sqlite-action-width": "64px", "--sqlite-visible-columns": visibleIndices.length } as CSSProperties}>
        <colgroup>
          <col className="sqlite-action-col" />
          {visibleIndices.map(index => <col className="sqlite-value-col" style={{ "--sqlite-column-width": `${widths[index]}px` } as CSSProperties} key={index} />)}
        </colgroup>
        <thead><tr><th className="sqlite-action-cell" scope="col">{t.row}
          {rowLabelName !== undefined && <span className="sqlite-row-label-heading" title={rowLabelName}>{rowLabelName}</span>}
        </th>{visibleIndices.map(index => <th key={index} title={labels[index]}>{labels[index]}</th>)}</tr></thead>
        <tbody>{data.values.slice(start, end).map((row, rowIndex) => <tr key={start + rowIndex}>
          <th className="sqlite-action-cell" scope="row">
            <span className="sqlite-row-number">#{(start + rowIndex + 1).toLocaleString()}</span>
            <AButton size="small" variant="text" icon={<FileSearchOutlined aria-hidden="true" />}
              aria-label={`${t.sqliteInspectRow} ${start + rowIndex + 1}`} title={t.sqliteInspectRow} onClick={event => inspect(start + rowIndex, event.currentTarget)} />
            {rowLabel !== null && rowLabelName !== undefined && <SqliteRowLabel label={rowLabelName} column={rowLabel} value={row[rowLabel] ?? null}
              onInspect={trigger => inspect(start + rowIndex, trigger, rowLabel)} />}
          </th>
          {visibleIndices.map(columnIndex => <td key={columnIndex} tabIndex={-1} data-sqlite-column={columnIndex}
            onClick={event => {
              if ("pointerType" in event.nativeEvent && event.nativeEvent.pointerType === "touch") inspect(start + rowIndex, event.currentTarget, columnIndex);
            }}
            onDoubleClick={event => inspect(start + rowIndex, event.currentTarget, columnIndex)}>{displaySqliteCell(row[columnIndex] ?? null, previewLimit)}</td>)}
        </tr>)}</tbody>
      </table> : null}
      {!data.values.length && <div className="sqlite-query-empty">{data.columns.length ? `0 ${t.rows}` : data.message || "—"}</div>}
    </div>
  </section>;
}
