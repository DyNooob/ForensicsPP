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
import { Dropdown, Modal } from "antd";
import { DownOutlined, LeftOutlined, RightOutlined } from "@ant-design/icons";
import { PageJump, ResultPositionJump } from "../../components/PageJump";
import { AButton, ATextField, ResponsiveDataTable, ToolPanelHeader } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { SqlTable } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadTextFile } from "../../utils/files";
import { filterSqlRows, sqlRowsToCsv, sqlTableToJson } from "./analyzer";

const ROWS_PER_PAGE = 35;
const FIELDS_PER_PAGE = 40;
const GRID_COLUMNS = 5;
const activeGridControl = 'button[data-sql-position][tabindex="0"]';
type SqlRowMatch = ReturnType<typeof filterSqlRows>[number];
type GridLocation = { index: number; column: number };
type SearchAxis = "row" | "column";
type SearchNavigation = { axis: SearchAxis; input: HTMLInputElement; query: string; inspect: boolean };
type RowInspection = { rows: SqlRowMatch[]; index: number; field?: string; close?: "dismiss" | "show" };
const normalizeSearch = (value: string) => value.normalize("NFKC").trim().toLowerCase();
const readField = (row: SqlRowMatch["row"], name: string) => Object.prototype.hasOwnProperty.call(row, name) ? row[name] : undefined;

function fieldText(value: string | null | undefined, t: Translation) {
  if (value === undefined) return t.sqlMissingField;
  if (value === null) return "NULL";
  if (value === "") return t.sqlEmptyValue;
  return value;
}

function focusGridLocation(scroller: HTMLDivElement | null, { index, column }: GridLocation) {
  const button = scroller?.querySelector<HTMLButtonElement>(`[data-sql-position="${index}"][data-sql-column="${column}"]`);
  if (!scroller || !button) return;
  button.focus({ preventScroll: true });
  button.scrollIntoView({ block: "nearest", inline: "nearest" });
  const header = button.closest("table")?.tHead;
  if (header && getComputedStyle(header).position !== "absolute") {
    const obscured = header.offsetHeight - (button.getBoundingClientRect().top - scroller.getBoundingClientRect().top);
    if (obscured > 0) scroller.scrollTop -= obscured;
  }
  return button;
}

function RowDetails({ inspection, columns, t, onClose, onNavigate, onShow, afterClose }: {
  inspection: RowInspection;
  columns: string[];
  t: Translation;
  onClose: () => void;
  onNavigate: (index: number) => void;
  onShow?: () => void;
  afterClose: () => void;
}) {
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(() => {
    const fieldIndex = inspection.field === undefined ? -1 : columns.indexOf(inspection.field);
    return Math.max(0, Math.floor(fieldIndex / FIELDS_PER_PAGE));
  });
  const fields = React.useRef<HTMLDListElement>(null);
  const targetField = React.useRef<HTMLElement>(null);
  const { rows, index, field, close } = inspection;
  const selected = rows[index];
  const needle = normalizeSearch(query);
  const filtered = React.useMemo(() => columns.filter(name => normalizeSearch(name).includes(needle)), [columns, needle]);
  const fieldPages = Math.ceil(filtered.length / FIELDS_PER_PAGE);
  const offset = page * FIELDS_PER_PAGE;
  const changePage = (next: number) => {
    setPage(next);
    if (fields.current) fields.current.scrollTop = 0;
  };
  return <Modal open={!close} centered width={720} className="structured-value-modal sqlite-row-inspector sql-row-details"
    title={<span aria-live="polite">{t.sqlRowDetails.replace("{row}", String(selected.number))}</span>}
    onCancel={onClose} afterClose={afterClose} focusTriggerAfterClose={false}
    afterOpenChange={open => {
      if (!open || !targetField.current) return;
      targetField.current.focus({ preventScroll: true });
      targetField.current.scrollIntoView({ block: "start" });
    }}
    footer={<div className="button-row compact-buttons sql-row-detail-actions">
      {onShow && <AButton variant="text" onClick={onShow}>{t.sqliteLocateRecord}</AButton>}
      <AButton variant="outlined" onClick={() => void copyText(JSON.stringify(selected.row, null, 2))}>{t.copy_row_json}</AButton>
    </div>}>
    {rows.length > 1 && <div className="sql-browser-pagination sql-record-navigation" role="group" aria-label={t.sqliteRecordsInResult}>
      <div className="sqlite-inspector-navigation">
        <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.sqlitePreviousRecord}
          title={t.sqlitePreviousRecord} aria-disabled={index === 0} onClick={() => { if (index > 0) onNavigate(index - 1); }} />
        <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.sqliteNextRecord}
          title={t.sqliteNextRecord} aria-disabled={index + 1 === rows.length}
          onClick={() => { if (index + 1 < rows.length) onNavigate(index + 1); }} />
      </div>
      <ResultPositionJump className="sql-record-jump" position={index} count={rows.length} scope={rows}
        label={t.sqliteResultRowNumber} action={t.sqliteJumpRow} range={t.sqliteResultRowRange} onJump={onNavigate} />
    </div>}
    <ATextField type="search" clearable aria-label={t.sqliteFindField} placeholder={t.sqliteFindField} value={query}
      onChange={event => { setQuery(event.currentTarget.value); changePage(0); }} />
    {fieldPages > 1 && <div className="sql-browser-pagination sql-field-pagination" role="group" aria-label={t.sqliteRowFields}>
      <span role="status">{offset + 1}–{Math.min(offset + FIELDS_PER_PAGE, filtered.length)} / {filtered.length}</span>
      <div className="button-row compact-buttons">
        <AButton variant="text" disabled={page === 0} onClick={() => changePage(page - 1)}>{t.previous}</AButton>
        <AButton variant="text" disabled={page + 1 >= fieldPages} onClick={() => changePage(page + 1)}>{t.next}</AButton>
      </div>
      <ResultPositionJump className="result-page-jump" position={page} count={fieldPages} scope={filtered}
        label={t.sqliteFieldPageNumber} action={t.sqliteJumpFieldPage} range={t.result_page_range} onJump={changePage} />
    </div>}
    {filtered.length ? <dl className="sqlite-inspected-fields" ref={fields}>
      {filtered.slice(offset, offset + FIELDS_PER_PAGE).map(name => {
        const value = readField(selected.row, name);
        const label = fieldText(value, t);
        const truncated = label.length > 4_096;
        const targeted = name === field;
        return <div key={name} className={targeted ? "sql-inspected-target" : undefined}>
          <dt tabIndex={targeted ? -1 : undefined} ref={targeted ? targetField : undefined}>{name}</dt><dd>
          <div className="sqlite-inspected-field-actions">
            {typeof value === "string" && value !== "" && <AButton variant="text" size="small"
              aria-label={t.copy + " " + name} onClick={() => void copyText(value)}>{truncated ? t.sqliteCopyFullField : t.copy}</AButton>}
            {truncated && <AButton variant="text" size="small" onClick={() => downloadTextFile(name + ".txt", label, "text/plain;charset=utf-8")}>{t.download}</AButton>}
          </div>
          <pre data-value-kind={value === null ? "null" : value === undefined ? "missing" : "text"}>{truncated ? label.slice(0, 4_096) + "…" : label}</pre>
        </dd></div>;
      })}
    </dl> : <div className="empty-state">{t.no_matching_entries}</div>}
  </Modal>;
}

export type SqlRowReview = { query: string; columnQuery: string; page: number; columnPage?: number };

export function SqlRowsPanel({ table, t, review: { query, columnQuery, page, columnPage = 0 }, onReviewChange }: {
  table: SqlTable;
  t: Translation;
  review: SqlRowReview;
  onReviewChange: (changes: Partial<SqlRowReview>) => void;
}) {
  const [inspection, setInspection] = React.useState<RowInspection | null>(null);
  const inspectionTrigger = React.useRef<HTMLButtonElement | null>(null);
  const grid = React.useRef<HTMLDivElement>(null);
  const pendingLocation = React.useRef<GridLocation | null>(null);
  const pendingSearch = React.useRef<SearchNavigation | null>(null);
  const lastGridRow = React.useRef<number | null>(null);
  const deferredQuery = React.useDeferredValue(query);
  const results = React.useMemo(() => filterSqlRows(table, deferredQuery), [table, deferredQuery]);
  const columns = React.useMemo(() => table.columns.length
    ? table.columns.map(column => column.name)
    : [...new Set(table.rows.flatMap(row => Object.keys(row)))], [table]);
  const columnNeedle = normalizeSearch(columnQuery);
  const matchingColumns = React.useMemo(() => columns.filter(name => normalizeSearch(name).includes(columnNeedle)), [columns, columnNeedle]);
  const columnPages = Math.ceil(matchingColumns.length / GRID_COLUMNS);
  const currentColumnPage = Math.min(columnPage, Math.max(0, columnPages - 1));
  const firstColumn = currentColumnPage * GRID_COLUMNS;
  const gridColumns = matchingColumns.slice(firstColumn, firstColumn + GRID_COLUMNS);
  const isFiltering = deferredQuery !== query;
  const pages = Math.ceil(results.length / ROWS_PER_PAGE);
  const current = Math.min(page, Math.max(0, pages - 1));
  const offset = current * ROWS_PER_PAGE;
  const visibleRows = results.slice(offset, offset + ROWS_PER_PAGE);
  const changePage = (page: number) => { if (!isFiltering) onReviewChange({ page }); };
  const changeColumnPage = (columnPage: number) => onReviewChange({ columnPage });
  const moveTo = (location: GridLocation) => {
    const nextPage = Math.floor(location.index / ROWS_PER_PAGE);
    const nextColumnPage = location.column < 0 ? currentColumnPage : Math.floor(location.column / GRID_COLUMNS);
    if (nextPage !== current || nextColumnPage !== currentColumnPage) {
      pendingLocation.current = location;
      onReviewChange({ page: nextPage, columnPage: nextColumnPage });
    } else focusGridLocation(grid.current, location);
  };
  const openInspection = (button: HTMLButtonElement, index: number, field?: string) => {
    if (isFiltering) return;
    inspectionTrigger.current = button;
    setInspection({ rows: results, index, field });
  };
  const enterSearchResults = ({ axis, input, query: requestedQuery, inspect }: SearchNavigation) => {
    const byColumn = axis === "column";
    if (input !== document.activeElement || requestedQuery !== (byColumn ? columnQuery : query)
      || !visibleRows.length || (byColumn && !gridColumns.length)) return;
    const index = byColumn ? Math.max(offset, Math.min(lastGridRow.current ?? offset, offset + visibleRows.length - 1)) : offset;
    const location = { index, column: byColumn ? firstColumn : -1 };
    const button = focusGridLocation(grid.current, location);
    if (inspect && button && (byColumn ? matchingColumns.length === 1 : results.length === 1)) {
      openInspection(button, index, byColumn ? matchingColumns[firstColumn] : undefined);
    }
  };
  const navigateFromSearch = (event: React.KeyboardEvent<HTMLInputElement>, axis: SearchAxis) => {
    if ((event.key !== "Enter" && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing
      || event.nativeEvent.keyCode === 229 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    const request = { axis, input: event.currentTarget, query: event.currentTarget.value, inspect: event.key === "Enter" };
    if (isFiltering) pendingSearch.current = request;
    else enterSearchResults(request);
  };
  const closeInspection = (close: RowInspection["close"]) => setInspection(previous => previous ? { ...previous, close } : null);
  const finishInspection = () => {
    setInspection(null);
    if (inspection?.close === "show" && inspection.rows === results && !isFiltering) {
      moveTo({ index: inspection.index, column: inspection.field === undefined ? -1 : matchingColumns.indexOf(inspection.field) });
    } else inspectionTrigger.current?.focus({ preventScroll: true });
  };
  React.useLayoutEffect(() => {
    if (grid.current) grid.current.scrollTop = 0;
  }, [current, results]);
  React.useLayoutEffect(() => {
    const location = pendingLocation.current;
    if (location && !inspection) {
      pendingLocation.current = null;
      focusGridLocation(grid.current, location);
    }
    if (!grid.current?.querySelector(activeGridControl)) {
      const first = grid.current?.querySelector<HTMLButtonElement>("button[data-sql-position]");
      if (first) first.tabIndex = 0;
    }
    if (!isFiltering && pendingSearch.current) {
      const request = pendingSearch.current;
      pendingSearch.current = null;
      enterSearchResults(request);
    }
  }, [current, currentColumnPage, inspection, isFiltering, matchingColumns, results]);
  const gridControl = (index: number, column: number) => ({
    "data-sql-position": index,
    "data-sql-column": column,
    tabIndex: -1,
    onFocus: (event: React.FocusEvent<HTMLButtonElement>) => {
      lastGridRow.current = index;
      const previous = grid.current?.querySelector<HTMLButtonElement>(activeGridControl);
      if (previous === event.currentTarget) return;
      if (previous) previous.tabIndex = -1;
      event.currentTarget.tabIndex = 0;
    },
    onKeyDown: (event: React.KeyboardEvent<HTMLButtonElement>) => {
      if (isFiltering || event.altKey || event.shiftKey || event.nativeEvent.isComposing) return;
      const modifier = event.ctrlKey || event.metaKey;
      if (modifier && event.key.toLowerCase() === "c" && column >= 0) {
        const value = readField(results[index].row, matchingColumns[column]);
        if (!event.repeat && (value === null || value) && event.currentTarget.ownerDocument.getSelection()?.isCollapsed !== false) {
          event.preventDefault();
          void copyText(value === null ? "NULL" : value);
        }
        return;
      }
      if (modifier && event.key !== "Home" && event.key !== "End") return;
      let nextIndex = index;
      let nextColumn = column;
      switch (event.key) {
        case "ArrowUp": nextIndex--; break;
        case "ArrowDown": nextIndex++; break;
        case "PageUp": nextIndex -= ROWS_PER_PAGE; break;
        case "PageDown": nextIndex += ROWS_PER_PAGE; break;
        case "ArrowLeft": nextColumn = column - 1; break;
        case "ArrowRight": nextColumn = column < 0 ? firstColumn : column + 1; break;
        case "Home":
          nextColumn = -1;
          if (modifier) nextIndex = 0;
          break;
        case "End":
          nextColumn = matchingColumns.length - 1;
          if (modifier) nextIndex = results.length - 1;
          break;
        default: return;
      }
      event.preventDefault();
      nextIndex = Math.max(0, Math.min(nextIndex, results.length - 1));
      nextColumn = Math.max(-1, Math.min(nextColumn, matchingColumns.length - 1));
      if (nextIndex !== index || nextColumn !== column) moveTo({ index: nextIndex, column: nextColumn });
    },
  });
  const rowsToExport = () => results.map(({ row }) => row);
  const exportName = "sql-" + table.name.slice(0, 100);
  const exportDisabled = isFiltering || !results.length;
  const exportActions = [
    { key: "copy-csv", label: t.copyCsv, onClick: () => void copyText(sqlRowsToCsv(columns, rowsToExport())) },
    { key: "copy-json", label: t.copyJson, onClick: () => void copyText(sqlTableToJson(table, rowsToExport())) },
    { key: "export-csv", label: t.exportCsv, onClick: () => downloadTextFile(exportName + ".csv", sqlRowsToCsv(columns, rowsToExport()), "text/csv;charset=utf-8") },
    { key: "export-json", label: t.sqlExportFilteredJson, onClick: () => downloadTextFile(exportName + ".json", sqlTableToJson(table, rowsToExport()), "application/json;charset=utf-8") },
  ];
  return <div className="tool-panel wide-panel sql-preview-panel">
    <ToolPanelHeader className="sql-preview-header" title={table.name}
      subtitle={results.length + "/" + table.rows.length + " " + t.rows}
      actions={<>
        <div className="sql-export-wide">
          {exportActions.map(({ key, label, onClick }) => <AButton key={key} disabled={exportDisabled}
            variant={key.startsWith("copy-") ? "text" : "outlined"} onClick={onClick}>{label}</AButton>)}
        </div>
        <div className="sql-export-compact">
          <Dropdown menu={{ items: exportActions }} trigger={["click"]} placement="bottomRight" disabled={exportDisabled}>
            <AButton variant="outlined" disabled={exportDisabled} aria-haspopup="menu"
              icon={<DownOutlined aria-hidden="true" />} iconPosition="end">{t.sqlCopyExport}</AButton>
          </Dropdown>
        </div>
      </>} />
    {table.rows.length < table.insertRows && <p className="status-note" role="status">
      {t.sqlRowCoverage.replace("{retained}", String(table.rows.length)).replace("{total}", String(table.insertRows))}
    </p>}
    <div className="sql-grid-search">
      <ATextField type="search" clearable aria-label={t.sqlFindRow} placeholder={t.sqlFindRowPlaceholder} value={query}
        aria-keyshortcuts="ArrowDown Enter" onKeyDown={event => navigateFromSearch(event, "row")}
        onChange={event => {
          pendingSearch.current = null;
          lastGridRow.current = null;
          onReviewChange({ query: event.currentTarget.value, page: 0 });
        }} />
      {columns.length > GRID_COLUMNS && <ATextField type="search" clearable aria-label={t.sqlFindColumn} placeholder={t.sqlFindColumn}
        value={columnQuery} aria-keyshortcuts="ArrowDown Enter" onKeyDown={event => navigateFromSearch(event, "column")}
        onChange={event => { pendingSearch.current = null; onReviewChange({ columnQuery: event.currentTarget.value, columnPage: 0 }); }} />}
    </div>
    {columns.length > GRID_COLUMNS && <div className="sql-browser-pagination sql-column-pagination" role="group" aria-label={t.columns}>
      <span className="status-note" role="status">{gridColumns.length ? t.sqlColumnWindow
        .replace("{start}", String(firstColumn + 1)).replace("{end}", String(firstColumn + gridColumns.length))
        .replace("{total}", String(matchingColumns.length)) : t.sqlNoMatchingColumns}</span>
      {columnPages > 1 && <>
        <div className="button-row compact-buttons">
          <AButton variant="text" disabled={currentColumnPage === 0} onClick={() => changeColumnPage(currentColumnPage - 1)}>{t.sqlPreviousColumns}</AButton>
          <AButton variant="text" disabled={currentColumnPage + 1 >= columnPages} onClick={() => changeColumnPage(currentColumnPage + 1)}>{t.sqlNextColumns}</AButton>
        </div>
        <ResultPositionJump className="result-page-jump" position={currentColumnPage} count={columnPages} scope={matchingColumns}
          label={t.sqlColumnPageNumber} action={t.sqlJumpColumnPage} range={t.result_page_range} onJump={changeColumnPage} />
      </>}
    </div>}
    {pages > 1 && <div className="sql-browser-pagination sql-row-pagination" role="group" aria-label={t.rows}>
      <span role="status">{offset + 1}–{Math.min(offset + ROWS_PER_PAGE, results.length)} / {results.length}</span>
      <div className="button-row compact-buttons">
        <AButton variant="text" disabled={isFiltering || current === 0} onClick={() => changePage(current - 1)}>{t.previous}</AButton>
        <AButton variant="text" disabled={isFiltering || current + 1 >= pages} onClick={() => changePage(current + 1)}>{t.next}</AButton>
      </div>
      <PageJump t={t} page={current} pageCount={pages} scope={deferredQuery} onPageChange={changePage} />
    </div>}
    {visibleRows.length > 0 && <p className="status-note sql-grid-hint">{t.sqlGridNavigation}</p>}
    {results.length ? <ResponsiveDataTable className="sql-preview-table"
      label={table.name} scrollRef={grid}
      pagination={{ first: offset, total: results.length }}
      headings={["#", ...gridColumns]}
      rows={visibleRows.map((entry, rowIndex) => {
        const index = offset + rowIndex;
        return {
          key: entry.number,
          cells: [
            <button type="button" className="sql-grid-control sql-grid-row" aria-label={t.sqlViewRow.replace("{row}", String(entry.number))}
              data-sql-row={entry.number} {...gridControl(index, -1)}
              onClick={event => openInspection(event.currentTarget, index)}>#{entry.number}</button>,
            ...gridColumns.map((name, columnIndex) => {
              const value = fieldText(readField(entry.row, name), t);
              const preview = value.length > 160 ? value.slice(0, 160) + "…" : value;
              return <button type="button" className="sql-grid-control sql-cell-preview"
                {...gridControl(index, firstColumn + columnIndex)}
                aria-label={t.sqlViewCell.replace("{row}", String(entry.number)).replace("{column}", () => name) + ", " + preview}
                onClick={event => openInspection(event.currentTarget, index, name)}>{preview}</button>;
            }),
          ],
        };
      })} /> : <div className="empty-state">{t.no_matching_rows}</div>}
    {inspection && <RowDetails inspection={inspection} columns={columns} t={t} afterClose={finishInspection}
      onClose={() => closeInspection("dismiss")} onShow={inspection.rows === results && !isFiltering ? () => closeInspection("show") : undefined}
      onNavigate={index => setInspection({ ...inspection, index })} />}
  </div>;
}
