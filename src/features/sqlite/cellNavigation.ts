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

import { useLayoutEffect, type FocusEvent, type KeyboardEvent, type RefObject } from "react";
import type { SqliteDataSet, SqliteValue } from "../../models";
import { copyText } from "../../utils/clipboard";
import { sqliteCellClipboardText } from "./analyzer";

type CellAction = (row: number, column: number, cell: HTMLTableCellElement) => void;
const currentCell = "tbody td[tabindex='0']";
const cursorRow = "tbody tr[data-sqlite-cursor-column]";
const dataCell = "td[data-sqlite-column]";

function nearestCell(row: HTMLTableRowElement, column?: string) {
  const first = row.querySelector<HTMLTableCellElement>(dataCell);
  if (column === undefined) return first;
  let closest = first;
  let distance = Infinity;
  for (const cell of row.cells) {
    if (cell.dataset.sqliteColumn === undefined) continue;
    const difference = Math.abs(Number(cell.dataset.sqliteColumn) - Number(column));
    if (difference === 0) return cell;
    if (difference < distance) {
      closest = cell;
      distance = difference;
    }
  }
  return closest;
}

function setCellEntry(table: HTMLTableElement, cell: HTMLTableCellElement, previous: HTMLTableCellElement | null) {
  if (previous && previous !== cell) previous.tabIndex = -1;
  cell.tabIndex = 0;
  const row = cell.parentElement;
  const oldRow = previous?.parentElement ?? table.querySelector(cursorRow);
  if (oldRow !== row) oldRow?.removeAttribute("data-sqlite-cursor-column");
  if (row && cell.dataset.sqliteColumn !== undefined) row.dataset.sqliteCursorColumn = cell.dataset.sqliteColumn;
}

export function useSqliteCellEntry(viewport: RefObject<HTMLDivElement | null>, data: SqliteDataSet, columns: readonly number[], view: string | number) {
  useLayoutEffect(() => {
    const table = viewport.current?.querySelector("table");
    if (!table || table.querySelector(currentCell)) return;
    const row = table.querySelector<HTMLTableRowElement>(cursorRow);
    const cell = row && nearestCell(row, row.dataset.sqliteCursorColumn);
    if (cell) {
      setCellEntry(table, cell, null);
    } else {
      const first = table.querySelector<HTMLTableCellElement>(`tbody ${dataCell}`);
      if (first) first.tabIndex = 0;
    }
  }, [viewport, data, columns, view]);
}

export function rememberSqliteCell(event: FocusEvent<HTMLTableElement>) {
  const { currentTarget: table, target } = event;
  if (!(target instanceof HTMLElement)) return;
  const previous = table.querySelector<HTMLTableCellElement>(currentCell);
  if (target instanceof HTMLTableCellElement && target.dataset.sqliteColumn !== undefined) {
    setCellEntry(table, target, previous);
    return;
  }
  const row = target.closest('tbody th[scope="row"]')?.parentElement;
  if (!(row instanceof HTMLTableRowElement)) return;
  const cell = nearestCell(row, previous?.dataset.sqliteColumn);
  if (cell) setCellEntry(table, cell, previous);
}

export function focusSqliteCells(viewport: HTMLDivElement | null) {
  const cell = viewport?.querySelector<HTMLTableCellElement>(currentCell);
  if (cell) focusCell(cell);
}

export function currentSqliteColumn(viewport: HTMLDivElement | null) {
  const column = viewport?.querySelector<HTMLTableCellElement>(currentCell)?.dataset.sqliteColumn;
  return column === undefined ? undefined : Number(column);
}

export function focusSqliteColumn(viewport: HTMLDivElement, column: number) {
  const row = viewport.querySelector(currentCell)?.closest("tr") ?? viewport.querySelector("tbody tr");
  const cell = row?.querySelector<HTMLTableCellElement>(`td[data-sqlite-column="${column}"]`);
  if (!cell) return false;
  focusCell(cell);
  return true;
}

export function focusSqliteRecord(viewport: HTMLDivElement | null, rowIndex: number, column?: number) {
  const table = viewport?.querySelector("table");
  const row = table?.tBodies[0]?.rows[rowIndex];
  if (!table || !row) return;
  const cell = column === undefined ? null : row.querySelector<HTMLTableCellElement>(`td[data-sqlite-column="${column}"]`);
  if (cell) {
    focusCell(cell);
    return;
  }
  const rowHeading = row.cells[0];
  const label = column === undefined ? null : rowHeading?.querySelector<HTMLButtonElement>(`button[data-sqlite-label-column="${column}"]`);
  const inspect = label ?? rowHeading?.querySelector("button");
  if (!inspect) return;
  inspect.focus({ preventScroll: true });
  inspect.scrollIntoView({ block: "nearest", inline: "nearest" });
  revealSqliteRow(table, row);
}

function focusCell(cell: HTMLTableCellElement) {
  const table = cell.closest("table");
  const row = cell.parentElement;
  if (!table || !(row instanceof HTMLTableRowElement)) return;
  cell.focus({ preventScroll: true });
  cell.scrollIntoView({ block: "nearest", inline: "nearest" });
  revealSqliteCell(table, row, cell);
}

function revealSqliteCell(table: HTMLTableElement, row: HTMLTableRowElement, cell: HTMLTableCellElement) {
  const viewport = table.parentElement;
  if (!viewport) return;
  const bounds = viewport.getBoundingClientRect();
  const target = cell.getBoundingClientRect();
  const left = row.cells[0].getBoundingClientRect().right;
  const right = bounds.left + viewport.clientWidth;
  if (target.left < left || target.width > right - left) viewport.scrollLeft += target.left - left;
  else if (target.right > right) viewport.scrollLeft += target.right - right;
  revealSqliteRow(table, row);
}

function revealSqliteRow(table: HTMLTableElement, row: HTMLTableRowElement) {
  const viewport = table.parentElement;
  if (!viewport) return;
  const bounds = viewport.getBoundingClientRect();
  const target = row.getBoundingClientRect();
  const top = bounds.top + (table.tHead?.offsetHeight ?? 0);
  const bottom = bounds.top + viewport.clientHeight;
  if (target.top < top || target.height > bottom - top) viewport.scrollTop += target.top - top;
  else if (target.bottom > bottom) viewport.scrollTop += target.bottom - bottom;
}

export function handleSqliteCellKey(event: KeyboardEvent<HTMLTableElement>, { inspect, edit, readValue, paging }: {
  inspect: CellAction;
  edit?: CellAction;
  readValue: (row: number, column: number) => SqliteValue;
  paging: {
    offset: number;
    pageSize: number;
    count: number | null;
    reveal: (index: number, column: number) => void;
  };
}) {
  const cell = event.target;
  if (!(cell instanceof HTMLTableCellElement) || cell.dataset.sqliteColumn === undefined
    || event.altKey || event.shiftKey || event.nativeEvent.isComposing) return;
  const row = cell.parentElement as HTMLTableRowElement;
  const section = row.parentElement as HTMLTableSectionElement;
  let rowIndex = row.sectionRowIndex;
  let column = cell.cellIndex;
  const modifier = event.ctrlKey || event.metaKey;
  const resultCount = paging.count ?? paging.offset + section.rows.length;
  if (modifier && event.key.toLowerCase() === "c") {
    if (event.repeat || cell.ownerDocument.getSelection()?.isCollapsed === false) return;
    const text = sqliteCellClipboardText(readValue(rowIndex, Number(cell.dataset.sqliteColumn)));
    if (!text) return;
    event.preventDefault();
    void copyText(text);
    return;
  }
  if (modifier && event.key !== "Home" && event.key !== "End") return;
  switch (event.key) {
    case "Enter":
    case "F2": {
      const action = event.key === "Enter" ? inspect : edit;
      if (!action) return;
      event.preventDefault();
      action(rowIndex, Number(cell.dataset.sqliteColumn), cell);
      return;
    }
    case "ArrowLeft": column -= 1; break;
    case "ArrowRight": column += 1; break;
    case "ArrowUp": rowIndex -= 1; break;
    case "ArrowDown": rowIndex += 1; break;
    case "PageUp": rowIndex -= paging.pageSize; break;
    case "PageDown": rowIndex += paging.pageSize; break;
    case "Home":
      column = 1;
      if (modifier) rowIndex = -paging.offset;
      break;
    case "End":
      column = row.cells.length - 1;
      if (modifier) rowIndex = resultCount - paging.offset - 1;
      break;
    default: return;
  }
  event.preventDefault();
  const index = Math.max(0, Math.min(resultCount - 1, paging.offset + rowIndex));
  const targetRow = section.rows[index - paging.offset];
  if (!targetRow) {
    const field = row.cells[column]?.dataset.sqliteColumn;
    if (field !== undefined) paging.reveal(index, Number(field));
    return;
  }
  const target = targetRow?.cells[column];
  if (column < 1 || !target || target === cell) return;
  focusCell(target);
}
