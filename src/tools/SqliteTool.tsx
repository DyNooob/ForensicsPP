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

import { copyText } from "../utils/clipboard";
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import initSqlJs from "sql.js";
import type { Database, SqlJsStatic } from "sql.js";
import sqlWasmUrl from "sql.js/dist/sql-wasm.wasm?url";
import {
  CaretDownOutlined,
  CaretUpOutlined,
  CopyOutlined,
  DeleteOutlined,
  DoubleLeftOutlined,
  DoubleRightOutlined,
  EditOutlined,
  FileSearchOutlined,
  LeftOutlined,
  RightOutlined,
  SearchOutlined,
  StopOutlined,
  UndoOutlined
} from "@ant-design/icons";
import { Alert, message, Modal, Popconfirm, Switch } from "antd";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle } from "../components/ui";
import { copy } from "../i18n";
import type {
  SqliteCellSelection,
  SqliteChangeLog,
  SqliteColumnInfo,
  SqliteDataSet,
  SqliteIndexInfo,
  SqliteObjectInfo,
  SqliteQueryHistoryEntry,
  SqliteTableInfo,
  SqliteValue
} from "../models";
import {
  coerceSqliteColumnValue,
  coerceSqliteEditValue,
  displaySqliteValue,
  editableSqliteValue,
  getSqliteColumns,
  getSqliteIndexInfo,
  getSqliteObjects,
  getSqlitePragmaRows,
  getSqliteTables,
  loadSqliteTableRows,
  loadSqliteTableRowsForExport,
  sqliteInternalRowidIdentifier,
  quoteSqlIdentifier,
  quoteSqlLiteral,
  runSqliteQuery,
  sqliteDefaultCellSelection,
  sqliteEmptyDataSet,
  sqliteHexDump,
  sqliteQueryTemplates,
  sqliteRowsToCsv,
  sqliteSelectedRowJson,
  sqliteSqlIsMutating,
  sqliteValueBytes,
  sqliteValueExportExtension,
  sqliteValueKind,
  sqliteValueSignature,
  sqliteValueSize
} from "../features/sqlite/analyzer";
import { previewText } from "../utils/binary";
import { applySqliteWal, type SqliteWalInfo } from "../features/sqlite/wal";
import type { SqliteForensicAnalysis } from "../features/sqlite/forensic";
import { annotateSqliteRecoveredRecords } from "../features/sqlite/recovery";
import { SqliteForensicPanel } from "../features/sqlite/ForensicPanel";
import { SqliteRowInspector } from "../features/sqlite/RowInspector";
import { filesForSqliteGroup, selectSqliteInputFiles } from "../features/sqlite/inputFiles";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes, limitReportText } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { getToolSessionGeneration, readToolSessionResult, removeToolSession, writeToolSession } from "../utils/toolSessions";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { describeEvidenceFile } from "../core/evidence/identity";
import { buildSqliteEnvelope } from "../features/sqlite/envelope";

function sqliteColumnPreferredWidth(column: string) {
  const normalized = column.toLowerCase();
  if (/^(id|rowid|pk|uid|gid|pid|sid)$/.test(normalized)) return 72;
  if (/^(is_|has_|can_|should_|enabled|active|deleted|hidden)|(_id|_no|_num|_count|_flag|_type|_status)$/.test(normalized)) return 96;
  if (/(date|time|created|updated|deleted|expires|timestamp|version|order|size|length|offset)/.test(normalized)) return 126;
  if (/(name|title|slug|key|email|phone|host|domain|ip|path|file)/.test(normalized)) return 160;
  if (/(url|uri|link|summary|description|feature|spec|sql|json|xml|html|body|content|value|data|blob|text|message|remark|note)/.test(normalized)) return 260;
  return 180;
}

function chooseSqliteDefaultTable(tables: SqliteTableInfo[], preferred = "") {
  if (preferred && tables.some((table) => table.name === preferred)) return preferred;
  const score = (table: SqliteTableInfo) => {
    const rows = table.rows ?? 0;
    const objectBonus = table.type === "table" ? 1000 : 0;
    const systemPenalty = /^sqlite_/i.test(table.name) ? 10000 : 0;
    const metadataPenalty = /(setting|config|schema|migration|meta)/i.test(table.name) ? 260 : 0;
    return objectBonus + rows * Math.max(table.columns, 1) + table.columns * 18 - systemPenalty - metadataPenalty;
  };
  return [...tables].sort((left, right) => score(right) - score(left))[0]?.name ?? "";
}

const SQLITE_UNDO_SNAPSHOT_LIMIT = 32 * 1024 * 1024;
const SQLITE_SESSION_LIMIT = 160 * 1024 * 1024;
const SQLITE_DATABASE_LIMIT = 256 * 1024 * 1024;
const SQLITE_INPUT_LIMIT = 320 * 1024 * 1024;

type SqliteStoredSession = {
  version: 2;
  fileName: string;
  fileSize: number;
  sourceDatabase: ArrayBuffer;
  wal?: ArrayBuffer;
  baselineDatabase?: ArrayBuffer;
  workingDatabase?: ArrayBuffer;
  hasShm: boolean;
  dirty: boolean;
  changeLog: SqliteChangeLog[];
};

function copySqliteArrayBuffer(bytes: Uint8Array) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function sqliteBytesEqual(left: Uint8Array, right: Uint8Array) {
  if (left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

type SqliteUndoState = {
  bytes: Uint8Array;
  dirty: boolean;
  changeLogLength: number;
  queryHistory: SqliteQueryHistoryEntry[];
  selectedTable: string;
};

export function SqliteTool({ t, active = true, onDirtyChange }: { t: (typeof copy)["zh"]; active?: boolean; onDirtyChange?: (dirty: boolean) => void }) {
  const [messageApi, messageContextHolder] = message.useMessage();
  const [modalApi, modalContextHolder] = Modal.useModal();
  const sqlRef = React.useRef<SqlJsStatic | null>(null);
  const dbRef = React.useRef<Database | null>(null);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sourceDatabaseRef = React.useRef<Uint8Array | null>(null);
  const sourceWalRef = React.useRef<Uint8Array | null>(null);
  const restoreStartedRef = React.useRef(false);
  const forensicTaskRef = React.useRef<AbortController | null>(null);
  const sqliteFileRequestRef = React.useRef(0);
  const sqliteOpenRequestRef = React.useRef(0);
  const sessionWriteRef = React.useRef(0);
  const [fileName, setFileName] = React.useState("");
  const [fileSize, setFileSize] = React.useState(0);
  const [walInfo, setWalInfo] = React.useState<SqliteWalInfo | null>(null);
  const [hasShm, setHasShm] = React.useState(false);
  const [forensicAnalysis, setForensicAnalysis] = React.useState<SqliteForensicAnalysis | null>(null);
  const [forensicLoading, setForensicLoading] = React.useState(false);
  const [sessionStatus, setSessionStatus] = React.useState<"" | "saved" | "too-large" | "error">("");
  const [originalBytes, setOriginalBytes] = React.useState<Uint8Array | null>(null);
  const [tables, setTables] = React.useState<SqliteTableInfo[]>([]);
  const [objects, setObjects] = React.useState<SqliteObjectInfo[]>([]);
  const [pragmaRows, setPragmaRows] = React.useState<Array<[string, string]>>([]);
  const [selectedTable, setSelectedTable] = React.useState("");
  const [columns, setColumns] = React.useState<SqliteColumnInfo[]>([]);
  const [indexes, setIndexes] = React.useState<SqliteIndexInfo[]>([]);
  const [data, setData] = React.useState<SqliteDataSet>(() => sqliteEmptyDataSet());
  const [queryResult, setQueryResult] = React.useState<SqliteDataSet>(() => sqliteEmptyDataSet());
  const [queryError, setQueryError] = React.useState("");
  const [rowInspection, setRowInspection] = React.useState<{ source: SqliteDataSet; index: number; position: number } | null>(null);
  const dataScrollRef = React.useRef<HTMLDivElement>(null);
  const [sql, setSql] = React.useState("SELECT name, type, sql FROM sqlite_master ORDER BY type, name;");
  const [objectFilter, setObjectFilter] = React.useState("");
  const [limit, setLimit] = React.useState(100);
  const [offset, setOffset] = React.useState(0);
  const [tableSearch, setTableSearch] = React.useState("");
  const [tableFilter, setTableFilter] = React.useState("");
  const [tableFilterDraft, setTableFilterDraft] = React.useState("");
  const [tableFilterColumn, setTableFilterColumn] = React.useState("");
  const [sortColumn, setSortColumn] = React.useState("");
  const [sortDirection, setSortDirection] = React.useState<"asc" | "desc">("asc");
  const [selectedCell, setSelectedCell] = React.useState<SqliteCellSelection | null>(null);
  const [selectedCellDraft, setSelectedCellDraft] = React.useState("");
  const [selectedCellPreviewMode, setSelectedCellPreviewMode] = React.useState<"text" | "hex">("text");
  const [cellEditOpen, setCellEditOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<{ rowIndex: number; rowid: number; values: Record<string, string> } | null>(null);
  const [creating, setCreating] = React.useState<Record<string, string> | null>(null);
  const [changeLog, setChangeLog] = React.useState<SqliteChangeLog[]>([]);
  const [queryHistory, setQueryHistory] = React.useState<SqliteQueryHistoryEntry[]>([]);
  const [dirty, setDirty] = React.useState(false);
  const [editingEnabled, setEditingEnabled] = React.useState(false);
  const [undoState, setUndoState] = React.useState<SqliteUndoState | null>(null);
  const [columnWidths, setColumnWidths] = React.useState<Record<string, number>>({});
  const [error, setError] = React.useState("");
  const [skippedInputCount, setSkippedInputCount] = React.useState(0);
  const [isSqliteDropActive, setSqliteDropActive] = React.useState(false);
  const [sqlitePage, setSqlitePage] = React.useState<"data" | "sql" | "schema" | "forensic" | "changes">("data");
  const english = t.waiting === "Waiting";

  const activeTable = tables.find((table) => table.name === selectedTable) ?? null;
  const visibleTables = React.useMemo(() => {
    const query = tableSearch.trim().toLowerCase();
    if (!query) return tables;
    return tables.filter((table) => [table.name, table.type, table.sql ?? ""].join(" ").toLowerCase().includes(query));
  }, [tableSearch, tables]);
  const visibleObjects = React.useMemo(() => {
    const query = objectFilter.trim().toLowerCase();
    if (!query) return objects;
    return objects.filter((object) => [object.name, object.type, object.tblName, object.sql, object.risk.join(" ")].join(" ").toLowerCase().includes(query));
  }, [objectFilter, objects]);
  const sqliteTemplates = React.useMemo(() => sqliteQueryTemplates(activeTable, columns), [activeTable, columns]);
  const hasSqliteDb = Boolean(fileName && dbRef.current);
  const sqliteColumnKey = React.useCallback((column: string) => `${selectedTable}\u0000${column}`, [selectedTable]);
  const queryMutating = React.useMemo(() => sqliteSqlIsMutating(sql.trim()), [sql]);

  React.useEffect(() => {
    onDirtyChange?.(dirty);
  }, [dirty, onDirtyChange]);

  React.useEffect(() => () => onDirtyChange?.(false), [onDirtyChange]);

  const refreshTables = React.useCallback((nextSelectedTable?: string) => {
    const db = dbRef.current;
    if (!db) return;
    const nextTables = getSqliteTables(db);
    const nextObjects = getSqliteObjects(db);
    const nextPragmas = getSqlitePragmaRows(db);
    const nextName = chooseSqliteDefaultTable(nextTables, nextSelectedTable ?? selectedTable);
    setTables(nextTables);
    setObjects(nextObjects);
    setPragmaRows(nextPragmas);
    setSelectedTable(nextName);
  }, [selectedTable]);

  const refreshSelectedTable = React.useCallback(() => {
    const db = dbRef.current;
    const table = tables.find((item) => item.name === selectedTable);
    if (!db || !table) {
      setColumns([]);
      setData(sqliteEmptyDataSet());
      return;
    }
    try {
      const nextColumns = getSqliteColumns(db, table.name);
      const nextIndexes = getSqliteIndexInfo(db, table.name);
      setColumns(nextColumns);
      setIndexes(nextIndexes);
      setData(loadSqliteTableRows(db, table, nextColumns, limit, offset, tableFilter, sortColumn, sortDirection, tableFilterColumn));
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
      setIndexes([]);
      setData(sqliteEmptyDataSet());
    }
  }, [limit, offset, selectedTable, sortColumn, sortDirection, tableFilter, tableFilterColumn, tables]);

  React.useEffect(() => {
    refreshSelectedTable();
  }, [refreshSelectedTable]);

  React.useEffect(() => {
    setSelectedCellDraft(selectedCell ? editableSqliteValue(selectedCell.value) : "");
    setSelectedCellPreviewMode("text");
  }, [selectedCell]);

  React.useEffect(() => {
    setCellEditOpen(false);
    setEditing(null);
    setCreating(null);
  }, [limit, offset, selectedTable, sortColumn, sortDirection, tableFilter, tableFilterColumn]);

  React.useEffect(() => {
    setTableFilter("");
    setTableFilterDraft("");
    setTableFilterColumn("");
    setOffset(0);
  }, [selectedTable]);

  React.useEffect(() => {
    if (!data.columns.length || !data.values.length) {
      if (selectedCell) setSelectedCell(null);
      setCellEditOpen(false);
      return;
    }
    const currentCell = selectedCell;
    const currentRow = currentCell ? data.values[currentCell.rowIndex] : null;
    if (currentCell && currentRow && data.columns[currentCell.columnIndex] === currentCell.column) {
      const nextValue = currentRow[currentCell.columnIndex] ?? null;
      const nextRowid = data.rowids[currentCell.rowIndex] ?? null;
      if (nextValue !== currentCell.value || nextRowid !== currentCell.rowid) {
        setSelectedCell({ ...currentCell, rowid: nextRowid, value: nextValue });
      }
      return;
    }
    if (!currentCell) {
      setSelectedCell(sqliteDefaultCellSelection(data));
      return;
    }
    setSelectedCell(null);
  }, [data.columns, data.rowids, data.values, selectedCell]);

  React.useEffect(() => () => {
    forensicTaskRef.current?.abort();
    dbRef.current?.close();
    sessionWriteRef.current++;
  }, []);

  React.useEffect(() => {
    if (active) return;
    sqliteFileRequestRef.current += 1;
    forensicTaskRef.current?.abort();
    forensicTaskRef.current = null;
    setForensicLoading(false);
  }, [active]);

  const appendChange = React.useCallback((entry: Omit<SqliteChangeLog, "id" | "at">) => {
    setChangeLog((previous) => [
      ...previous,
      {
        ...entry,
        id: `${Date.now()}-${previous.length + 1}`,
        at: new Date().toISOString()
      }
    ]);
  }, []);

  const resetSqliteViewState = React.useCallback(() => {
    setOffset(0);
    setTableSearch("");
    setTableFilter("");
    setTableFilterDraft("");
    setTableFilterColumn("");
    setSortColumn("");
    setSortDirection("asc");
    setObjectFilter("");
    setEditing(null);
    setCreating(null);
    setSelectedCell(null);
    setCellEditOpen(false);
    setUndoState(null);
  }, []);

  const createUndoSnapshot = React.useCallback((): SqliteUndoState | null => {
    const db = dbRef.current;
    if (!db || fileSize > SQLITE_UNDO_SNAPSHOT_LIMIT) return null;
    const exported = db.export();
    if (exported.byteLength > SQLITE_UNDO_SNAPSHOT_LIMIT) return null;
    const bytes = new Uint8Array(exported.byteLength);
    bytes.set(exported);
    return {
      bytes,
      dirty,
      changeLogLength: changeLog.length,
      queryHistory: queryHistory.slice(),
      selectedTable
    };
  }, [changeLog.length, dirty, fileSize, queryHistory, selectedTable]);

  const undoLastChange = React.useCallback(() => {
    const SQL = sqlRef.current;
    const snapshot = undoState;
    if (!SQL || !snapshot) return;
    try {
      dbRef.current?.close();
      const bytes = new Uint8Array(snapshot.bytes.byteLength);
      bytes.set(snapshot.bytes);
      const db = new SQL.Database(bytes);
      dbRef.current = db;
      const nextTables = getSqliteTables(db);
      const nextSelected = chooseSqliteDefaultTable(nextTables, snapshot.selectedTable);
      setTables(nextTables);
      setObjects(getSqliteObjects(db));
      setPragmaRows(getSqlitePragmaRows(db));
      setSelectedTable(nextSelected);
      setChangeLog((previous) => previous.slice(0, snapshot.changeLogLength));
      setQueryHistory(snapshot.queryHistory);
      setDirty(snapshot.dirty);
      setUndoState(null);
      setQueryResult(sqliteEmptyDataSet(t.last_change_undone));
      setQueryError("");
      setEditing(null);
      setCreating(null);
      setSelectedCell(null);
      setCellEditOpen(false);
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  }, [english, undoState]);

  const resizeSqliteColumn = React.useCallback((column: string, width: number) => {
    setColumnWidths((current) => ({
      ...current,
      [sqliteColumnKey(column)]: Math.max(64, Math.min(560, Math.round(width)))
    }));
  }, [sqliteColumnKey]);

  const beginSqliteColumnResize = React.useCallback((event: React.PointerEvent<HTMLSpanElement>, column: string, width: number) => {
    event.preventDefault();
    event.stopPropagation();
    const startX = event.clientX;
    const move = (pointerEvent: PointerEvent) => resizeSqliteColumn(column, width + pointerEvent.clientX - startX);
    const finish = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", finish);
      document.body.classList.remove("sqlite-column-resizing");
    };
    document.body.classList.add("sqlite-column-resizing");
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", finish, { once: true });
  }, [resizeSqliteColumn]);

  const persistSqliteSession = React.useCallback(async (options: {
    name: string;
    size: number;
    shm: boolean;
    isDirty: boolean;
    changes: SqliteChangeLog[];
    baseline?: Uint8Array;
    working?: Uint8Array;
  }, storageGeneration = getToolSessionGeneration()) => {
    const source = sourceDatabaseRef.current;
    const wal = sourceWalRef.current;
    if (!source || storageGeneration !== getToolSessionGeneration()) return;
    const request = ++sessionWriteRef.current;
    const isCurrent = () => request === sessionWriteRef.current && sourceDatabaseRef.current === source &&
      storageGeneration === getToolSessionGeneration();
    const baseline = options.baseline && !sqliteBytesEqual(options.baseline, source) ? options.baseline : undefined;
    const working = options.isDirty ? options.working : undefined;
    const storedBytes = source.byteLength + (wal?.byteLength ?? 0) + (baseline?.byteLength ?? 0) + (working?.byteLength ?? 0);
    if (storedBytes > SQLITE_SESSION_LIMIT) {
      setSessionStatus("too-large");
      await removeToolSession("sqlite", storageGeneration).catch(() => undefined);
      return;
    }
    try {
      const saved = await writeToolSession<SqliteStoredSession>("sqlite", {
        version: 2,
        fileName: options.name,
        fileSize: options.size,
        sourceDatabase: copySqliteArrayBuffer(source),
        wal: wal?.byteLength ? copySqliteArrayBuffer(wal) : undefined,
        baselineDatabase: baseline ? copySqliteArrayBuffer(baseline) : undefined,
        workingDatabase: working ? copySqliteArrayBuffer(working) : undefined,
        hasShm: options.shm,
        dirty: options.isDirty,
        changeLog: options.changes
      }, storageGeneration);
      if (saved && isCurrent()) setSessionStatus("saved");
    } catch {
      if (!isCurrent()) return;
      setSessionStatus("error");
      await removeToolSession("sqlite", storageGeneration).catch(() => undefined);
    }
  }, []);

  React.useEffect(() => {
    if (!dirty || !changeLog.length || !fileName || !dbRef.current) return;
    const storageGeneration = getToolSessionGeneration();
    const timer = window.setTimeout(() => {
      const db = dbRef.current;
      if (!db || storageGeneration !== getToolSessionGeneration()) return;
      const exported = db.export();
      const working = new Uint8Array(exported.byteLength);
      working.set(exported);
      void persistSqliteSession({ name: fileName, size: fileSize, shm: hasShm, isDirty: true, changes: changeLog, baseline: originalBytes ?? sourceDatabaseRef.current ?? undefined, working }, storageGeneration);
    }, 500);
    return () => window.clearTimeout(timer);
  }, [changeLog, dirty, fileName, fileSize, hasShm, originalBytes, persistSqliteSession]);

  const clearSqliteWorkspace = React.useCallback(() => {
    clearAnalysisResult("sqlite");
    setSkippedInputCount(0);
    sqliteFileRequestRef.current += 1;
    forensicTaskRef.current?.abort();
    forensicTaskRef.current = null;
    dbRef.current?.close();
    dbRef.current = null;
    sourceDatabaseRef.current = null;
    sourceWalRef.current = null;
    setFileName("");
    setFileSize(0);
    setWalInfo(null);
    setHasShm(false);
    setForensicAnalysis(null);
    setForensicLoading(false);
    setSessionStatus("");
    setOriginalBytes(null);
    setTables([]);
    setObjects([]);
    setPragmaRows([]);
    setSelectedTable("");
    setColumns([]);
    setIndexes([]);
    setData(sqliteEmptyDataSet());
    setQueryResult(sqliteEmptyDataSet());
    setQueryError("");
    setSql("SELECT name, type, sql FROM sqlite_master ORDER BY type, name;");
    setChangeLog([]);
    setQueryHistory([]);
    setDirty(false);
    setEditingEnabled(false);
    setUndoState(null);
    setColumnWidths({});
    setError("");
    setSqliteDropActive(false);
    resetSqliteViewState();
    void removeToolSession("sqlite").catch(() => undefined);
  }, [resetSqliteViewState, setQueryHistory]);

  const confirmDiscardBefore = React.useCallback((action: () => void) => {
    if (!dirty) {
      action();
      return;
    }
    modalApi.confirm({
      title: t.discard_unexported_changes,
      content: t.the_current_sqlite_changes_cannot_be_recovered_after_continuing,
      okText: t.continue,
      cancelText: t.cancelEdit,
      okButtonProps: { danger: true },
      onOk: action
    });
  }, [dirty, english, modalApi, t.cancelEdit]);

  const openSqliteSource = React.useCallback(async (input: {
    name: string;
    size: number;
    database: Uint8Array;
    wal: Uint8Array | null;
    shm: boolean;
    files?: File[];
    baseline?: Uint8Array | null;
    working?: Uint8Array | null;
    restoredDirty?: boolean;
    restoredChanges?: SqliteChangeLog[];
    persist?: boolean;
  }) => {
    if (!active) return;
    const openRequestId = ++sqliteOpenRequestRef.current;
    const storageGeneration = getToolSessionGeneration();
    sessionWriteRef.current++;
    forensicTaskRef.current?.abort();
    const controller = new AbortController();
    forensicTaskRef.current = controller;
    setForensicLoading(true);
    setSessionStatus("");
    setError("");
    const startedAt = new Date().toISOString();
    try {
      const databaseForWorker = copySqliteArrayBuffer(input.database);
      const walForWorker = input.wal?.byteLength ? copySqliteArrayBuffer(input.wal) : undefined;
      const transfer: Transferable[] = [databaseForWorker];
      if (walForWorker) transfer.push(walForWorker);
      const forensicPromise = runWorkerTask<{ database: ArrayBuffer; wal?: ArrayBuffer }, SqliteForensicAnalysis>({
        createWorker: () => new Worker(new URL("../features/sqlite/sqlite-forensic.worker.ts", import.meta.url), { type: "module" }),
        request: { database: databaseForWorker, wal: walForWorker },
        transfer,
        signal: controller.signal,
        timeoutMs: 120000
      });
      const sqlPromise = sqlRef.current ? Promise.resolve(sqlRef.current) : initSqlJs({ locateFile: () => sqlWasmUrl });
      const [SQL, analysis] = await Promise.all([sqlPromise, forensicPromise]);
      if (controller.signal.aborted || storageGeneration !== getToolSessionGeneration()) return;
      if (openRequestId !== sqliteOpenRequestRef.current) return;
      sqlRef.current = SQL;

      let baseline = input.baseline?.byteLength ? input.baseline : input.database;
      if (!input.baseline?.byteLength && input.wal?.byteLength && analysis.wal?.info.committedFrames) baseline = applySqliteWal(input.database, input.wal).bytes;
      const baselineCopy = new Uint8Array(baseline.byteLength);
      baselineCopy.set(baseline);
      const databaseBytes = input.working?.byteLength ? input.working : baselineCopy;
      dbRef.current?.close();
      const db = new SQL.Database(databaseBytes);
      dbRef.current = db;
      const nextTables = getSqliteTables(db);
      const nextObjects = getSqliteObjects(db);
      const nextPragmas = getSqlitePragmaRows(db);
      const recoverySchemas = nextTables
        .filter((table) => table.type === "table")
        .map((table) => {
          try {
            return { table: table.name, columns: getSqliteColumns(db, table.name).map((column) => ({ name: column.name, type: column.type })) };
          } catch {
            return { table: table.name, columns: [] };
          }
        })
        .filter((schema) => schema.columns.length > 0);
      const annotatedForensicAnalysis: SqliteForensicAnalysis = {
        ...analysis,
        recoveredRecords: annotateSqliteRecoveredRecords(analysis.recoveredRecords ?? [], recoverySchemas)
      };

      const sourceCopy = new Uint8Array(input.database.byteLength);
      sourceCopy.set(input.database);
      sourceDatabaseRef.current = sourceCopy;
      if (input.wal?.byteLength) {
        const walCopy = new Uint8Array(input.wal.byteLength);
        walCopy.set(input.wal);
        sourceWalRef.current = walCopy;
      } else {
        sourceWalRef.current = null;
      }
      setFileName(input.name);
      setFileSize(input.size);
      setWalInfo(analysis.wal?.info ?? null);
      setHasShm(input.shm);
      setForensicAnalysis(annotatedForensicAnalysis);
      const envelope = buildSqliteEnvelope(annotatedForensicAnalysis, {
        name: input.name,
        size: input.size,
        wal: Boolean(input.wal?.byteLength),
        startedAt,
        completedAt: new Date().toISOString()
      });
      if (input.files) envelope.source = input.files.map(describeEvidenceFile);
      publishAnalysisResult("sqlite", envelope, input.files);
      setOriginalBytes(baselineCopy);
      setTables(nextTables);
      setObjects(nextObjects);
      setPragmaRows(nextPragmas);
      setSelectedTable(chooseSqliteDefaultTable(nextTables));
      resetSqliteViewState();
      setDirty(Boolean(input.restoredDirty));
      setChangeLog(input.restoredChanges ?? []);
      setQueryHistory([]);
      setQueryResult(sqliteEmptyDataSet());
      setQueryError("");
      setEditingEnabled(false);
      setSqlitePage("data");
      if (input.persist !== false) {
        void persistSqliteSession({ name: input.name, size: input.size, shm: input.shm, isDirty: false, changes: [], baseline: baselineCopy }, storageGeneration);
      } else {
        setSessionStatus("saved");
      }
    } catch (caught) {
      if (controller.signal.aborted || openRequestId !== sqliteOpenRequestRef.current || storageGeneration !== getToolSessionGeneration()) return;
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      dbRef.current?.close();
      dbRef.current = null;
      sourceDatabaseRef.current = null;
      sourceWalRef.current = null;
      setError(caught instanceof Error ? caught.message : String(caught));
      setFileName("");
      setFileSize(0);
      setWalInfo(null);
      setHasShm(false);
      setForensicAnalysis(null);
      clearAnalysisResult("sqlite");
      setTables([]);
      setObjects([]);
      setPragmaRows([]);
      setSelectedTable("");
      setData(sqliteEmptyDataSet());
      setOriginalBytes(null);
      setChangeLog([]);
      setQueryHistory([]);
      setQueryResult(sqliteEmptyDataSet());
      setQueryError("");
      setDirty(false);
      setSessionStatus("");
      resetSqliteViewState();
    } finally {
      controller.abort();
      if (forensicTaskRef.current === controller) {
        forensicTaskRef.current = null;
        setForensicLoading(false);
      }
    }
  }, [active, persistSqliteSession, resetSqliteViewState]);

  const handleFiles = async (files: File[]) => {
    if (!active || !files.length) return;
    const requestId = ++sqliteFileRequestRef.current;
    const storageGeneration = getToolSessionGeneration();
    const isCurrent = () => requestId === sqliteFileRequestRef.current && storageGeneration === getToolSessionGeneration();
    forensicTaskRef.current?.abort();
    setSkippedInputCount(0);
    const group = selectSqliteInputFiles(files);
    if (!group) { setError(t.select_the_sqlite_database_together_with_its_wal_shm_files); return; }
    const { database: databaseFile, wal: walFile, shm: shmFile } = group;
    const selected = filesForSqliteGroup(group);
    const totalSize = selected.reduce((total, file) => total + file.size, 0);
    if (databaseFile.size > SQLITE_DATABASE_LIMIT || totalSize > SQLITE_INPUT_LIMIT) {
      setSqliteDropActive(false);
      setError(databaseFile.size > SQLITE_DATABASE_LIMIT
        ? (t.the_sqlite_database_exceeds_the_256_mib_browser_limit)
        : (t.the_selected_sqlite_files_exceed_the_320_mib_combined_limit));
      return;
    }
    setSqliteDropActive(false);
    try {
      const database = new Uint8Array(await databaseFile.arrayBuffer());
      if (!isCurrent()) return;
      const wal = walFile ? new Uint8Array(await walFile.arrayBuffer()) : null;
      if (!isCurrent()) return;
      setSkippedInputCount(new Set(files).size - selected.length);
      await openSqliteSource({
        name: databaseFile.name,
        size: totalSize,
        database,
        wal,
        shm: Boolean(shmFile),
        files: [databaseFile, ...(walFile ? [walFile] : [])]
      });
    } catch (caught) {
      if (isCurrent()) {
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    }
  };

  const requestFiles = (files: File[]) => {
    if (!active) return;
    if (inputRef.current) inputRef.current.value = "";
    confirmDiscardBefore(() => void handleFiles(files));
  };

  const requestFilesRef = React.useRef(requestFiles);
  requestFilesRef.current = requestFiles;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("sqlite");
      if (handoff) {
        restoreStartedRef.current = true;
        requestFilesRef.current([handoff.file, ...(handoff.companionFiles ?? [])]);
      }
    };
    consume();
    return subscribeToolHandoff("sqlite", consume);
  }, [active]);

  React.useEffect(() => {
    if (restoreStartedRef.current) return;
    restoreStartedRef.current = true;
    void (async () => {
      const restoreRequestId = sqliteFileRequestRef.current;
      const storageGeneration = getToolSessionGeneration();
      const { value: session, error: restoreError } = await readToolSessionResult<SqliteStoredSession>("sqlite");
      if (sqliteFileRequestRef.current !== restoreRequestId || storageGeneration !== getToolSessionGeneration() || dbRef.current) return;
      if (restoreError) {
        setSessionStatus("error");
        setError(t.the_saved_sqlite_workspace_could_not_be_restored);
        return;
      }
      if (!session) return;
      if (session.version !== 2) {
        await removeToolSession("sqlite", storageGeneration).catch(() => undefined);
        return;
      }
      await openSqliteSource({
        name: session.fileName,
        size: session.fileSize,
        database: new Uint8Array(session.sourceDatabase),
        wal: session.wal ? new Uint8Array(session.wal) : null,
        shm: session.hasShm,
        baseline: session.baselineDatabase
          ? new Uint8Array(session.baselineDatabase)
          : !session.dirty && session.workingDatabase
            ? new Uint8Array(session.workingDatabase)
            : null,
        working: session.workingDatabase ? new Uint8Array(session.workingDatabase) : null,
        restoredDirty: session.dirty,
        restoredChanges: session.changeLog,
        persist: false
      });
    })();
  }, [openSqliteSource]);

  const discardSqliteChanges = async () => {
    if (!originalBytes) return;
    try {
      const SQL = sqlRef.current ?? await initSqlJs({ locateFile: () => sqlWasmUrl });
      sqlRef.current = SQL;
      dbRef.current?.close();
      const sourceBytes = new Uint8Array(originalBytes.byteLength);
      sourceBytes.set(originalBytes);
      const db = new SQL.Database(sourceBytes);
      dbRef.current = db;
      const nextTables = getSqliteTables(db);
      const nextObjects = getSqliteObjects(db);
      const nextPragmas = getSqlitePragmaRows(db);
      const nextSelected = chooseSqliteDefaultTable(nextTables, selectedTable);
      setTables(nextTables);
      setObjects(nextObjects);
      setPragmaRows(nextPragmas);
      setSelectedTable(nextSelected);
      resetSqliteViewState();
      setSelectedTable(nextSelected);
      setDirty(false);
      setChangeLog([]);
      setQueryResult(sqliteEmptyDataSet("Reverted to original database"));
      setQueryError("");
      setError("");
      void persistSqliteSession({ name: fileName, size: fileSize, shm: hasShm, isDirty: false, changes: [], baseline: sourceBytes });
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const startEdit = (rowIndex: number) => {
    const rowid = data.rowids[rowIndex];
    if (!data.editable || typeof rowid !== "number") return;
    setEditing({
      rowIndex,
      rowid,
      values: Object.fromEntries(data.columns.map((column, index) => [column, editableSqliteValue(data.values[rowIndex]?.[index] ?? null)]))
    });
  };

  const saveEdit = () => {
    const db = dbRef.current;
    if (!db || !activeTable || !editing) return;
    try {
      const undo = createUndoSnapshot();
      const assignments = data.columns.map((column) => `${quoteSqlIdentifier(column)} = ?`).join(", ");
      const before = Object.fromEntries(data.columns.map((column, index) => [column, displaySqliteValue(data.values[editing.rowIndex]?.[index] ?? null)]));
      const after = Object.fromEntries(data.columns.map((column) => [column, editing.values[column] ?? ""]));
      const changedColumns = data.columns.filter((column) => before[column] !== after[column]);
      const params = data.columns.map((column, index) => coerceSqliteEditValue(data.values[editing.rowIndex]?.[index] ?? null, editing.values[column] ?? ""));
      const rowidIdentifier = sqliteInternalRowidIdentifier(columns);
      if (!rowidIdentifier) throw new Error(t.this_table_has_no_safe_internal_row_identifier_and_is_read_only);
      db.run(`UPDATE ${quoteSqlIdentifier(activeTable.name)} SET ${assignments} WHERE ${quoteSqlIdentifier(rowidIdentifier)} = ?`, [...params, editing.rowid]);
      setUndoState(undo);
      appendChange({
        action: "row-update",
        table: activeTable.name,
        rowid: editing.rowid,
        before: JSON.stringify(before),
        after: JSON.stringify(after),
        detail: changedColumns.length ? `Updated ${changedColumns.join(", ")}` : "Saved row without visible value changes"
      });
      setEditing(null);
      setDirty(true);
      refreshTables(activeTable.name);
      refreshSelectedTable();
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const saveSelectedCell = () => {
    const db = dbRef.current;
    if (!db || !activeTable || !selectedCell || !data.editable || typeof selectedCell.rowid !== "number") return;
    try {
      const undo = createUndoSnapshot();
      const nextValue = coerceSqliteEditValue(selectedCell.value, selectedCellDraft);
      const before = displaySqliteValue(selectedCell.value);
      const after = displaySqliteValue(nextValue);
      const rowidIdentifier = sqliteInternalRowidIdentifier(columns);
      if (!rowidIdentifier) throw new Error(t.this_table_has_no_safe_internal_row_identifier_and_is_read_only);
      db.run(`UPDATE ${quoteSqlIdentifier(activeTable.name)} SET ${quoteSqlIdentifier(selectedCell.column)} = ? WHERE ${quoteSqlIdentifier(rowidIdentifier)} = ?`, [nextValue, selectedCell.rowid]);
      setUndoState(undo);
      appendChange({
        action: "cell-update",
        table: activeTable.name,
        rowid: selectedCell.rowid,
        column: selectedCell.column,
        before,
        after,
        detail: `Updated ${selectedCell.column} from ${limitReportText(before, 220)} to ${limitReportText(after, 220)}`
      });
      setSelectedCell({ ...selectedCell, value: nextValue });
      setCellEditOpen(false);
      setDirty(true);
      refreshTables(activeTable.name);
      refreshSelectedTable();
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const startCreate = () => {
    if (!activeTable || activeTable.type !== "table" || !columns.length) return;
    setCreating(Object.fromEntries(columns.map((column) => [column.name, ""])));
    setEditing(null);
  };

  const saveCreate = () => {
    const db = dbRef.current;
    if (!db || !activeTable || !creating) return;
    try {
      const undo = createUndoSnapshot();
      const insertColumns = columns.filter((column) => column.name && !(column.primaryKey && !creating[column.name]?.trim()));
      const names = insertColumns.map((column) => quoteSqlIdentifier(column.name)).join(", ");
      const placeholders = insertColumns.map(() => "?").join(", ");
      const params = insertColumns.map((column) => coerceSqliteColumnValue(column, creating[column.name] ?? ""));
      db.run(
        insertColumns.length
          ? `INSERT INTO ${quoteSqlIdentifier(activeTable.name)} (${names}) VALUES (${placeholders})`
          : `INSERT INTO ${quoteSqlIdentifier(activeTable.name)} DEFAULT VALUES`,
        params
      );
      setUndoState(undo);
      appendChange({
        action: "row-insert",
        table: activeTable.name,
        rowid: null,
        after: JSON.stringify(creating),
        detail: `Inserted row with ${insertColumns.length || 0} explicit column value(s)`
      });
      setCreating(null);
      setDirty(true);
      refreshTables(activeTable.name);
      refreshSelectedTable();
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const deleteRow = (rowIndex: number) => {
    const db = dbRef.current;
    const rowid = data.rowids[rowIndex];
    if (!db || !activeTable || !data.editable || typeof rowid !== "number") return;
    try {
      const undo = createUndoSnapshot();
      const before = Object.fromEntries(data.columns.map((column, index) => [column, displaySqliteValue(data.values[rowIndex]?.[index] ?? null)]));
      const rowidIdentifier = sqliteInternalRowidIdentifier(columns);
      if (!rowidIdentifier) throw new Error(t.this_table_has_no_safe_internal_row_identifier_and_is_read_only);
      db.run(`DELETE FROM ${quoteSqlIdentifier(activeTable.name)} WHERE ${quoteSqlIdentifier(rowidIdentifier)} = ?`, [rowid]);
      setUndoState(undo);
      appendChange({
        action: "row-delete",
        table: activeTable.name,
        rowid,
        before: JSON.stringify(before),
        detail: `Deleted rowid ${rowid}`
      });
      setDirty(true);
      setEditing(null);
      setCreating(null);
      refreshTables(activeTable.name);
      refreshSelectedTable();
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const runQuery = () => {
    const db = dbRef.current;
    if (!db) return;
    if (queryMutating && !editingEnabled) {
      setQueryError(t.enable_edit_mode_before_running_a_modifying_statement);
      return;
    }
    setQueryError("");
    try {
      const undo = queryMutating ? createUndoSnapshot() : null;
      const result = runSqliteQuery(db, sql);
      const trimmedSql = sql.trim();
      const mutating = sqliteSqlIsMutating(trimmedSql);
      setQueryResult(result);
      setQueryHistory((previous) => [
        {
          id: `${Date.now()}-${previous.length + 1}`,
          at: new Date().toISOString(),
          sql: trimmedSql,
          rows: result.values.length,
          columns: result.columns.length,
          mutating,
          message: result.message
        },
        ...previous.filter((entry) => entry.sql !== trimmedSql)
      ].slice(0, 30));
      if (mutating) {
        setUndoState(undo);
        setDirty(true);
        appendChange({
          action: "sql-execute",
          table: activeTable?.name ?? "",
          rowid: null,
          detail: limitReportText(trimmedSql, 1200)
        });
        refreshTables(activeTable?.name);
        refreshSelectedTable();
      }
    } catch (caught) {
      setQueryResult(sqliteEmptyDataSet());
      setQueryError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const exportDatabase = () => {
    const db = dbRef.current;
    if (!db) return;
    const exported = db.export();
    const base = fileName.replace(/\.(db|sqlite|sqlite3)$/i, "") || "database";
    const bytes = new Uint8Array(exported.byteLength);
    bytes.set(exported);
    downloadBlob(`${base}-forensicspp.sqlite`, new Blob([bytes.buffer], { type: "application/vnd.sqlite3" }));
    const savedBytes = new Uint8Array(bytes.byteLength);
    savedBytes.set(bytes);
    setOriginalBytes(savedBytes);
    setDirty(false);
    setUndoState(null);
    void persistSqliteSession({ name: fileName, size: fileSize, shm: hasShm, isDirty: false, changes: changeLog, baseline: savedBytes });
  };

  const exportChangeLog = () => {
    const db = dbRef.current;
    const exported = db ? db.export() : null;
    const currentBytes = exported ? new Uint8Array(exported) : new Uint8Array();
    const payload = {
      generatedAt: new Date().toISOString(),
      source: {
        fileName,
        fileSize
      },
      current: db ? {
        size: currentBytes.byteLength,
        dirty
      } : null,
      tables: tables.map((table) => ({
        name: table.name,
        type: table.type,
        rows: table.rows,
        columns: table.columns
      })),
      queryHistory,
      changes: changeLog
    };
    downloadTextFile(`sqlite-change-log-${Date.now()}.json`, JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
  };

  const copyDataCsv = (target: SqliteDataSet) => void copyText(sqliteRowsToCsv(target.columns, target.values));
  const downloadDataCsv = (target: SqliteDataSet, name: string) => downloadTextFile(`${name}-${Date.now()}.csv`, sqliteRowsToCsv(target.columns, target.values), "text/csv;charset=utf-8");
  const exportCurrentTable = () => {
    const db = dbRef.current;
    if (!db || !activeTable) return;
    try {
      const exported = loadSqliteTableRowsForExport(db, activeTable, columns, tableFilter, sortColumn, sortDirection, 50000, tableFilterColumn);
      downloadDataCsv(exported, activeTable.name);
      if (exported.message.includes("capped")) {
        messageApi.info(t.csv_export_is_capped_at_50_000_rows, 4);
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };
  const copySqliteRow = (target: SqliteDataSet, row: SqliteValue[]) => {
    const values = target.columns.map((_, index) => displaySqliteValue(row[index] ?? null));
    const payload = new Set(target.columns).size === target.columns.length
      ? Object.fromEntries(target.columns.map((column, index) => [column, values[index]]))
      : { columns: target.columns, values };
    void copyText(JSON.stringify(payload, null, 2));
  };
  const copySelectedRow = () => {
    const rowJson = sqliteSelectedRowJson(data, selectedCell);
    if (rowJson) void copyText(rowJson);
  };
  const downloadSelectedCell = () => {
    if (!selectedCell || !activeTable) return;
    const safeColumn = selectedCell.column.replace(/[^\w.-]+/g, "_") || "cell";
    const rowPart = selectedCell.rowid == null ? `row-${selectedCell.rowIndex + 1}` : `rowid-${selectedCell.rowid}`;
    if (selectedCell.value instanceof Uint8Array) {
      const copy = new Uint8Array(selectedCell.value.byteLength);
      copy.set(selectedCell.value);
      const extension = sqliteValueExportExtension(selectedCell.value);
      downloadBlob(`${activeTable.name}-${rowPart}-${safeColumn}.${extension}`, new Blob([copy.buffer], { type: "application/octet-stream" }));
      return;
    }
    downloadTextFile(`${activeTable.name}-${rowPart}-${safeColumn}.txt`, displaySqliteValue(selectedCell.value), "text/plain;charset=utf-8");
  };
  const canGoNext = data.totalRows == null ? data.values.length >= limit : offset + limit < data.totalRows;
  const pageEnd = data.totalRows == null ? offset + data.values.length : Math.min(offset + limit, data.totalRows);
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = data.totalRows == null ? null : Math.max(1, Math.ceil(data.totalRows / limit));
  const applyTableFilter = () => {
    setTableFilter(tableFilterDraft.trim());
    setOffset(0);
  };
  const clearTableFilter = () => {
    setTableFilterDraft("");
    setTableFilter("");
    setOffset(0);
  };
  const toggleSqliteSort = (column: string) => {
    if (sortColumn === column) {
      setSortDirection((current) => current === "asc" ? "desc" : "asc");
    } else {
      setSortColumn(column);
      setSortDirection("asc");
    }
    setOffset(0);
  };
  const sqliteColumnWidths = React.useMemo(
    () => data.columns.map((column) => columnWidths[sqliteColumnKey(column)] ?? sqliteColumnPreferredWidth(column)),
    [columnWidths, data.columns, sqliteColumnKey]
  );
  const sqliteQueryColumnWidths = React.useMemo(() => queryResult.columns.map((column) => sqliteColumnPreferredWidth(column)), [queryResult.columns]);
  const sqliteActionWidth = editingEnabled && data.editable ? 132 : 84;
  const sqliteDataMinWidth = sqliteActionWidth + sqliteColumnWidths.reduce((sum, width) => sum + width, 0);
  const sqliteQueryMinWidth = 64 + sqliteQueryColumnWidths.reduce((sum, width) => sum + width, 0);
  const jumpToColumn = (index: number) => {
    const scroller = dataScrollRef.current;
    const headers = scroller?.querySelector("thead tr")?.children;
    const header = headers?.[index + 1];
    if (!scroller || !header || !headers?.[0]) return;
    scroller.scrollLeft += header.getBoundingClientRect().left - headers[0].getBoundingClientRect().right;
  };
  const inspectedSource = active && rowInspection && (
    (sqlitePage === "data" && rowInspection.source === data)
    || (sqlitePage === "sql" && rowInspection.source === queryResult)
  ) ? rowInspection : null;
  React.useEffect(() => {
    if (rowInspection && !inspectedSource) setRowInspection(null);
  }, [rowInspection, inspectedSource]);
  const inspectedRow = inspectedSource?.source.values[inspectedSource.index];
  const selectedCellDisplay = selectedCell ? displaySqliteValue(selectedCell.value) : "";
  const selectedCellTextPreview = selectedCell ? previewText(sqliteValueBytes(selectedCell.value), 8000) || selectedCellDisplay : "";
  const selectedCellPreview = selectedCell && selectedCellPreviewMode === "hex"
    ? sqliteHexDump(selectedCell.value)
    : selectedCellTextPreview;
  const sqliteRowActions = t.waiting === "Waiting"
    ? { edit: "Edit", copy: "Copy", delete: "Del" }
    : { edit: "改", copy: "复制", delete: "删" };
  const sqliteLabels = React.useMemo(() => ({
    name: t.name,
    type: t.componentType,
    table: t.table,
    totalRows: english ? `${t.rows} Total` : `${t.rows}总数`,
    page: t.page,
    changes: t.changes,
    rows: t.rows_2,
    time: t.time,
    action: t.action,
    row: t.row,
    column: t.column,
    detail: t.detail,
    yes: t.yes_2,
    no: t.no_2,
    unique: t.unique,
    notNull: t.not_null,
    defaultValue: t.default
  }), [english, t.rows]);
  const sqliteObjectType = React.useCallback((type: string) => {
    if (english) return type;
    if (type === "table") return "表";
    if (type === "view") return "视图";
    if (type === "index") return "索引";
    if (type === "trigger") return "触发器";
    return type;
  }, [english]);
  const sqliteSessionLabel = sessionStatus === "saved"
    ? (t.saved_in_browser)
    : sessionStatus === "too-large"
      ? (t.too_large_for_automatic_restore)
      : sessionStatus === "error"
        ? (t.automatic_restore_unavailable)
        : "";
  const sqlitePageStatus = data.values.length
    ? `${data.values.length}${data.totalRows == null ? "" : `/${data.totalRows}`} ${sqliteLabels.rows}`
    : "--";
  return (
    <div className={`tool-grid sqlite-browser-grid sqlite-browser-simple ${hasSqliteDb ? "has-sqlite" : "empty-sqlite"}`}>
      {messageContextHolder}
      {modalContextHolder}
      <SqliteRowInspector t={t} title={inspectedSource ? `${t.sqliteInspectRow} · ${t.row} ${inspectedSource.position}` : t.sqliteInspectRow}
        columns={inspectedSource?.source.columns ?? []} row={inspectedRow}
        onCopy={() => { if (inspectedSource && inspectedRow) copySqliteRow(inspectedSource.source, inspectedRow); }}
        onClose={() => setRowInspection(null)} />
      <div className="tool-panel wide-panel sqlite-source-panel">
        <PanelTitle title={t.sqlite_database} />
        <input className="hidden-file-input" ref={inputRef} type="file" multiple aria-hidden="true" tabIndex={-1} onChange={(event) => { const files = Array.from(event.currentTarget.files ?? []); event.currentTarget.value = ""; requestFiles(files); }} />
        <div className={`desktop-drop-zone ${isSqliteDropActive ? "active" : ""}`} role="button" tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}
          onDragOver={(event) => { event.preventDefault(); setSqliteDropActive(true); }} onDragLeave={() => setSqliteDropActive(false)}
          onDrop={(event) => { event.preventDefault(); setSqliteDropActive(false); requestFiles(Array.from(event.dataTransfer.files ?? [])); }}>
          <strong>{fileName || t.dropFileTitle}</strong>
          <span>{hasSqliteDb ? `${formatBytes(fileSize)} · ${tables.length} ${t.sqliteTables}${walInfo ? ` · WAL ${walInfo.committedFrames}/${walInfo.frames}, ${t.checksum_verified}${walInfo.invalidFrame ? `, ${english ? `frame ${walInfo.invalidFrame} ignored` : `第 ${walInfo.invalidFrame} 帧已忽略`}` : ""}` : ""}${hasShm ? ` · ${t.shm_detected}` : ""}${sqliteSessionLabel ? ` · ${sqliteSessionLabel}` : ""}` : (forensicLoading ? (t.opening_database_and_checking_pages) : (t.select_the_database_and_optional_wal_shm_files_together))}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" loading={forensicLoading} disabled={forensicLoading} onClick={() => inputRef.current?.click()}>{t.sqliteOpenFile}</AButton>
          {forensicLoading && <AButton variant="outlined" icon={<StopOutlined aria-hidden="true" />} onClick={() => forensicTaskRef.current?.abort()}>{t.cancelEdit}</AButton>}
          <AButton variant="outlined" disabled={!dbRef.current} onClick={exportDatabase}>{t.sqliteExportDb}</AButton>
          <AButton variant="text" disabled={!hasSqliteDb && !error} onClick={() => confirmDiscardBefore(clearSqliteWorkspace)}>{t.clear}</AButton>
        </div>
        {error && <ErrorNotice message={error} />}
        {skippedInputCount > 0 && <p className="tool-storage-note sqlite-skipped-inputs" role="status">{t.sqliteSkippedInputs.replace("{count}", String(skippedInputCount))}</p>}
      </div>

      {hasSqliteDb && <div className="sqlite-admin-shell wide-panel">
        <aside className="tool-panel sqlite-table-browser-panel">
          <div className="panel-heading-row"><PanelTitle title={fileName || t.sqliteTables} /><span className="status-pill">{visibleTables.length}/{tables.length}</span></div>
          <input className="text-input" aria-label={t.search_tables_and_views} value={tableSearch} onChange={(event) => setTableSearch(event.currentTarget.value)} placeholder={t.search_tables} />
          <div className="sqlite-simple-table-list">{visibleTables.map((table) => <button className={table.name === selectedTable ? "active" : ""} type="button" key={`${table.type}-${table.name}`} onClick={() => { setSelectedTable(table.name); setOffset(0); }}><strong>{table.name}</strong><span>{sqliteObjectType(table.type)} · {table.rows ?? "--"} {t.rows}</span></button>)}</div>
        </aside>

        <div className="sqlite-admin-main">
        <div className="sqlite-workspace-tabs-row">
          <ASegmentedGroup className="sqlite-page-tabs" value={sqlitePage} selects="single" aria-label={t.sqlite_workspace_pages}>
            <ASegmentedButton value="data" onClick={() => setSqlitePage("data")}>{t.browse}</ASegmentedButton>
            <ASegmentedButton value="schema" onClick={() => setSqlitePage("schema")}>{t.structure}</ASegmentedButton>
            <ASegmentedButton value="forensic" onClick={() => setSqlitePage("forensic")}>{t.forensics}</ASegmentedButton>
            <ASegmentedButton value="sql" onClick={() => setSqlitePage("sql")}>SQL</ASegmentedButton>
            <ASegmentedButton value="changes" onClick={() => setSqlitePage("changes")}>{t.changes}{dirty ? " *" : ""}</ASegmentedButton>
          </ASegmentedGroup>
          {(sqlitePage === "data" || sqlitePage === "sql") && <div className={`sqlite-edit-mode ${editingEnabled ? "active" : ""}`}><span><EditOutlined aria-hidden="true" />{t.edit_mode}</span><Switch size="small" aria-label={t.toggle_edit_mode} checked={editingEnabled} onChange={(checked) => { setEditingEnabled(checked); if (!checked) { setEditing(null); setCreating(null); setCellEditOpen(false); } }} /></div>}
        </div>

        {sqlitePage === "data" && <div className="sqlite-data-workspace">
          <div className="tool-panel sqlite-main-data-panel">
            <div className="panel-heading-row"><PanelTitle title={activeTable ? `${activeTable.name}` : t.sqliteData} /><span className="status-pill">{sqlitePageStatus}</span></div>
            <div className="sqlite-simple-controls">
              <div className="sqlite-filter-control">
                <ASelect
                  className="sqlite-filter-column-select"
                  aria-label={t.filter_column}
                  value={tableFilterColumn}
                  onChange={(value) => { setTableFilterColumn(String(value)); if (tableFilter) setOffset(0); }}
                  options={[
                    { value: "", label: t.all_columns },
                    ...columns.map((column) => ({ value: column.name, label: column.name }))
                  ]}
                />
                <input className="text-input" aria-label={t.filter_current_table_rows} value={tableFilterDraft} onChange={(event) => setTableFilterDraft(event.currentTarget.value)} onKeyDown={(event) => { if (event.key === "Enter") applyTableFilter(); }} placeholder={t.filter_rows} />
                <AButton variant="filled" icon={<SearchOutlined aria-hidden="true" />} disabled={!tableFilterDraft.trim() && !tableFilter} onClick={applyTableFilter}>{t.filter}</AButton>
                {tableFilter && <AButton variant="text" onClick={clearTableFilter}>{t.clear}</AButton>}
              </div>
              <label className="sqlite-page-size-control"><span>{t.rows}</span><ASelect aria-label={t.rows_per_page} value={limit} onChange={(value) => { setLimit(Number(value)); setOffset(0); }} options={[50, 100, 250, 500].map((value) => ({ value, label: String(value) }))} /></label>
              {data.columns.length > 1 && <ASelect className="sqlite-jump-column" aria-label={t.sqliteJumpColumn}
                placeholder={t.sqliteJumpColumn} value={null} showSearch optionFilterProp="label"
                options={data.columns.map((column, index) => ({ value: index, label: column }))}
                onChange={(value) => jumpToColumn(Number(value))} />}
              <AButton variant="outlined" disabled={!data.values.length} onClick={() => copyDataCsv(data)}>{t.copyCsv}</AButton>
              <AButton variant="outlined" disabled={!activeTable} onClick={exportCurrentTable}>{t.sqliteDownloadTable}</AButton>
              <AButton variant="outlined" disabled={!editingEnabled || !data.editable} onClick={startCreate}>{t.sqliteNewRow}</AButton>
            </div>
            <div className="table-scroll sqlite-data-scroll" ref={dataScrollRef}>
              {data.columns.length ? <table className="data-table sqlite-data-table sqlite-browse-table" style={{ "--sqlite-table-width": `${sqliteDataMinWidth}px`, "--sqlite-action-width": `${sqliteActionWidth}px` } as React.CSSProperties}>
                <colgroup><col className="sqlite-action-col" />{data.columns.map((column, index) => <col className="sqlite-value-col" style={{ width: sqliteColumnWidths[index] }} key={column} />)}</colgroup>
                <thead><tr><th className="sqlite-action-cell">{t.commandGroupActions}</th>{data.columns.map((column, index) => <th className={sortColumn === column ? "is-sorted" : ""} key={column} title={column}><button className="sqlite-column-sort" type="button" onClick={() => toggleSqliteSort(column)} aria-label={`${t.sort_by} ${column}${sortColumn === column ? `, ${sortDirection}` : ""}`}><span className="sqlite-column-label">{column}</span>{sortColumn === column ? (sortDirection === "asc" ? <CaretUpOutlined aria-hidden="true" /> : <CaretDownOutlined aria-hidden="true" />) : null}</button><span className="sqlite-column-resizer" role="separator" aria-label={`${t.resize} ${column}`} aria-orientation="vertical" tabIndex={0} onPointerDown={(event) => beginSqliteColumnResize(event, column, sqliteColumnWidths[index])} onDoubleClick={(event) => { event.stopPropagation(); resizeSqliteColumn(column, sqliteColumnPreferredWidth(column)); }} onKeyDown={(event) => { if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return; event.preventDefault(); resizeSqliteColumn(column, sqliteColumnWidths[index] + (event.key === "ArrowRight" ? 12 : -12) * (event.shiftKey ? 3 : 1)); }} /></th>)}</tr></thead>
                <tbody>{data.values.map((row, rowIndex) => <tr key={`${data.rowids[rowIndex] ?? rowIndex}`}>
                  <td className="sqlite-action-cell"><div className="button-row compact-buttons sqlite-row-action-buttons">
                    <AButton variant="text" icon={<FileSearchOutlined aria-hidden="true" />} aria-label={`${t.sqliteInspectRow} ${offset + rowIndex + 1}`} title={t.sqliteInspectRow} onClick={() => setRowInspection({ source: data, index: rowIndex, position: offset + rowIndex + 1 })} />
                    <AButton variant="text" icon={<CopyOutlined aria-hidden="true" />} aria-label={sqliteRowActions.copy} title={sqliteRowActions.copy} onClick={() => copySqliteRow(data, row)} />
                    {editingEnabled && data.editable && <>
                      <AButton variant="text" icon={<EditOutlined aria-hidden="true" />} aria-label={sqliteRowActions.edit} title={sqliteRowActions.edit} onClick={() => startEdit(rowIndex)} />
                      <Popconfirm title={`${t.sqliteDeleteRow}: rowid ${data.rowids[rowIndex] ?? rowIndex + 1}?`} okText={t.sqliteDeleteRow} cancelText={t.cancelEdit} okButtonProps={{ danger: true }} onConfirm={() => deleteRow(rowIndex)}><AButton variant="text" danger icon={<DeleteOutlined aria-hidden="true" />} aria-label={sqliteRowActions.delete} title={sqliteRowActions.delete} /></Popconfirm>
                    </>}
                  </div></td>
                  {data.columns.map((column, columnIndex) => {
                    const value = row[columnIndex] ?? null;
                    const active = selectedCell?.rowIndex === rowIndex && selectedCell.columnIndex === columnIndex;
                    const inlineEditing = active && cellEditOpen;
                    return <td className={`${active ? "active-cell" : ""} ${inlineEditing ? "editing-cell" : ""}`} key={column} title={inlineEditing ? undefined : displaySqliteValue(value)} onClick={() => { if (!inlineEditing) setCellEditOpen(false); setSelectedCell({ rowIndex, columnIndex, column, rowid: data.rowids[rowIndex] ?? null, value }); }} onDoubleClick={() => {
                      setSelectedCell({ rowIndex, columnIndex, column, rowid: data.rowids[rowIndex] ?? null, value });
                      if (!editingEnabled) { messageApi.info(t.enable_edit_mode_first); return; }
                      if (!data.editable || typeof data.rowids[rowIndex] !== "number") { messageApi.warning(t.this_table_or_view_cannot_be_edited_directly); return; }
                      setSelectedCellDraft(editableSqliteValue(value));
                      setCellEditOpen(true);
                    }}>{inlineEditing ? <input autoFocus className="sqlite-inline-cell-editor" aria-label={`${t.edit} ${column}`} value={selectedCellDraft} onChange={(event) => setSelectedCellDraft(event.currentTarget.value)} onClick={(event) => event.stopPropagation()} onDoubleClick={(event) => event.stopPropagation()} onKeyDown={(event) => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); saveSelectedCell(); } else if (event.key === "Escape") { event.preventDefault(); setCellEditOpen(false); setSelectedCellDraft(editableSqliteValue(value)); } }} /> : displaySqliteValue(value)}</td>;
                  })}
                </tr>)}</tbody>
              </table> : <div className="empty-state">--</div>}
            </div>
            <div className="sqlite-pagination-row">
              <div className="sqlite-pagination-buttons">
                <AButton variant="outlined" icon={<DoubleLeftOutlined aria-hidden="true" />} aria-label={t.first_page} title={t.first_page} disabled={offset <= 0} onClick={() => setOffset(0)} />
                <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.previous_page} title={t.previous_page} disabled={offset <= 0} onClick={() => setOffset(Math.max(0, offset - limit))} />
              </div>
              <span>{data.values.length ? `${offset + 1}-${pageEnd}` : "0"} · {t.page} {currentPage}{totalPages ? ` / ${totalPages}` : ""}{t.s}</span>
              <div className="sqlite-pagination-buttons">
                <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.next_page} title={t.next_page} disabled={!canGoNext} onClick={() => setOffset(offset + limit)} />
                <AButton variant="outlined" icon={<DoubleRightOutlined aria-hidden="true" />} aria-label={t.last_page} title={t.last_page} disabled={!totalPages || currentPage >= totalPages} onClick={() => totalPages && setOffset((totalPages - 1) * limit)} />
              </div>
            </div>
          </div>

          {selectedCell && <div className="tool-panel sqlite-simple-cell-panel">
            <div className="panel-heading-row"><PanelTitle title={`${selectedCell.column}`} /><div className="button-row compact-buttons"><span className="status-pill">{selectedCell.rowid == null ? `row ${selectedCell.rowIndex + 1}` : `rowid ${selectedCell.rowid}`}</span>{selectedCell.value instanceof Uint8Array && <ASegmentedGroup value={selectedCellPreviewMode} selects="single" aria-label={t.cell_preview_format}><ASegmentedButton value="text" onClick={() => setSelectedCellPreviewMode("text")}>{t.text}</ASegmentedButton><ASegmentedButton value="hex" onClick={() => setSelectedCellPreviewMode("hex")}>Hex</ASegmentedButton></ASegmentedGroup>}</div></div>
            <InfoTable rows={[[t.componentType, sqliteValueKind(selectedCell.value)], [t.fileSize, formatBytes(sqliteValueSize(selectedCell.value))], ...(selectedCell.value instanceof Uint8Array ? [[t.signature, sqliteValueSignature(selectedCell.value)] as [string, string]] : [[t.httpHeaderValue, selectedCellDisplay || "--"] as [string, string]])]} />
            <AutoTextarea aria-label={t.selected_cell_value} className="single-textarea sqlite-cell-value" value={selectedCellPreview} readOnly />
            <div className="action-row"><AButton variant="outlined" onClick={() => void copyText(selectedCellPreview)}>{t.copy}</AButton><AButton variant="outlined" onClick={copySelectedRow}>{t.copy_row_json}</AButton><AButton variant="outlined" onClick={downloadSelectedCell}>{t.sqliteDownloadCell}</AButton></div>
          </div>}

          {editing && <div className="tool-panel sqlite-row-editor-panel"><PanelTitle title={`${t.editRow}: rowid ${editing.rowid}`} /><div className="sqlite-editor-fields">{data.columns.map((column) => <label key={column}>{column}<AutoTextarea className="single-textarea compact-textarea" value={editing.values[column] ?? ""} onChange={(event) => setEditing({ ...editing, values: { ...editing.values, [column]: event.currentTarget.value } })} /></label>)}</div><div className="action-row"><AButton variant="filled" onClick={saveEdit}>{t.saveChanges}</AButton><AButton variant="text" onClick={() => setEditing(null)}>{t.cancelEdit}</AButton></div></div>}
          {creating && <div className="tool-panel sqlite-row-editor-panel"><PanelTitle title={t.sqliteNewRow} /><div className="sqlite-editor-fields">{columns.map((column) => <label key={column.name}>{column.name}<AutoTextarea className="single-textarea compact-textarea" value={creating[column.name] ?? ""} onChange={(event) => setCreating({ ...creating, [column.name]: event.currentTarget.value })} /></label>)}</div><div className="action-row"><AButton variant="filled" onClick={saveCreate}>{t.saveChanges}</AButton><AButton variant="text" onClick={() => setCreating(null)}>{t.cancelEdit}</AButton></div></div>}
        </div>}

        {sqlitePage === "sql" && <div className="tool-panel wide-panel sqlite-simple-sql-panel">
          <div className="panel-heading-row"><PanelTitle title={t.sqliteSql} />{queryMutating ? <Popconfirm disabled={!editingEnabled} title={t.run_this_modifying_sql_statement} okText={t.run} cancelText={t.cancelEdit} onConfirm={runQuery}><AButton variant="filled" danger disabled={!sql.trim() || !editingEnabled}>{t.runSql}</AButton></Popconfirm> : <AButton variant="filled" disabled={!sql.trim()} onClick={runQuery}>{t.runSql}</AButton>}</div>
          <details className="sqlite-query-examples">
            <summary>{t.query_examples}</summary>
            <div className="sqlite-template-list">{sqliteTemplates.slice(0, 6).map((template) => <button className="sqlite-template-item" type="button" key={template.label} onClick={() => { setSql(template.sql); setQueryError(""); }}><strong>{template.label}</strong><span>{template.detail}</span></button>)}</div>
          </details>
          <AutoTextarea className="single-textarea sqlite-query-input" aria-label={t.sqliteSql} value={sql} onChange={(event) => { setSql(event.currentTarget.value); setQueryError(""); }} />
          {queryError && <ErrorNotice message={queryError} />}
          <div className="panel-heading-row"><PanelTitle title={t.sqliteQueryResult} /><div className="button-row compact-buttons"><AButton variant="outlined" disabled={!queryResult.values.length} onClick={() => copyDataCsv(queryResult)}>{t.copyCsv}</AButton><AButton variant="outlined" disabled={!queryResult.columns.length} onClick={() => downloadDataCsv(queryResult, "sqlite-query")}>{t.exportCsv}</AButton>
            <AButton variant="text" disabled={!queryResult.columns.length} onClick={() => downloadJsonFile("sqlite-query.json", {
              sql: queryHistory[0]?.sql ?? "", columns: queryResult.columns, truncated: Boolean(queryResult.truncated),
              rows: queryResult.values.map((row) => row.map((value) => value instanceof Uint8Array
                ? { type: "blob", hex: Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("") } : value))
            })}>{t.exportJson}</AButton></div></div>
          {queryResult.truncated && <Alert type="info" showIcon message={t.read_only_query_results_are_limited_to_2_000_rows_in_the_browser} />}
          <div className="table-scroll sqlite-query-scroll">{queryResult.columns.length ? <table className="data-table sqlite-data-table sqlite-query-table" style={{ "--sqlite-table-width": `${sqliteQueryMinWidth}px`, "--sqlite-action-width": "64px" } as React.CSSProperties}>
            <colgroup><col className="sqlite-action-col" />{queryResult.columns.map((_, index) => <col className="sqlite-value-col" style={{ width: sqliteQueryColumnWidths[index] }} key={index} />)}</colgroup>
            <thead><tr><th className="sqlite-action-cell">{t.commandGroupActions}</th>{queryResult.columns.map((column, index) => <th key={index}>{column}</th>)}</tr></thead>
            <tbody>{queryResult.values.map((row, rowIndex) => <tr key={rowIndex}>
              <td className="sqlite-action-cell"><AButton size="small" variant="text" icon={<FileSearchOutlined aria-hidden="true" />} aria-label={`${t.sqliteInspectRow} ${rowIndex + 1}`} title={t.sqliteInspectRow} onClick={() => setRowInspection({ source: queryResult, index: rowIndex, position: rowIndex + 1 })} /></td>
              {queryResult.columns.map((_, columnIndex) => <td key={columnIndex}>{displaySqliteValue(row[columnIndex] ?? null)}</td>)}
            </tr>)}</tbody>
          </table> : <div className="empty-state">{queryResult.message || "--"}</div>}</div>
        </div>}

        {sqlitePage === "schema" && <div className="tool-panel wide-panel sqlite-simple-schema-panel">
          <PanelTitle title={t.sqliteSchema} />
          <div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{sqliteLabels.name}</th><th>{sqliteLabels.type}</th><th>{sqliteLabels.notNull}</th><th>{sqliteLabels.defaultValue}</th><th>PK</th></tr></thead><tbody>{columns.map((column) => <tr key={column.name}><td>{column.name}</td><td>{column.type || "--"}</td><td>{column.notNull ? sqliteLabels.yes : sqliteLabels.no}</td><td>{column.defaultValue}</td><td>{column.primaryKey ? sqliteLabels.yes : sqliteLabels.no}</td></tr>)}</tbody></table></div>
          {activeTable?.sql && <pre className="result-box">{activeTable.sql}</pre>}
          <PanelTitle title={t.sqliteIndexes} />
          <div className="table-scroll compact-scroll">{indexes.length ? <table className="data-table"><thead><tr><th>{sqliteLabels.name}</th><th>{sqliteLabels.unique}</th><th>{t.columns}</th></tr></thead><tbody>{indexes.map((index) => <tr key={index.name}><td>{index.name}</td><td>{index.unique ? sqliteLabels.yes : sqliteLabels.no}</td><td>{index.columns.join(", ") || "--"}</td></tr>)}</tbody></table> : <div className="empty-state">--</div>}</div>
          <PanelTitle title={t.sqliteObjects} />
          <div className="table-scroll sqlite-object-scroll"><table className="data-table"><thead><tr><th>{sqliteLabels.type}</th><th>{sqliteLabels.name}</th><th>SQL</th></tr></thead><tbody>{visibleObjects.map((object) => <tr key={`${object.type}-${object.name}`}><td>{sqliteObjectType(object.type)}</td><td>{object.name}</td><td><code>{object.sql || "--"}</code></td></tr>)}</tbody></table></div>
          <PanelTitle title={t.sqlitePragmas} /><InfoTable rows={pragmaRows} />
        </div>}

        {sqlitePage === "forensic" && forensicAnalysis && <SqliteForensicPanel analysis={forensicAnalysis} english={english} />}

        {sqlitePage === "changes" && <div className="tool-panel wide-panel sqlite-simple-changes-panel">
          <div className="panel-heading-row"><PanelTitle title={t.sqliteChangeLog} /><div className="button-row compact-buttons"><AButton variant="outlined" icon={<UndoOutlined aria-hidden="true" />} disabled={!undoState} onClick={undoLastChange}>{t.undo_last}</AButton><AButton variant="filled" onClick={exportDatabase}>{t.sqliteExportDb}</AButton><Popconfirm disabled={!dirty || !originalBytes} title={t.discard_all_changes_since_the_last_export} okText={t.sqliteDiscardChanges} cancelText={t.cancelEdit} okButtonProps={{ danger: true }} onConfirm={() => void discardSqliteChanges()}><AButton variant="outlined" disabled={!dirty || !originalBytes}>{t.sqliteDiscardChanges}</AButton></Popconfirm><AButton variant="outlined" disabled={!changeLog.length} onClick={exportChangeLog}>{t.sqliteExportChangeLog}</AButton></div></div>
          {changeLog.length ? <div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{sqliteLabels.time}</th><th>{sqliteLabels.action}</th><th>{sqliteLabels.table}</th><th>{sqliteLabels.row}</th><th>{sqliteLabels.column}</th><th>{sqliteLabels.detail}</th></tr></thead><tbody>{changeLog.slice().reverse().map((entry) => <tr key={entry.id}><td>{entry.at}</td><td>{entry.action}</td><td>{entry.table || "--"}</td><td>{entry.rowid ?? "--"}</td><td>{entry.column ?? "--"}</td><td>{entry.detail}</td></tr>)}</tbody></table></div> : <div className="empty-state">{t.no_local_changes}</div>}
        </div>}
        </div>
      </div>}
    </div>
  );

}
