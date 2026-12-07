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
import { bytesToHex } from "@noble/hashes/utils.js";
import React from "react";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AutoTextarea } from "../components/AutoTextarea";
import { PageJump } from "../components/PageJump";
import { forgetWorkspaceReview, maxWorkspaceReviewChars, readWorkspaceReview, saveWorkspaceReview } from "../app/useWorkspaceReview";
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
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle } from "../components/ui";
import { copy } from "../i18n";
import type {
  SqliteCellSelection,
  SqliteChangeLog,
  SqliteColumnInfo,
  SqliteDataSet,
  SqliteIndexInfo,
  SqliteObjectInfo,
  SqliteQueryHistoryEntry,
  SqliteRowTarget,
  SqliteTableInfo,
  SqliteValue
} from "../models";
import {
  displaySqliteCell,
  getSqliteColumns,
  getSqliteIndexInfo,
  getSqliteObjects,
  getSqlitePragmaRows,
  getSqliteTables,
  loadSqliteTableRows,
  exportSqliteTableCsv,
  planSqliteQuery,
  quoteSqlIdentifier,
  quoteSqlLiteral,
  runSqliteQuery,
  sqliteCsvChunks,
  sqliteEmptyDataSet,
  sqliteHexDump,
  sqliteQueryTemplates,
  sqliteQueryExport,
  sqlitePrimaryKeyJson,
  sqliteRowJsonPayload,
  sqliteRowTarget,
  sqliteRowTargetKey,
  sqliteRowWhere,
  sqliteRowsToCsv,
  sqliteSelectedRowIndex,
  sqliteSelectedRowJson,
  sqliteValueExportExtension,
  sqliteValueKind,
  sqliteValueSignature,
  sqliteValueSize
} from "../features/sqlite/analyzer";
import { previewText } from "../utils/binary";
import { replayInspectedSqliteWal, sqliteWalFramePayload, type SqliteWalInfo } from "../features/sqlite/wal";
import { inspectSqliteShm, SQLITE_SHM_HEADER_BYTES, type SqliteShmInspection, type SqliteShmSource } from "../features/sqlite/shm";
import type { SqliteForensicAnalysis } from "../features/sqlite/forensic";
import { annotateSqliteRecoveredRecords } from "../features/sqlite/recovery";
import { SqliteForensicPanel } from "../features/sqlite/ForensicPanel";
import { SqliteSchemaPanel } from "../features/sqlite/SchemaPanel";
import { SqliteVisualQueryPanel } from "../features/sqlite/VisualQueryPanel";
import { SqliteRemotePanel } from "../features/sqlite/RemotePanel";
import { SqliteCellShortcuts, SqliteColumnJump, SqliteQueryResults, SqliteRowJump, SqliteRowLabel } from "../features/sqlite/QueryResults";
import { SqliteColumnPicker, type SqliteColumnView } from "../features/sqlite/ColumnPicker";
import { focusSqliteRecord, handleSqliteCellKey, rememberSqliteCell, useSqliteCellEntry } from "../features/sqlite/cellNavigation";
import { SqliteCsvImportDialog } from "../features/sqlite/CsvImportDialog";
import { importSqliteCsv, type SqliteCsvData } from "../features/sqlite/csvImport";
import { SqliteRowInspector, type SqliteRecordLocation, type SqliteRowSelection } from "../features/sqlite/RowInspector";
import { SqliteFieldEditor } from "../features/sqlite/FieldEditor";
import { preferredSqliteWriteKind, sqliteFieldBinding, sqliteFieldDraft, sqliteFieldDraftChanged, SqliteWriteValueError, writeSqliteSingleRow, type SqliteFieldDraft } from "../features/sqlite/writeFields";
import { filesForSqliteGroup, selectSqliteInputFiles } from "../features/sqlite/inputFiles";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes, limitReportText } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { getToolSessionClearRevision, getToolSessionGeneration, markToolSessionCleared, readToolSessionResult, removeToolSession, writeToolSession } from "../utils/toolSessions";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { describeEvidenceFile } from "../core/evidence/identity";
import { buildSqliteEnvelope } from "../features/sqlite/envelope";
import { isSqliteBrowseReview, restoreSqliteColumnView, sqliteBrowsePageSizes, storeSqliteColumnView, type SqliteBrowseColumnView, type SqliteBrowseReview } from "../features/sqlite/browseReview";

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
const TABLE_CSV_LIMIT = 50_000;
const SQLITE_DATABASE_LIMIT = 256 * 1024 * 1024;
const SQLITE_INPUT_LIMIT = 320 * 1024 * 1024;
const SQLITE_CELL_PREVIEW_LIMIT = 512;
const SQLITE_DEFAULT_QUERY = "SELECT name, type, sql FROM sqlite_master ORDER BY type, name;";

type TableCsvStatus =
  | { phase: "running"; table: string; rows: number; total: number | null }
  | { phase: "ready"; table: string; rows: number; truncated: boolean }
  | { phase: "cancelled"; table: string }
  | { phase: "error"; message: string };

type SqliteStoredSession = {
  version: 2;
  reviewId?: string;
  fileName: string;
  fileSize: number;
  sourceDatabase: ArrayBuffer;
  wal?: ArrayBuffer;
  walName?: string;
  shmHeader?: ArrayBuffer;
  shmName?: string;
  shmSize?: number;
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

type SqliteRowEdit = {
  table: string;
  target: SqliteRowTarget;
  fields: Array<{ column: string; original: SqliteValue; initial: SqliteFieldDraft; draft: SqliteFieldDraft }>;
};

type SqliteBrowseSchema = {
  table: SqliteTableInfo;
  columns: SqliteColumnInfo[];
  indexes: SqliteIndexInfo[];
  count?: { key: string; totalRows: number | null };
};

type SqliteBrowseCellAnchor = Pick<SqliteCellSelection, "rowIndex" | "column" | "rowid" | "primaryKey"> & {
  table: string;
  page: symbol;
};

const SQLITE_REMOTE_ENABLED = !import.meta.env.VITE_OFFLINE;
const EMPTY_SQLITE_BROWSE = sqliteEmptyDataSet();
const EMPTY_SQLITE_COLUMNS: SqliteColumnInfo[] = [];
const EMPTY_SQLITE_INDEXES: SqliteIndexInfo[] = [];

export function SqliteTool({ t, active = true, onDirtyChange }: { t: (typeof copy)["zh"]; active?: boolean; onDirtyChange?: (dirty: boolean) => void }) {
  const [messageApi, messageContextHolder] = message.useMessage();
  const [modalApi, modalContextHolder] = Modal.useModal();
  const draftPrompt = React.useRef<ReturnType<typeof modalApi.confirm> | null>(null);
  const sqlRef = React.useRef<SqlJsStatic | null>(null);
  const dbRef = React.useRef<Database | null>(null);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sourcePanelRef = React.useRef<HTMLDivElement | null>(null);
  const sourceDatabaseRef = React.useRef<Uint8Array | null>(null);
  const sourceWalRef = React.useRef<{ bytes: Uint8Array; name?: string } | null>(null);
  const sourceShmRef = React.useRef<SqliteShmSource | null>(null);
  const reviewOwner = React.useRef<{ id: string; generation: string; clearRevision: string | null } | null>(null);
  const restoreStartedRef = React.useRef(false);
  const forensicTaskRef = React.useRef<AbortController | null>(null);
  const tableCsvRef = React.useRef<AbortController | null>(null);
  const sqliteFileRequestRef = React.useRef(0);
  const sqliteOpenRequestRef = React.useRef(0);
  const sessionWriteRef = React.useRef(0);
  const [fileName, setFileName] = React.useState("");
  const [fileSize, setFileSize] = React.useState(0);
  const [walInfo, setWalInfo] = React.useState<SqliteWalInfo | null>(null);
  const [hasShm, setHasShm] = React.useState(false);
  const [shmInspection, setShmInspection] = React.useState<SqliteShmInspection | null>(null);
  const [forensicAnalysis, setForensicAnalysis] = React.useState<SqliteForensicAnalysis | null>(null);
  const [forensicLoading, setForensicLoading] = React.useState(false);
  const [sessionStatus, setSessionStatus] = React.useState<"" | "saved" | "too-large" | "error">("");
  const [originalBytes, setOriginalBytes] = React.useState<Uint8Array | null>(null);
  const [tables, setTables] = React.useState<SqliteTableInfo[]>([]);
  const [objects, setObjects] = React.useState<SqliteObjectInfo[]>([]);
  const [pragmaRows, setPragmaRows] = React.useState<Array<[string, string]>>([]);
  const [selectedTable, setSelectedTable] = React.useState("");
  const browseSchemaRef = React.useRef<SqliteBrowseSchema | null>(null);
  const [browse, setBrowse] = React.useState<{ schema: SqliteBrowseSchema; key: string; page: symbol; data: SqliteDataSet } | null>(null);
  const [queryResult, setQueryResult] = React.useState<SqliteDataSet>(() => sqliteEmptyDataSet());
  const [queryResultSql, setQueryResultSql] = React.useState("");
  const [visualQueryOpened, setVisualQueryOpened] = React.useState(false);
  const [queryError, setQueryError] = React.useState("");
  const [rowInspection, setRowInspection] = React.useState<(SqliteRowSelection & { scope?: "visual" | "remote" }) | null>(null);
  const rowInspectionTrigger = React.useRef<HTMLElement | null>(null);
  const [remoteOpen, setRemoteOpen] = React.useState(false);
  const dataScrollRef = React.useRef<HTMLDivElement>(null);
  const browseRecordToReveal = React.useRef<(SqliteRecordLocation & { table: SqliteTableInfo; view: string; data?: SqliteDataSet }) | null>(null);
  const cellShortcuts = React.useId();
  const browseWorkspaceRef = React.useRef<HTMLDivElement>(null);
  const tableSearchRef = React.useRef<HTMLInputElement>(null);
  const tableListRef = React.useRef<HTMLDivElement>(null);
  const [sql, setSql] = React.useState(SQLITE_DEFAULT_QUERY);
  const [limit, setLimit] = React.useState<SqliteBrowseReview["limit"]>(100);
  const [offset, setOffset] = React.useState(0);
  const [tableSearch, setTableSearch] = React.useState("");
  const [tableFilter, setTableFilter] = React.useState("");
  const [tableFilterDraft, setTableFilterDraft] = React.useState("");
  const [tableFilterColumn, setTableFilterColumn] = React.useState("");
  const [sortColumn, setSortColumn] = React.useState("");
  const [sortDirection, setSortDirection] = React.useState<"asc" | "desc">("asc");
  const [cellAnchor, setCellAnchor] = React.useState<SqliteBrowseCellAnchor | null>(null);
  const [selectedCellDraft, setSelectedCellDraft] = React.useState<SqliteFieldDraft>({ kind: "null", text: "" });
  const selectedCellInitialDraft = React.useRef<SqliteFieldDraft | null>(null);
  const [selectedCellPreviewMode, setSelectedCellPreviewMode] = React.useState<"text" | "hex">("text");
  const [cellEditOpen, setCellEditOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<SqliteRowEdit | null>(null);
  const [creating, setCreating] = React.useState<Record<string, SqliteFieldDraft> | null>(null);
  const [writeError, setWriteError] = React.useState("");
  const [changeLog, setChangeLog] = React.useState<SqliteChangeLog[]>([]);
  const scheduledUndoLogRef = React.useRef<SqliteChangeLog[] | null>(null);
  const [queryHistory, setQueryHistory] = React.useState<SqliteQueryHistoryEntry[]>([]);
  const [dirty, setDirty] = React.useState(false);
  const [editingEnabled, setEditingEnabled] = React.useState(false);
  const [csvImportOpen, setCsvImportOpen] = React.useState(false);
  const [undoState, setUndoState] = React.useState<SqliteUndoState | null>(null);
  const [columnWidths, setColumnWidths] = React.useState<Record<string, number>>({});
  const [browseColumnViews, setBrowseColumnViews] = React.useState<ReadonlyMap<string, SqliteBrowseColumnView>>(() => new Map());
  const [error, setError] = React.useState("");
  const [tableCsv, setTableCsv] = React.useState<TableCsvStatus | null>(null);
  const [skippedInputCount, setSkippedInputCount] = React.useState(0);
  const [isSqliteDropActive, setSqliteDropActive] = React.useState(false);
  const [sqlitePage, setSqlitePage] = React.useState<"data" | "sql" | "visual" | "schema" | "forensic" | "changes">("data");
  const english = t.waiting === "Waiting";

  const activeTable = tables.find((table) => table.name === selectedTable) ?? null;
  React.useLayoutEffect(() => {
    const owner = reviewOwner.current;
    if (!activeTable || !owner || owner.generation !== getToolSessionGeneration()
      || owner.clearRevision !== getToolSessionClearRevision("sqlite")) return;
    const view: SqliteBrowseReview = {
      table: selectedTable, tableSearch, filter: tableFilter, filterColumn: tableFilterColumn,
      sortColumn, sortDirection, limit, offset, columns: [],
    };
    // Reserve room for the active table, filter, and page before older column layouts.
    let remaining = maxWorkspaceReviewChars - JSON.stringify({ signature: owner.id, view }).length;
    const activeLayout = browseColumnViews.get(selectedTable);
    const otherLayouts = [...browseColumnViews].reverse().filter(([name]) => name !== selectedTable);
    const layouts = activeLayout ? [[selectedTable, activeLayout] as const, ...otherLayouts] : otherLayouts;
    const tableNames = new Set(tables.map(table => table.name));
    for (const [table, layout] of layouts) {
      if (!tableNames.has(table)) continue;
      const saved = storeSqliteColumnView(table, layout);
      const chars = JSON.stringify(saved).length + 1;
      if (chars > remaining) continue;
      view.columns.push(saved);
      remaining -= chars;
    }
    saveWorkspaceReview("sqlite", owner.id, view);
  }, [activeTable, browseColumnViews, limit, offset, selectedTable, sortColumn, sortDirection, tableFilter, tableFilterColumn, tableSearch, tables]);
  const browseView = JSON.stringify([limit, tableFilter, tableFilterColumn, sortColumn, sortDirection]);
  const browseKey = `${browseView}:${offset}`;
  const countKey = JSON.stringify([tableFilter, tableFilterColumn]);
  const currentBrowse = browse?.schema.table === activeTable ? browse : null;
  const schemaColumns = currentBrowse?.schema.columns ?? EMPTY_SQLITE_COLUMNS;
  const columns = React.useMemo(() => schemaColumns.filter((column) => !column.hidden), [schemaColumns]);
  const indexes = currentBrowse?.schema.indexes ?? EMPTY_SQLITE_INDEXES;
  const data = currentBrowse?.key === browseKey ? currentBrowse.data : EMPTY_SQLITE_BROWSE;
  const browseColumns = currentBrowse?.data.columns ?? data.columns;
  const columnView = browseColumnViews.get(selectedTable);
  const hiddenColumns = columnView?.hidden;
  const rowLabelIndex = columnView?.rowLabel == null ? -1 : browseColumns.indexOf(columnView.rowLabel);
  const rowLabelName = rowLabelIndex < 0 ? undefined : browseColumns[rowLabelIndex] || `${t.column} ${rowLabelIndex + 1}`;
  const browseVisibleIndices = React.useMemo(() => {
    const all = browseColumns.map((_, index) => index);
    const visible = hiddenColumns ? all.filter(index => !hiddenColumns.has(browseColumns[index])) : all;
    return visible.length ? visible : all;
  }, [browseColumns, hiddenColumns]);
  const displayedColumns = React.useMemo(() => browseVisibleIndices.map(index => browseColumns[index]), [browseColumns, browseVisibleIndices]);
  useSqliteCellEntry(dataScrollRef, data, browseVisibleIndices, remoteOpen ? "remote" : sqlitePage);
  const writableColumns = React.useMemo(() => new Map(columns.filter((column) => !column.generated).map((column) => [column.name, column])), [columns]);
  const selectedCell = React.useMemo<SqliteCellSelection | null>(() => {
    if (!cellAnchor || cellAnchor.table !== selectedTable) return null;
    const { rowid, primaryKey, column } = cellAnchor;
    if (rowid == null && !primaryKey && cellAnchor.page !== currentBrowse?.page) return null;
    const rowIndex = sqliteSelectedRowIndex(data, cellAnchor);
    const columnIndex = data.columns.indexOf(column);
    const row = data.values[rowIndex];
    return row && columnIndex >= 0 ? { rowid, primaryKey, column, rowIndex, columnIndex, value: row[columnIndex] ?? null } : null;
  }, [cellAnchor, currentBrowse?.page, data, selectedTable]);
  const visibleTables = React.useMemo(() => {
    const query = tableSearch.trim().toLowerCase();
    if (!query) return tables;
    return tables.filter((table) => [table.name, table.type, table.sql ?? ""].join(" ").toLowerCase().includes(query));
  }, [tableSearch, tables]);
  const sqliteTemplates = React.useMemo(() => sqliteQueryTemplates(activeTable, columns), [activeTable, columns]);
  const hasSqliteDb = Boolean(fileName && dbRef.current);
  useWorkspaceSessionData(hasSqliteDb && (sessionStatus !== "saved" || Boolean(queryResultSql)));
  const sqliteColumnKey = React.useCallback((column: string) => `${selectedTable}\u0000${column}`, [selectedTable]);
  const queryPlan = React.useMemo(() => planSqliteQuery(sql), [sql]);
  const queryMutating = queryPlan.mode !== "read";
  const hasInlineDraft = Boolean(cellEditOpen && selectedCellInitialDraft.current
    && sqliteFieldDraftChanged(selectedCellInitialDraft.current, selectedCellDraft));
  const hasDraft = hasInlineDraft
    || Boolean(editing?.fields.some(({ initial, draft }) => sqliteFieldDraftChanged(initial, draft)))
    || Boolean(creating && Object.values(creating).some(({ kind }) => kind !== "default"));
  const hasPendingEdits = dirty || hasDraft;

  const stopTableCsv = React.useCallback((showNotice: boolean) => {
    const running = tableCsvRef.current;
    if (!running) return;
    tableCsvRef.current = null;
    running.abort();
    setTableCsv(current => showNotice && current?.phase === "running" ? { phase: "cancelled", table: current.table } : null);
  }, []);

  React.useEffect(() => {
    onDirtyChange?.(hasPendingEdits);
  }, [hasPendingEdits, onDirtyChange]);

  React.useEffect(() => () => onDirtyChange?.(false), [onDirtyChange]);

  const clearDraftEditors = React.useCallback(() => {
    setCellEditOpen(false);
    setEditing(null);
    setCreating(null);
    setWriteError("");
  }, []);

  const selectBrowseTable = React.useCallback((name: string) => {
    setSelectedTable(name);
    setOffset(0);
    setTableFilter("");
    setTableFilterDraft("");
    setTableFilterColumn("");
    setSortColumn("");
    setSortDirection("asc");
    setCellAnchor(null);
    clearDraftEditors();
  }, [clearDraftEditors]);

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
    if (nextName !== selectedTable) selectBrowseTable(nextName);
  }, [selectBrowseTable, selectedTable]);

  React.useEffect(() => {
    const db = dbRef.current;
    if (!db || !activeTable) {
      browseSchemaRef.current = null;
      setBrowse(null);
      return;
    }
    try {
      let schema = browseSchemaRef.current;
      if (schema?.table !== activeTable) {
        schema = { table: activeTable, columns: getSqliteColumns(db, activeTable.name), indexes: getSqliteIndexInfo(db, activeTable.name) };
        browseSchemaRef.current = schema;
      }
      const count = schema.count?.key === countKey ? schema.count.totalRows : tableFilter ? undefined : activeTable.rows ?? undefined;
      const inspected = browseRecordToReveal.current;
      const inspectedPage = inspected?.table === activeTable && inspected.view === browseView && inspected.offset === offset
        ? inspected.data : undefined;
      const page = inspectedPage
        ?? loadSqliteTableRows(db, activeTable, schema.columns, limit, offset, tableFilter, sortColumn, sortDirection, tableFilterColumn, count);
      schema.count = { key: countKey, totalRows: page.totalRows };
      setError("");
      if (page.totalRows != null && offset > 0 && offset >= page.totalRows) {
        setOffset(Math.max(0, Math.ceil(page.totalRows / limit) - 1) * limit);
        return;
      }
      setBrowse({ schema, key: browseKey, page: Symbol(), data: page });
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
      setBrowse(null);
    }
  }, [activeTable, browseKey, browseView, countKey, limit, offset, sortColumn, sortDirection, tableFilter, tableFilterColumn]);

  React.useLayoutEffect(() => {
    if (dataScrollRef.current) dataScrollRef.current.scrollTop = 0;
  }, [activeTable, browseKey]);
  React.useLayoutEffect(() => {
    const target = browseRecordToReveal.current;
    if (!target) return;
    if (!active || remoteOpen || sqlitePage !== "data" || target.table !== activeTable || target.view !== browseView || target.offset !== offset) {
      browseRecordToReveal.current = null;
    } else if (data !== EMPTY_SQLITE_BROWSE) {
      browseRecordToReveal.current = null;
      focusSqliteRecord(dataScrollRef.current, target.index, target.fieldIndex);
    }
  }, [active, activeTable, browseView, data, offset, remoteOpen, sqlitePage]);

  React.useEffect(() => {
    setSelectedCellPreviewMode("text");
  }, [selectedCell]);

  React.useEffect(() => () => {
    forensicTaskRef.current?.abort();
    tableCsvRef.current?.abort();
    tableCsvRef.current = null;
    dbRef.current?.close();
    sessionWriteRef.current++;
  }, []);

  React.useEffect(() => {
    if (active) return;
    stopTableCsv(false);
    draftPrompt.current?.destroy();
    draftPrompt.current = null;
    setCsvImportOpen(false);
    sqliteFileRequestRef.current += 1;
    forensicTaskRef.current?.abort();
    forensicTaskRef.current = null;
    setForensicLoading(false);
  }, [active, stopTableCsv]);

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
    setCsvImportOpen(false);
    setOffset(0);
    setTableSearch("");
    setTableFilter("");
    setTableFilterDraft("");
    setTableFilterColumn("");
    setSortColumn("");
    setSortDirection("asc");
    setCellAnchor(null);
    clearDraftEditors();
    setUndoState(null);
  }, [clearDraftEditors]);

  const createUndoSnapshot = React.useCallback((baseline?: Uint8Array): SqliteUndoState | null => {
    stopTableCsv(true);
    const db = dbRef.current;
    if (!db || fileSize > SQLITE_UNDO_SNAPSHOT_LIMIT) return null;
    const bytes = baseline ?? db.export();
    if (bytes.byteLength > SQLITE_UNDO_SNAPSHOT_LIMIT) return null;
    return {
      bytes,
      dirty,
      changeLogLength: changeLog.length,
      queryHistory: queryHistory.slice(),
      selectedTable
    };
  }, [changeLog.length, dirty, fileSize, queryHistory, selectedTable, stopTableCsv]);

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
  }, storageGeneration = getToolSessionGeneration(), clearRevision = getToolSessionClearRevision("sqlite")) => {
    const source = sourceDatabaseRef.current;
    const wal = sourceWalRef.current;
    const shm = sourceShmRef.current;
    const reviewId = reviewOwner.current?.id;
    const currentStorage = () => storageGeneration === getToolSessionGeneration() && clearRevision === getToolSessionClearRevision("sqlite");
    if (!source || !currentStorage()) return;
    const request = ++sessionWriteRef.current;
    const isCurrent = () => request === sessionWriteRef.current && sourceDatabaseRef.current === source && currentStorage();
    const baseline = options.baseline && !sqliteBytesEqual(options.baseline, source) ? options.baseline : undefined;
    const working = options.isDirty ? options.working : undefined;
    const storedBytes = source.byteLength + (wal?.bytes.byteLength ?? 0) + (baseline?.byteLength ?? 0) + (working?.byteLength ?? 0);
    if (storedBytes > SQLITE_SESSION_LIMIT) {
      setSessionStatus("too-large");
      await removeToolSession("sqlite", storageGeneration).catch(() => undefined);
      return;
    }
    try {
      const saved = await writeToolSession<SqliteStoredSession>("sqlite", {
        version: 2,
        reviewId,
        fileName: options.name,
        fileSize: options.size,
        sourceDatabase: copySqliteArrayBuffer(source),
        wal: wal ? copySqliteArrayBuffer(wal.bytes) : undefined,
        walName: wal?.name,
        shmHeader: shm ? copySqliteArrayBuffer(shm.header) : undefined,
        shmName: shm?.name,
        shmSize: shm?.size,
        baselineDatabase: baseline ? copySqliteArrayBuffer(baseline) : undefined,
        workingDatabase: working ? copySqliteArrayBuffer(working) : undefined,
        hasShm: options.shm,
        dirty: options.isDirty,
        changeLog: options.changes
      }, storageGeneration, clearRevision);
      if (saved && isCurrent()) setSessionStatus("saved");
    } catch {
      if (!isCurrent()) return;
      setSessionStatus("error");
      await removeToolSession("sqlite", storageGeneration).catch(() => undefined);
    }
  }, []);

  const undoLastChange = () => {
    const SQL = sqlRef.current;
    const snapshot = undoState;
    if (!SQL || !snapshot) return;
    try {
      const db = new SQL.Database(snapshot.bytes);
      stopTableCsv(true);
      dbRef.current?.close();
      dbRef.current = db;
      const nextTables = getSqliteTables(db);
      const nextSelected = chooseSqliteDefaultTable(nextTables, snapshot.selectedTable);
      const changes = changeLog.slice(0, snapshot.changeLogLength);
      setTables(nextTables);
      setObjects(getSqliteObjects(db));
      setPragmaRows(getSqlitePragmaRows(db));
      if (nextSelected !== selectedTable) selectBrowseTable(nextSelected);
      setChangeLog(changes);
      setQueryHistory(snapshot.queryHistory);
      setDirty(snapshot.dirty);
      setUndoState(null);
      setQueryResult(sqliteEmptyDataSet(t.last_change_undone));
      setQueryError("");
      clearDraftEditors();
      setCellAnchor(null);
      setError("");
      scheduledUndoLogRef.current = snapshot.dirty ? changes : null;
      void persistSqliteSession({
        name: fileName,
        size: fileSize,
        shm: hasShm,
        isDirty: snapshot.dirty,
        changes,
        baseline: snapshot.dirty ? originalBytes ?? sourceDatabaseRef.current ?? undefined : snapshot.bytes,
        working: snapshot.dirty ? snapshot.bytes : undefined,
      });
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  React.useEffect(() => {
    if (!dirty || !changeLog.length || !fileName || !dbRef.current) return;
    if (changeLog === scheduledUndoLogRef.current) return;
    scheduledUndoLogRef.current = null;
    const storageGeneration = getToolSessionGeneration();
    const clearRevision = getToolSessionClearRevision("sqlite");
    const timer = window.setTimeout(() => {
      const db = dbRef.current;
      if (!db || storageGeneration !== getToolSessionGeneration() || clearRevision !== getToolSessionClearRevision("sqlite")) return;
      const exported = db.export();
      const working = new Uint8Array(exported.byteLength);
      working.set(exported);
      void persistSqliteSession({ name: fileName, size: fileSize, shm: hasShm, isDirty: true, changes: changeLog, baseline: originalBytes ?? sourceDatabaseRef.current ?? undefined, working }, storageGeneration, clearRevision);
    }, 500);
    return () => window.clearTimeout(timer);
  }, [changeLog, dirty, fileName, fileSize, hasShm, originalBytes, persistSqliteSession]);

  const clearSqliteWorkspace = React.useCallback(() => {
    stopTableCsv(false);
    setTableCsv(null);
    clearAnalysisResult("sqlite");
    setSkippedInputCount(0);
    sqliteFileRequestRef.current += 1;
    forensicTaskRef.current?.abort();
    forensicTaskRef.current = null;
    dbRef.current?.close();
    dbRef.current = null;
    sourceDatabaseRef.current = null;
    sourceWalRef.current = null;
    sourceShmRef.current = null;
    reviewOwner.current = null;
    forgetWorkspaceReview("sqlite");
    setShmInspection(null);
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
    setBrowse(null);
    setQueryResult(sqliteEmptyDataSet());
    setQueryError("");
    setSql(SQLITE_DEFAULT_QUERY);
    setVisualQueryOpened(false);
    setChangeLog([]);
    setQueryHistory([]);
    setDirty(false);
    setEditingEnabled(false);
    setUndoState(null);
    setColumnWidths({});
    setBrowseColumnViews(new Map());
    setError("");
    setSqliteDropActive(false);
    resetSqliteViewState();
    const revision = markToolSessionCleared("sqlite");
    void removeToolSession("sqlite", getToolSessionGeneration(), revision).catch(() => undefined);
  }, [resetSqliteViewState, setQueryHistory, stopTableCsv]);

  const confirmDiscardBefore = React.useCallback((action: () => void) => {
    if (!hasPendingEdits) {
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
  }, [hasPendingEdits, modalApi, t.cancelEdit, t.continue, t.discard_unexported_changes, t.the_current_sqlite_changes_cannot_be_recovered_after_continuing]);

  const confirmDraftAction = (kind: "discard" | "export", action: () => void, draft = hasDraft, afterDialog = false) => {
    if (!draft) {
      action();
      return;
    }
    if (draftPrompt.current) return;
    const db = dbRef.current;
    const discarding = kind === "discard";
    let returnToEditor = false;
    let confirmedAction: (() => void) | undefined;
    const dialog = modalApi.confirm({
      title: discarding ? t.sqliteDraftDiscardTitle : t.sqliteDraftPending,
      content: discarding ? t.sqliteDraftDiscardDetail : t.sqliteDraftExportDetail,
      okText: discarding ? t.sqliteDiscardDraft : t.sqliteExportSaved,
      cancelText: discarding ? t.sqliteKeepDraft : t.sqliteKeepEditing,
      okButtonProps: { danger: discarding },
      autoFocusButton: "cancel",
      onOk: () => {
        if (draftPrompt.current !== dialog || dbRef.current !== db) return;
        if (afterDialog) confirmedAction = action;
        else action();
      },
      onCancel: () => { returnToEditor = !discarding; },
      afterClose: () => {
        if (draftPrompt.current !== dialog) return;
        draftPrompt.current = null;
        if (dbRef.current !== db) return;
        confirmedAction?.();
        if (returnToEditor) {
          setSqlitePage("data");
          requestAnimationFrame(() => {
            const workspace = browseWorkspaceRef.current;
            const editor = workspace?.querySelector<HTMLElement>(".sqlite-inline-field textarea:not(:disabled), .sqlite-row-editor-panel textarea:not(:disabled)")
              ?? workspace?.querySelector<HTMLElement>(".sqlite-inline-field select, .sqlite-row-editor-panel select");
            editor?.focus();
          });
        }
      },
    });
    draftPrompt.current = dialog;
  };

  const browseTable = (name: string, afterSelection?: () => void) => {
    if (name === selectedTable) {
      afterSelection?.();
      return;
    }
    confirmDraftAction("discard", () => {
      selectBrowseTable(name);
      afterSelection?.();
    });
  };

  const handleTableSearchKey = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing) return;
    if (event.key === "Escape" && tableSearch) {
      event.preventDefault();
      setTableSearch("");
      return;
    }
    if (event.key === "Enter" && visibleTables.length === 1) {
      event.preventDefault();
      browseTable(visibleTables[0].name, () => tableListRef.current?.querySelector("button")?.focus());
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      const target = tableListRef.current?.querySelector<HTMLButtonElement>(
        event.key === "ArrowDown" ? "button:first-child" : "button:last-child",
      );
      if (target) {
        event.preventDefault();
        target.focus();
      }
    }
  };

  const handleTableListKey = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const button = event.target;
    if (!(button instanceof HTMLButtonElement)) return;
    if (event.key === "Escape") {
      event.preventDefault();
      tableSearchRef.current?.focus();
      return;
    }
    const list = event.currentTarget;
    const target = event.key === "ArrowDown" ? button.nextElementSibling
      : event.key === "ArrowUp" ? button.previousElementSibling
      : event.key === "Home" ? list.firstElementChild
      : event.key === "End" ? list.lastElementChild
      : null;
    if (target instanceof HTMLButtonElement) {
      event.preventDefault();
      target.focus();
    }
  };

  const openSqliteSource = React.useCallback(async (input: {
    name: string;
    size: number;
    database: Uint8Array;
    wal: Uint8Array | null;
    walName?: string;
    shm: boolean;
    shmSource?: SqliteShmSource;
    files?: File[];
    baseline?: Uint8Array | null;
    working?: Uint8Array | null;
    restoredDirty?: boolean;
    restoredChanges?: SqliteChangeLog[];
    reviewId?: string;
    persist?: boolean;
    newDatabase?: boolean;
  }) => {
    if (!active) return;
    const openRequestId = ++sqliteOpenRequestRef.current;
    const storageGeneration = getToolSessionGeneration();
    const clearRevision = getToolSessionClearRevision("sqlite");
    forensicTaskRef.current?.abort();
    const controller = new AbortController();
    forensicTaskRef.current = controller;
    setForensicLoading(true);
    setError("");
    const startedAt = new Date().toISOString();
    let candidate: Database | undefined;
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
      if (controller.signal.aborted || storageGeneration !== getToolSessionGeneration()
        || (input.persist === false && clearRevision !== getToolSessionClearRevision("sqlite"))) return;
      if (openRequestId !== sqliteOpenRequestRef.current) return;
      sqlRef.current = SQL;

      let baseline = input.baseline?.byteLength ? input.baseline : input.database;
      if (!input.baseline?.byteLength && input.wal?.byteLength && analysis.wal?.info.committedFrames) {
        baseline = replayInspectedSqliteWal(input.database, input.wal, analysis.wal);
      }
      const baselineCopy = new Uint8Array(baseline.byteLength);
      baselineCopy.set(baseline);
      const databaseBytes = input.working?.byteLength ? input.working : baselineCopy;
      const db = candidate = new SQL.Database(databaseBytes);
      const nextTables = getSqliteTables(db);
      const nextObjects = getSqliteObjects(db);
      const nextPragmas = getSqlitePragmaRows(db);
      const reviewId = input.reviewId ?? crypto.getRandomValues(new Uint32Array(4)).join("-");
      const review = input.persist === false ? readWorkspaceReview("sqlite", reviewId, isSqliteBrowseReview) : undefined;
      const nextSelected = chooseSqliteDefaultTable(nextTables, review?.table);
      const namesFor = (table: string) => {
        try {
          return getSqliteColumns(db, table).filter(column => !column.hidden).map(column => column.name);
        } catch {
          return [];
        }
      };
      const restoredColumns = new Map<string, SqliteBrowseColumnView>();
      const nextTableNames = new Set(nextTables.map(table => table.name));
      for (const view of review?.columns ?? []) {
        if (nextTableNames.has(view.table)) restoredColumns.set(view.table, restoreSqliteColumnView(view, () => namesFor(view.table)));
      }
      const recoverySchemas = nextTables
        .filter((table) => table.type === "table")
        .map((table) => {
          try {
            return { table: table.name, columns: getSqliteColumns(db, table.name).filter((column) => !column.hidden && !column.generated).map((column) => ({ name: column.name, type: column.type })) };
          } catch {
            return { table: table.name, columns: [] };
          }
        })
        .filter((schema) => schema.columns.length > 0);
      const annotatedForensicAnalysis: SqliteForensicAnalysis = {
        ...analysis,
        recoveredRecords: annotateSqliteRecoveredRecords(analysis.recoveredRecords ?? [], recoverySchemas)
      };

      const sourceCopy = input.database.slice();
      const walCopy = input.wal?.byteLength ? { bytes: input.wal.slice(), name: input.walName } : null;
      const inspectedShm = input.shmSource ? inspectSqliteShm(input.shmSource, input.wal, analysis.wal) : null;
      const envelope = buildSqliteEnvelope(annotatedForensicAnalysis, {
        name: input.name,
        size: input.database.byteLength,
        wal: Boolean(input.wal?.byteLength),
        walName: input.walName,
        walSize: input.wal?.byteLength,
        shm: inspectedShm,
        startedAt,
        completedAt: new Date().toISOString()
      });
      if (input.files) envelope.source = input.files.map(describeEvidenceFile);
      // Keep the current workspace and its pending writes until the replacement is usable.
      stopTableCsv(false);
      setTableCsv(null);
      dbRef.current?.close();
      dbRef.current = db;
      candidate = undefined;
      sessionWriteRef.current++;
      sourceDatabaseRef.current = sourceCopy;
      sourceWalRef.current = walCopy;
      sourceShmRef.current = input.shmSource ?? null;
      if (input.persist !== false) forgetWorkspaceReview("sqlite");
      reviewOwner.current = { id: reviewId, generation: storageGeneration, clearRevision: getToolSessionClearRevision("sqlite") };
      setSessionStatus("");
      setFileName(input.name);
      setFileSize(input.size);
      setWalInfo(analysis.wal?.info ?? null);
      setHasShm(input.shm);
      setShmInspection(inspectedShm);
      setForensicAnalysis(annotatedForensicAnalysis);
      publishAnalysisResult("sqlite", envelope, input.files);
      setOriginalBytes(baselineCopy);
      setTables(nextTables);
      setObjects(nextObjects);
      setPragmaRows(nextPragmas);
      setSelectedTable(nextSelected);
      setBrowseColumnViews(restoredColumns);
      setColumnWidths({});
      resetSqliteViewState();
      setLimit(review && review.table === nextSelected ? review.limit : 100);
      if (review && nextSelected && review.table === nextSelected) {
        const names = new Set(namesFor(nextSelected));
        const usableFilter = !review.filterColumn || names.has(review.filterColumn);
        const usableSort = !review.sortColumn || names.has(review.sortColumn);
        setOffset(usableFilter && usableSort ? review.offset : 0);
        setTableSearch(review.tableSearch);
        setTableFilter(usableFilter ? review.filter : "");
        setTableFilterDraft(usableFilter ? review.filter : "");
        setTableFilterColumn(usableFilter ? review.filterColumn : "");
        setSortColumn(usableSort ? review.sortColumn : "");
        setSortDirection(usableSort ? review.sortDirection : "asc");
      }
      setDirty(Boolean(input.restoredDirty));
      setChangeLog(input.restoredChanges ?? []);
      setSql(input.newDatabase ? "CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT);" : SQLITE_DEFAULT_QUERY);
      setQueryHistory([]);
      setQueryResult(sqliteEmptyDataSet());
      setQueryError("");
      setEditingEnabled(Boolean(input.newDatabase));
      setSqlitePage(input.newDatabase ? "sql" : "data");
      setVisualQueryOpened(false);
      if (input.persist !== false) {
        void persistSqliteSession({ name: input.name, size: input.size, shm: input.shm, isDirty: false, changes: [], baseline: baselineCopy }, storageGeneration);
      } else {
        setSessionStatus("saved");
      }
    } catch (caught) {
      if (controller.signal.aborted || openRequestId !== sqliteOpenRequestRef.current || storageGeneration !== getToolSessionGeneration()) return;
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      setError(caught instanceof Error ? caught.message : String(caught));
      if (!dbRef.current && input.persist === false) setSessionStatus("error");
    } finally {
      candidate?.close();
      controller.abort();
      if (forensicTaskRef.current === controller) {
        forensicTaskRef.current = null;
        setForensicLoading(false);
      }
    }
  }, [active, persistSqliteSession, resetSqliteViewState, stopTableCsv]);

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
      const shmSource = shmFile ? {
        name: shmFile.name,
        size: shmFile.size,
        header: new Uint8Array(await shmFile.slice(0, SQLITE_SHM_HEADER_BYTES).arrayBuffer()),
      } : undefined;
      if (!isCurrent()) return;
      setSkippedInputCount(new Set(files).size - selected.length);
      await openSqliteSource({
        name: databaseFile.name,
        size: totalSize,
        database,
        wal,
        walName: walFile?.name,
        shm: Boolean(shmFile),
        shmSource,
        files: selected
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

  const createSqliteDatabase = async () => {
    const requestId = ++sqliteFileRequestRef.current;
    const generation = getToolSessionGeneration();
    const isCurrent = () => requestId === sqliteFileRequestRef.current && generation === getToolSessionGeneration();
    let empty: Database | undefined;
    try {
      const SQL = sqlRef.current ?? await initSqlJs({ locateFile: () => sqlWasmUrl });
      if (!isCurrent()) return;
      sqlRef.current = SQL;
      empty = new SQL.Database();
      empty.run("PRAGMA user_version = 0");
      const database = empty.export();
      setSkippedInputCount(0);
      await openSqliteSource({ name: "untitled.sqlite", size: database.byteLength, database, wal: null, shm: false, newDatabase: true });
    } catch (error) {
      if (isCurrent()) setError(error instanceof Error ? error.message : String(error));
    } finally {
      empty?.close();
    }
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
      const clearRevision = getToolSessionClearRevision("sqlite");
      const { value: session, error: restoreError, savedAt } = await readToolSessionResult<SqliteStoredSession>("sqlite");
      if (sqliteFileRequestRef.current !== restoreRequestId || storageGeneration !== getToolSessionGeneration()
        || clearRevision !== getToolSessionClearRevision("sqlite") || dbRef.current) return;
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
        walName: session.walName,
        shm: session.hasShm,
        shmSource: session.shmHeader && session.shmName && typeof session.shmSize === "number" ? {
          header: new Uint8Array(session.shmHeader), name: session.shmName, size: session.shmSize,
        } : undefined,
        baseline: session.baselineDatabase
          ? new Uint8Array(session.baselineDatabase)
          : !session.dirty && session.workingDatabase
            ? new Uint8Array(session.workingDatabase)
            : null,
        working: session.workingDatabase ? new Uint8Array(session.workingDatabase) : null,
        restoredDirty: session.dirty,
        restoredChanges: session.changeLog,
        reviewId: typeof session.reviewId === "string" && session.reviewId ? session.reviewId : savedAt ? `legacy:${savedAt}` : undefined,
        persist: false
      });
    })();
  }, [openSqliteSource]);

  const discardSqliteChanges = async () => {
    if (!originalBytes) return;
    try {
      const SQL = sqlRef.current ?? await initSqlJs({ locateFile: () => sqlWasmUrl });
      sqlRef.current = SQL;
      stopTableCsv(true);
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

  const writeBinding = (column: string, draft: SqliteFieldDraft) => {
    try {
      const binding = sqliteFieldBinding(draft);
      if (!binding) throw new Error(t.sqliteUseDefault);
      return binding;
    } catch (caught) {
      if (!(caught instanceof SqliteWriteValueError)) throw caught;
      const errors = { integer: t.sqliteWriteIntegerError, range: t.sqliteWriteRangeError, real: t.sqliteWriteRealError, blob: t.sqliteWriteBlobError };
      throw new Error(`${column} · ${errors[caught.code]}`);
    }
  };

  const rowTargetLabel = (target: Pick<SqliteCellSelection, "rowid" | "primaryKey">) => target.primaryKey
    ? `${t.sqlitePrimaryKey} ${limitReportText(JSON.stringify(sqlitePrimaryKeyJson(target.primaryKey)), 120)}`
    : `rowid ${target.rowid}`;

  const rowTargetLog = (target: SqliteRowTarget) => ({
    rowid: target.rowid,
    ...(target.primaryKey ? { primaryKey: JSON.stringify(sqlitePrimaryKeyJson(target.primaryKey)) } : {}),
  });

  const startEdit = (rowIndex: number) => {
    const target = sqliteRowTarget(data, rowIndex);
    if (!editingEnabled || !activeTable || !data.editable || !target) return;
    if (editing && sqliteRowTargetKey(editing.target) === sqliteRowTargetKey(target)) return;
    confirmDraftAction("discard", () => {
      const fields = data.columns.flatMap((column, index) => {
        const writable = writableColumns.get(column);
        if (!writable) return [];
        const original = data.values[rowIndex]?.[index] ?? null;
        const initial = sqliteFieldDraft(original, writable.type);
        return [{ column, original, initial, draft: initial }];
      });
      clearDraftEditors();
      setEditing({ table: activeTable.name, target, fields });
    });
  };

  const saveEdit = () => {
    const db = dbRef.current;
    if (!db || !editingEnabled || !data.editable || !activeTable || editing?.table !== activeTable.name) return;
    const changed = editing.fields.filter(({ initial, draft }) => sqliteFieldDraftChanged(initial, draft));
    if (!changed.length) {
      setEditing(null);
      setWriteError("");
      return;
    }
    try {
      const bindings = changed.map(({ column, draft }) => writeBinding(column, draft));
      const assignments = changed.map(({ column }, index) => `${quoteSqlIdentifier(column)} = ${bindings[index].placeholder}`).join(", ");
      const before = Object.fromEntries(changed.map(({ column, original }) => [column, displaySqliteCell(original)]));
      const after = Object.fromEntries(changed.map(({ column }, index) => [column, displaySqliteCell(bindings[index].value)]));
      const where = sqliteRowWhere(editing.target, schemaColumns);
      if (!where) throw new Error(t.this_table_has_no_safe_internal_row_identifier_and_is_read_only);
      const undo = createUndoSnapshot();
      writeSqliteSingleRow(db, `UPDATE ${quoteSqlIdentifier(activeTable.name)} SET ${assignments} WHERE ${where.sql}`, [...bindings.map(({ parameter }) => parameter), ...where.params], t.sqliteRowNotChanged);
      setUndoState(undo);
      appendChange({
        action: "row-update",
        table: activeTable.name,
        ...rowTargetLog(editing.target),
        before: JSON.stringify(before),
        after: JSON.stringify(after),
        detail: `Updated ${changed.map(({ column }) => column).join(", ")}`
      });
      setEditing(null);
      setWriteError("");
      setDirty(true);
      refreshTables(activeTable.name);
      setError("");
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const saveSelectedCell = () => {
    const db = dbRef.current;
    if (!db || !editingEnabled || !activeTable || !selectedCell || !data.editable) return;
    const target = sqliteRowTarget(data, selectedCell.rowIndex);
    if (!target) return;
    const writable = writableColumns.get(selectedCell.column);
    if (!writable) return;
    if (!sqliteFieldDraftChanged(sqliteFieldDraft(selectedCell.value, writable.type), selectedCellDraft)) {
      setCellEditOpen(false);
      setWriteError("");
      return;
    }
    try {
      const binding = writeBinding(selectedCell.column, selectedCellDraft);
      const before = displaySqliteCell(selectedCell.value);
      const after = displaySqliteCell(binding.value);
      const where = sqliteRowWhere(target, schemaColumns);
      if (!where) throw new Error(t.this_table_has_no_safe_internal_row_identifier_and_is_read_only);
      const undo = createUndoSnapshot();
      writeSqliteSingleRow(db, `UPDATE ${quoteSqlIdentifier(activeTable.name)} SET ${quoteSqlIdentifier(selectedCell.column)} = ${binding.placeholder} WHERE ${where.sql}`, [binding.parameter, ...where.params], t.sqliteRowNotChanged);
      setUndoState(undo);
      appendChange({
        action: "cell-update",
        table: activeTable.name,
        ...rowTargetLog(target),
        column: selectedCell.column,
        before,
        after,
        detail: `Updated ${selectedCell.column} from ${limitReportText(before, 220)} to ${limitReportText(after, 220)}`
      });
      setCellEditOpen(false);
      setWriteError("");
      setDirty(true);
      refreshTables(activeTable.name);
      setError("");
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const startCreate = () => {
    if (creating || !editingEnabled || !data.editable || activeTable?.type !== "table" || !writableColumns.size) return;
    confirmDraftAction("discard", () => {
      clearDraftEditors();
      setCreating(Object.fromEntries(Array.from(writableColumns.keys(), (name) => [name, { kind: "default", text: "" }])));
    });
  };

  const saveCreate = () => {
    const db = dbRef.current;
    if (!db || !editingEnabled || !data.editable || !activeTable || !creating) return;
    try {
      const fields = Array.from(writableColumns.keys()).flatMap((name) => {
        const draft = creating[name];
        return draft && draft.kind !== "default" ? [{ name, binding: writeBinding(name, draft) }] : [];
      });
      const names = fields.map(({ name }) => quoteSqlIdentifier(name)).join(", ");
      const placeholders = fields.map(({ binding }) => binding.placeholder).join(", ");
      const undo = createUndoSnapshot();
      db.run(
        fields.length
          ? `INSERT INTO ${quoteSqlIdentifier(activeTable.name)} (${names}) VALUES (${placeholders})`
          : `INSERT INTO ${quoteSqlIdentifier(activeTable.name)} DEFAULT VALUES`,
        fields.map(({ binding }) => binding.parameter)
      );
      setUndoState(undo);
      appendChange({
        action: "row-insert",
        table: activeTable.name,
        rowid: null,
        after: JSON.stringify(Object.fromEntries(fields.map(({ name, binding }) => [name, displaySqliteCell(binding.value)]))),
        detail: `Inserted row with ${fields.length} explicit column value(s)`
      });
      setCreating(null);
      setWriteError("");
      setDirty(true);
      refreshTables(activeTable.name);
      setError("");
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const deleteRow = (target: SqliteRowTarget, row: SqliteValue[]) => {
    const db = dbRef.current;
    if (!db || !activeTable || !editingEnabled || !data.editable) return;
    try {
      const where = sqliteRowWhere(target, schemaColumns);
      if (!where) throw new Error(t.this_table_has_no_safe_internal_row_identifier_and_is_read_only);
      const undo = createUndoSnapshot();
      const before = sqliteRowJsonPayload(data.columns, row);
      writeSqliteSingleRow(db, `DELETE FROM ${quoteSqlIdentifier(activeTable.name)} WHERE ${where.sql}`, where.params, t.sqliteRowNotChanged);
      setUndoState(undo);
      appendChange({
        action: "row-delete",
        table: activeTable.name,
        ...rowTargetLog(target),
        before: JSON.stringify(before),
        detail: `Deleted ${rowTargetLabel(target)}`
      });
      setDirty(true);
      clearDraftEditors();
      const selectedTarget = selectedCell && sqliteRowTarget(data, selectedCell.rowIndex);
      if (selectedTarget && sqliteRowTargetKey(selectedTarget) === sqliteRowTargetKey(target)) setCellAnchor(null);
      refreshTables(activeTable.name);
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const recordQuery = (query: string, result: SqliteDataSet, mutating: boolean) => {
    setQueryHistory((previous) => [{
      id: `${Date.now()}-${previous.length + 1}`,
      at: new Date().toISOString(),
      sql: query,
      rows: result.values.length,
      columns: result.columns.length,
      mutating,
      message: result.message,
    }, ...previous.filter((entry) => entry.sql !== query)].slice(0, 30));
  };

  const runVisualQuery = (query: string) => {
    const db = dbRef.current;
    if (!db) return sqliteEmptyDataSet();
    const plan = planSqliteQuery(query);
    if (plan.mode !== "read" || plan.statements.length !== 1) throw new Error("Expected one read-only SELECT.");
    const result = runSqliteQuery(db, plan);
    recordQuery(query, result, false);
    return result;
  };

  const runQuery = () => {
    const db = dbRef.current;
    if (!db || !queryPlan.statements.length) return;
    if (queryMutating && !editingEnabled) {
      setQueryError(t.enable_edit_mode_before_running_a_modifying_statement);
      return;
    }
    setQueryError("");
    let staged: Database | undefined;
    try {
      let baseline: Uint8Array | undefined;
      if (queryPlan.mode === "isolated") {
        const SQL = sqlRef.current;
        if (!SQL) throw new Error(t.sqlite_incomplete_transaction);
        // Connection changes and explicit transactions cannot share an outer savepoint.
        baseline = db.export();
        staged = new SQL.Database(baseline);
      }
      const undo = queryMutating ? createUndoSnapshot(baseline) : null;
      const result = runSqliteQuery(staged ?? db, queryPlan);
      if (staged) {
        try {
          staged.run("BEGIN; ROLLBACK");
        } catch {
          throw new Error(t.sqlite_incomplete_transaction);
        }
        db.close();
        dbRef.current = staged;
        staged = undefined;
      }
      const trimmedSql = sql.trim();
      setQueryResult(result);
      setQueryResultSql(trimmedSql);
      recordQuery(trimmedSql, result, queryMutating);
      if (queryMutating) {
        clearDraftEditors();
        setUndoState(undo);
        setDirty(true);
        setCellAnchor(null);
        appendChange({
          action: "sql-execute",
          table: activeTable?.name ?? "",
          rowid: null,
          detail: limitReportText(trimmedSql, 1200)
        });
        refreshTables(activeTable?.name);
      }
    } catch (caught) {
      setQueryResult(sqliteEmptyDataSet());
      setQueryError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      staged?.close();
    }
  };

  const exportSavedDatabase = () => {
    const db = dbRef.current;
    if (!db) return;
    try {
      const bytes = new Uint8Array(db.export());
      const base = fileName.replace(/\.(db|sqlite|sqlite3)$/i, "") || "database";
      downloadBlob(`${base}-forensicspp.sqlite`, new Blob([bytes.buffer], { type: "application/vnd.sqlite3" }));
      setOriginalBytes(bytes);
      setDirty(false);
      setUndoState(null);
      void persistSqliteSession({ name: fileName, size: fileSize, shm: hasShm, isDirty: false, changes: changeLog, baseline: bytes });
    } catch (caught) {
      messageApi.error(`${t.sqliteExportFailed} · ${caught instanceof Error ? caught.message : String(caught)}`);
    }
  };
  const exportDatabase = () => confirmDraftAction("export", exportSavedDatabase);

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
  const downloadDataCsv = (target: SqliteDataSet, name: string) => downloadBlob(`${name}-${Date.now()}.csv`,
    new Blob(Array.from(sqliteCsvChunks(target.columns, target.values)), { type: "text/csv;charset=utf-8" }));
  const renderQueryResult = (resultSql: string, result: SqliteDataSet, scope?: "visual" | "remote") => <SqliteQueryResults t={t} data={result}
    widths={result.columns.map((column) => sqliteColumnPreferredWidth(column))} previewLimit={SQLITE_CELL_PREVIEW_LIMIT}
    onInspect={(index, trigger, fieldIndex, reveal) => {
      rowInspectionTrigger.current = trigger;
      setRowInspection({ source: result, index, fieldIndex, offset: 0, scope, reveal });
    }}
    onCopyCsv={() => copyDataCsv(result)}
    onExportCsv={() => downloadDataCsv(result, "sqlite-query")}
    onExportJson={() => downloadJsonFile("sqlite-query.json", sqliteQueryExport(resultSql, result))} />;

  const exportCurrentTable = async () => {
    const db = dbRef.current;
    if (!db || !activeTable || data === EMPTY_SQLITE_BROWSE || tableCsvRef.current) return;
    const controller = new AbortController();
    tableCsvRef.current = controller;
    const table = activeTable.name;
    const total = data.totalRows == null ? null : Math.min(TABLE_CSV_LIMIT, data.totalRows);
    setTableCsv({ phase: "running", table, rows: 0, total });
    try {
      const { blob, rows, truncated } = await exportSqliteTableCsv(db, activeTable, schemaColumns, {
        filter: tableFilter, filterColumn: tableFilterColumn, sortColumn, sortDirection, limit: TABLE_CSV_LIMIT,
      }, controller.signal, rows => {
        if (tableCsvRef.current === controller) setTableCsv({ phase: "running", table, rows, total });
      });
      if (tableCsvRef.current !== controller) return;
      downloadBlob(`${table}-${Date.now()}.csv`, blob);
      setTableCsv({ phase: "ready", table, rows, truncated });
    } catch (caught) {
      if (tableCsvRef.current === controller) {
        setTableCsv({ phase: "error", message: caught instanceof Error ? caught.message : String(caught) });
      }
    } finally {
      if (tableCsvRef.current === controller) tableCsvRef.current = null;
    }
  };
  const importCsvTable = (name: string, imported: SqliteCsvData) => {
    const db = dbRef.current;
    if (!db || !editingEnabled) throw new Error(t.enable_edit_mode_before_running_a_modifying_statement);
    const undo = createUndoSnapshot();
    importSqliteCsv(db, name, imported);
    clearDraftEditors();
    setUndoState(undo);
    appendChange({ action: "sql-execute", table: name, rowid: null, detail: `CSV/TSV import: ${imported.rows.length} rows` });
    setDirty(true);
    setCsvImportOpen(false);
    refreshTables(name);
    setSqlitePage("data");
  };
  const copySqliteRow = (target: SqliteDataSet, row: SqliteValue[]) => {
    void copyText(JSON.stringify(sqliteRowJsonPayload(target.columns, row), null, 2));
  };
  const copySelectedRow = () => {
    const rowJson = sqliteSelectedRowJson(data, selectedCell);
    if (rowJson) void copyText(rowJson);
  };
  const selectBrowseCell = (rowIndex: number, column: string) => {
    if (currentBrowse) {
      const target = sqliteRowTarget(data, rowIndex);
      setCellAnchor({ table: selectedTable, page: currentBrowse.page, rowIndex, column, rowid: target?.rowid ?? null, primaryKey: target?.primaryKey });
    }
  };
  const openInlineEditor = (rowIndex: number, column: string, value: SqliteValue) => {
    if (!editingEnabled) {
      messageApi.info(t.enable_edit_mode_first);
      return;
    }
    const writable = writableColumns.get(column);
    if (!data.editable || !sqliteRowTarget(data, rowIndex) || !writable) {
      messageApi.warning(t.this_table_or_view_cannot_be_edited_directly);
      return;
    }
    confirmDraftAction("discard", () => {
      clearDraftEditors();
      selectBrowseCell(rowIndex, column);
      const draft = sqliteFieldDraft(value, writable.type);
      selectedCellInitialDraft.current = draft;
      setSelectedCellDraft(draft);
      setCellEditOpen(true);
    });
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
    const text = typeof selectedCell.value === "string" ? selectedCell.value : displaySqliteCell(selectedCell.value);
    downloadTextFile(`${activeTable.name}-${rowPart}-${safeColumn}.txt`, text, "text/plain;charset=utf-8");
  };
  const pageTotalRows = currentBrowse?.schema.count?.key === countKey ? currentBrowse.schema.count.totalRows : data.totalRows;
  const canGoNext = pageTotalRows == null ? data.values.length >= limit : offset + limit < pageTotalRows;
  const pageEnd = data.totalRows == null ? offset + data.values.length : Math.min(offset + limit, data.totalRows);
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = pageTotalRows == null ? null : Math.max(1, Math.ceil(pageTotalRows / limit));
  const browsePageScope = JSON.stringify([selectedTable, countKey, limit, sortColumn, sortDirection]);
  const inspectBrowseRow = (index: number, trigger: HTMLElement, fieldIndex?: number) => {
    const db = dbRef.current;
    if (!db || !activeTable) return;
    rowInspectionTrigger.current = trigger;
    setRowInspection({ source: data, index, offset, fieldIndex, reveal: (location, inspectedPage) => {
      if (dbRef.current === db) revealBrowseRecord(location, inspectedPage);
    }, browse: {
      pageSize: limit,
      readPage: pageOffset => {
        if (dbRef.current !== db) throw new Error(t.sqliteRecordPageReadFailed);
        return loadSqliteTableRows(db, activeTable, schemaColumns, limit, pageOffset, tableFilter,
          sortColumn, sortDirection, tableFilterColumn, pageTotalRows);
      },
    } });
  };
  const changeBrowseView = (action: () => void, options?: { afterDialog: boolean }) => confirmDraftAction("discard", () => {
    if (cellEditOpen) {
      setCellEditOpen(false);
      setWriteError("");
    }
    action();
  }, hasInlineDraft, options?.afterDialog);

  const revealBrowseRecord = (location: SqliteRecordLocation, inspectedPage?: SqliteDataSet) => {
    if (!activeTable) return;
    if (location.offset === offset) {
      focusSqliteRecord(dataScrollRef.current, location.index, location.fieldIndex);
      return;
    }
    // Let the draft dialog restore focus before moving it to the requested record.
    changeBrowseView(() => {
      // Reuse the inspected page when available. A view may return different values on a second read.
      browseRecordToReveal.current = { ...location, table: activeTable, view: browseView, data: inspectedPage };
      setOffset(location.offset);
    }, { afterDialog: true });
  };
  const jumpToBrowseRow = (index: number, fieldIndex?: number) => {
    revealBrowseRecord({ offset: Math.floor(index / limit) * limit, index: index % limit, fieldIndex });
  };
  const applyTableFilter = () => {
    const next = tableFilterDraft.trim();
    if (next === tableFilter && offset === 0) return;
    changeBrowseView(() => {
      setTableFilter(next);
      setOffset(0);
    });
  };
  const clearTableFilter = () => changeBrowseView(() => {
    setTableFilterDraft("");
    setTableFilter("");
    setOffset(0);
  });
  const toggleSqliteSort = (column: string) => changeBrowseView(() => {
    if (sortColumn === column) {
      setSortDirection((current) => current === "asc" ? "desc" : "asc");
    } else {
      setSortColumn(column);
      setSortDirection("asc");
    }
    setOffset(0);
  });
  const changeOffset = (next: number) => {
    if (next !== offset) changeBrowseView(() => setOffset(next));
  };
  const applyBrowseColumns = ({ visible, rowLabel }: SqliteColumnView) => {
    const changesVisibility = visible !== browseVisibleIndices;
    const visibleSet = changesVisibility ? new Set(visible) : null;
    const hidden = visibleSet ? new Set(browseColumns.filter((_, index) => !visibleSet.has(index))) : hiddenColumns;
    const label = rowLabel === null ? null : browseColumns[rowLabel] ?? null;
    if (!changesVisibility && label === (columnView?.rowLabel ?? null)) return;
    const hidesSelectedCell = changesVisibility && cellAnchor?.table === selectedTable && hidden?.has(cellAnchor.column);
    const update = () => {
      setBrowseColumnViews(current => {
        const next = new Map(current);
        next.delete(selectedTable);
        if (hidden?.size || label !== null) next.set(selectedTable, { hidden, rowLabel: label, names: browseColumns });
        return next;
      });
      if (hidesSelectedCell) setCellAnchor(null);
      if (changesVisibility && dataScrollRef.current) dataScrollRef.current.scrollLeft = 0;
    };
    if (hidesSelectedCell && cellEditOpen) changeBrowseView(update);
    else update();
  };
  const sqliteColumnWidths = React.useMemo(
    () => displayedColumns.map((column) => columnWidths[sqliteColumnKey(column)] ?? sqliteColumnPreferredWidth(column)),
    [columnWidths, displayedColumns, sqliteColumnKey]
  );
  const showRowEditActions = editingEnabled && Boolean(currentBrowse?.data.editable);
  const fitBrowseColumns = displayedColumns.length < browseColumns.length && displayedColumns.length <= 2;
  const sqliteValueColumnsWidth = sqliteColumnWidths.reduce((sum, width) => sum + width, 0);
  const inspectedSource = active && rowInspection && (
    (sqlitePage === "data" && rowInspection.source === data)
    || (sqlitePage === "sql" && rowInspection.source === queryResult)
    || (sqlitePage === "visual" && rowInspection.scope === "visual")
    || (remoteOpen && rowInspection.scope === "remote")
  ) ? rowInspection : null;
  React.useEffect(() => {
    if (rowInspection && !inspectedSource) setRowInspection(null);
  }, [rowInspection, inspectedSource]);
  React.useEffect(() => {
    if (!active) setRemoteOpen(false);
  }, [active]);
  const cellValue = selectedCell?.value ?? null;
  const selectedCellDisplay = displaySqliteCell(cellValue, 8000);
  const selectedCellPreview = cellValue instanceof Uint8Array
    ? selectedCellPreviewMode === "hex" ? sqliteHexDump(cellValue) : previewText(cellValue, 8000) || selectedCellDisplay
    : selectedCellDisplay;
  const copyCell = () => {
    const text = cellValue instanceof Uint8Array && selectedCellPreviewMode === "hex"
      ? bytesToHex(cellValue)
      : typeof cellValue === "string" ? cellValue : selectedCellPreview;
    void copyText(text);
  };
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
  const inspector = <SqliteRowInspector t={t} selection={inspectedSource}
        navigationLabel={!remoteOpen && sqlitePage === "data" ? t.sqliteRecordsInBrowse : t.sqliteRecordsInResult}
        onClose={() => setRowInspection(null)} onAfterClose={reveal => {
          const trigger = rowInspectionTrigger.current;
          rowInspectionTrigger.current = null;
          if (!active) return;
          if (trigger?.isConnected) trigger.focus({ preventScroll: true });
          reveal?.();
        }} />;
  if (SQLITE_REMOTE_ENABLED && remoteOpen && active && window.location.protocol !== "file:") {
    return <div className="tool-grid sqlite-browser-grid">
      {inspector}
      <SqliteRemotePanel t={t} onClose={() => {
        setRemoteOpen(false);
        setRowInspection(null);
        requestAnimationFrame(() => sourcePanelRef.current?.querySelector<HTMLElement>("[data-sqlite-online]")?.focus());
      }}
        renderResult={(query, data) => renderQueryResult(query, data, "remote")} />
    </div>;
  }
  return (
    <div className={`tool-grid sqlite-browser-grid sqlite-browser-simple ${hasSqliteDb ? "has-sqlite" : "empty-sqlite"}`}>
      {messageContextHolder}
      {modalContextHolder}
      {csvImportOpen && <SqliteCsvImportDialog t={t} hasDraft={hasDraft} onClose={() => setCsvImportOpen(false)} onImport={importCsvTable} />}
      {inspector}
      <div ref={sourcePanelRef} className="tool-panel wide-panel sqlite-source-panel">
        <PanelTitle title={t.sqlite_database} />
        <input className="hidden-file-input" ref={inputRef} type="file" multiple aria-hidden="true" tabIndex={-1} onChange={(event) => { const files = Array.from(event.currentTarget.files ?? []); event.currentTarget.value = ""; requestFiles(files); }} />
        <div className={`desktop-drop-zone ${isSqliteDropActive ? "active" : ""}`} role="button" tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}
          onDragOver={(event) => { event.preventDefault(); setSqliteDropActive(true); }} onDragLeave={() => setSqliteDropActive(false)}
          onDrop={(event) => {
            setSqliteDropActive(false);
            const files = takeToolDropFiles(event, true);
            if (files) requestFiles(Array.from(files));
          }}>
          <strong>{fileName || t.dropFileTitle}</strong>
          <span>{hasSqliteDb ? `${formatBytes(fileSize)} · ${tables.length} ${t.sqliteTables}${walInfo ? ` · WAL ${walInfo.committedFrames}/${walInfo.frames}, ${t.checksum_verified}${walInfo.invalidFrame ? `, ${english ? `frame ${walInfo.invalidFrame} ignored` : `第 ${walInfo.invalidFrame} 帧已忽略`}` : ""}` : ""}${hasShm ? ` · ${t.shm_detected}` : ""}${sqliteSessionLabel ? ` · ${sqliteSessionLabel}` : ""}` : (forensicLoading ? (t.opening_database_and_checking_pages) : (t.select_the_database_and_optional_wal_shm_files_together))}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" loading={forensicLoading} disabled={forensicLoading} onClick={() => inputRef.current?.click()}>{t.sqliteOpenFile}</AButton>
          <AButton variant="outlined" disabled={forensicLoading} onClick={() => confirmDiscardBefore(() => void createSqliteDatabase())}>{t.sqliteNewDatabase}</AButton>
          {forensicLoading && <AButton variant="outlined" icon={<StopOutlined aria-hidden="true" />} onClick={() => forensicTaskRef.current?.abort()}>{t.cancelEdit}</AButton>}
          <AButton variant="outlined" disabled={!dbRef.current} onClick={exportDatabase}>{t.sqliteExportDb}</AButton>
          {SQLITE_REMOTE_ENABLED && window.location.protocol !== "file:" &&
            <AButton variant="outlined" data-sqlite-online disabled={forensicLoading} onClick={() => {
              stopTableCsv(false);
              setRemoteOpen(true);
            }}>{t.sqliteRemote}</AButton>}
          <AButton variant="text" disabled={!hasSqliteDb && !error} onClick={() => confirmDiscardBefore(clearSqliteWorkspace)}>{t.clear}</AButton>
        </div>
        {hasDraft && <p className="tool-storage-note" role="status">{t.sqliteDraftPending}</p>}
        {error && <ErrorNotice message={error} />}
        {skippedInputCount > 0 && <p className="tool-storage-note sqlite-skipped-inputs" role="status">{t.sqliteSkippedInputs.replace("{count}", String(skippedInputCount))}</p>}
      </div>

      {hasSqliteDb && <div className="sqlite-admin-shell wide-panel">
        <aside className="tool-panel sqlite-table-browser-panel">
          <div className="panel-heading-row"><PanelTitle title={fileName || t.sqliteTables} /><span className="status-pill">{visibleTables.length}/{tables.length}</span></div>
          <input ref={tableSearchRef} className="text-input" aria-label={t.search_tables_and_views} value={tableSearch}
            onChange={event => setTableSearch(event.currentTarget.value)} onKeyDown={handleTableSearchKey} placeholder={t.search_tables} />
          <div ref={tableListRef} className="sqlite-simple-table-list" onKeyDown={handleTableListKey}>
            {visibleTables.map((table) => {
              const selected = table.name === selectedTable;
              return <button className={selected ? "active" : ""} aria-current={selected || undefined} type="button" title={table.name}
                key={`${table.type}-${table.name}`} onClick={() => browseTable(table.name)}>
                <strong>{table.name}</strong><span>{sqliteObjectType(table.type)} · {table.rows ?? "--"} {t.rows}</span>
              </button>;
            })}
            {tableSearch.trim() && visibleTables.length === 0 && <p role="status" className="sqlite-table-search-empty">{t.no_matches}</p>}
          </div>
        </aside>

        <div className="sqlite-admin-main">
        <div className="sqlite-workspace-tabs-row">
          <ASegmentedGroup className="sqlite-page-tabs" value={sqlitePage} selects="single" aria-label={t.sqlite_workspace_pages}>
            <ASegmentedButton value="data" onClick={() => setSqlitePage("data")}>{t.browse}</ASegmentedButton>
            <ASegmentedButton value="schema" onClick={() => setSqlitePage("schema")}>{t.structure}</ASegmentedButton>
            <ASegmentedButton value="forensic" onClick={() => setSqlitePage("forensic")}>{t.forensics}</ASegmentedButton>
            <ASegmentedButton value="visual" onClick={() => { setVisualQueryOpened(true); setSqlitePage("visual"); }}>{t.sqliteVisualQuery}</ASegmentedButton>
            <ASegmentedButton value="sql" onClick={() => setSqlitePage("sql")}>SQL</ASegmentedButton>
            <ASegmentedButton value="changes" onClick={() => setSqlitePage("changes")}>{t.changes}{dirty ? " *" : ""}</ASegmentedButton>
          </ASegmentedGroup>
          {(sqlitePage === "data" || sqlitePage === "sql") && <div className={`sqlite-edit-mode ${editingEnabled ? "active" : ""}`}><span><EditOutlined aria-hidden="true" />{t.edit_mode}</span><Switch size="small" aria-label={t.toggle_edit_mode} checked={editingEnabled} onChange={(checked) => confirmDraftAction("discard", () => {
            setEditingEnabled(checked);
            if (!checked) clearDraftEditors();
          }, !checked && hasDraft)} /></div>}
        </div>

        {tableCsv && <div className="sqlite-table-csv-status" data-export-state={tableCsv.phase}>
          {tableCsv.phase === "running" && <>
            <div className="sqlite-table-csv-progress">
              <span>{t.sqliteCsvProgress.replace("{table}", () => tableCsv.table).replace("{count}", tableCsv.total === null
                ? tableCsv.rows.toLocaleString() : `${tableCsv.rows.toLocaleString()} / ${tableCsv.total.toLocaleString()}`)}</span>
              <AButton variant="outlined" onClick={() => stopTableCsv(true)}>{t.sqliteCancelCsv}</AButton>
            </div>
            <ALinearProgress label={t.sqliteDownloadTable} percent={tableCsv.total ? Math.min(100, tableCsv.rows / tableCsv.total * 100) : undefined} />
          </>}
          {tableCsv.phase === "ready" && <p role="status">
            {t.sqliteCsvReady.replace("{table}", () => tableCsv.table).replace("{count}", tableCsv.rows.toLocaleString())}
            {tableCsv.truncated && <> {t.csv_export_is_capped_at_50_000_rows}</>}
          </p>}
          {tableCsv.phase === "cancelled" && <p role="status">{t.sqliteCsvCancelled.replace("{table}", () => tableCsv.table)}</p>}
          {tableCsv.phase === "error" && <ErrorNotice message={tableCsv.message} />}
        </div>}

        {sqlitePage === "data" && <div ref={browseWorkspaceRef} className="sqlite-data-workspace">
          <div className="tool-panel sqlite-main-data-panel">
            <div className="panel-heading-row"><PanelTitle title={activeTable ? `${activeTable.name}` : t.sqliteData} /><span className="status-pill">{sqlitePageStatus}</span></div>
            <div className="sqlite-simple-controls">
              <div className="sqlite-filter-control">
                <ASelect
                  className="sqlite-filter-column-select"
                  aria-label={t.filter_column}
                  value={tableFilterColumn}
                  onChange={(value) => {
                    if (String(value) === tableFilterColumn) return;
                    if (tableFilter) changeBrowseView(() => { setTableFilterColumn(String(value)); setOffset(0); });
                    else setTableFilterColumn(String(value));
                  }}
                  options={[
                    { value: "", label: t.all_columns },
                    ...columns.map((column) => ({ value: column.name, label: column.name }))
                  ]}
                />
                <input className="text-input" aria-label={t.filter_current_table_rows} value={tableFilterDraft} onChange={(event) => setTableFilterDraft(event.currentTarget.value)} onKeyDown={(event) => { if (event.key === "Enter") applyTableFilter(); }} placeholder={t.filter_rows} />
                <AButton variant="filled" icon={<SearchOutlined aria-hidden="true" />} disabled={!tableFilterDraft.trim() && !tableFilter} onClick={applyTableFilter}>{t.filter}</AButton>
                {tableFilter && <AButton variant="text" onClick={clearTableFilter}>{t.clear}</AButton>}
              </div>
              <label className="sqlite-page-size-control"><span>{t.rows}</span><ASelect aria-label={t.rows_per_page} value={limit} onChange={(value) => {
                if (value !== limit) changeBrowseView(() => { setLimit(value as SqliteBrowseReview["limit"]); setOffset(0); });
              }} options={sqliteBrowsePageSizes.map(value => ({ value, label: String(value) }))} /></label>
              <SqliteColumnJump t={t} columns={browseColumns} visible={browseVisibleIndices} scroller={dataScrollRef} />
              <SqliteColumnPicker t={t} columns={browseColumns} visible={browseVisibleIndices}
                rowLabel={rowLabelIndex < 0 ? null : rowLabelIndex} onApply={applyBrowseColumns} />
              <AButton variant="outlined" disabled={!data.values.length} onClick={() => copyDataCsv(data)}>{t.sqliteCopyPageCsv}</AButton>
              <AButton variant="outlined" disabled={data === EMPTY_SQLITE_BROWSE || tableCsv?.phase === "running"}
                title={t.csv_export_is_capped_at_50_000_rows} onClick={() => confirmDraftAction("export", () => void exportCurrentTable())}>
                {tableFilter ? t.sqliteDownloadMatching : t.sqliteDownloadTable}
              </AButton>
              <AButton variant="outlined" disabled={!editingEnabled || !data.editable} onClick={startCreate}>{t.sqliteNewRow}</AButton>
              {editingEnabled && <AButton variant="outlined" onClick={() => setCsvImportOpen(true)}>{t.sqliteImportCsv}</AButton>}
            </div>
            <div className="sqlite-pagination-row">
              <span role="status">{data.values.length ? `${offset + 1}-${pageEnd}` : "0"} · {t.page} {currentPage}{totalPages ? ` / ${totalPages}` : ""}{t.s}</span>
              <div className="sqlite-pagination-buttons">
                <AButton variant="outlined" icon={<DoubleLeftOutlined aria-hidden="true" />} aria-label={t.first_page} title={t.first_page} disabled={offset <= 0} onClick={() => changeOffset(0)} />
                <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.previous_page} title={t.previous_page} disabled={offset <= 0} onClick={() => changeOffset(Math.max(0, offset - limit))} />
                <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.next_page} title={t.next_page} disabled={!canGoNext} onClick={() => changeOffset(offset + limit)} />
                <AButton variant="outlined" icon={<DoubleRightOutlined aria-hidden="true" />} aria-label={t.last_page} title={t.last_page} disabled={!totalPages || currentPage >= totalPages} onClick={() => totalPages && changeOffset((totalPages - 1) * limit)} />
              </div>
              {totalPages !== null && <PageJump t={t} page={currentPage - 1} pageCount={totalPages} scope={browsePageScope}
                onPageChange={page => changeOffset(page * limit)} />}
              <SqliteRowJump t={t} count={pageTotalRows} scope={browsePageScope} scroller={dataScrollRef} onJump={jumpToBrowseRow} />
            </div>
            {data.values.length > 0 && <SqliteCellShortcuts t={t} id={cellShortcuts} scroller={dataScrollRef} editable={editingEnabled && data.editable} />}
            <div className="table-scroll sqlite-data-scroll" ref={dataScrollRef} aria-busy={currentBrowse != null && data === EMPTY_SQLITE_BROWSE}>
              {displayedColumns.length ? <table className={`data-table sqlite-data-table sqlite-browse-table${showRowEditActions ? " sqlite-browse-table--editing" : ""}${fitBrowseColumns ? " sqlite-data-table--fitted" : ""}`}
                aria-describedby={data.values.length ? cellShortcuts : undefined} onFocus={rememberSqliteCell}
                onKeyDown={event => handleSqliteCellKey(event, {
                  inspect: (row, column, cell) => inspectBrowseRow(row, cell, column),
                  edit: editingEnabled ? (row, column) => openInlineEditor(row, data.columns[column], data.values[row][column] ?? null) : undefined,
                  readValue: (row, column) => data.values[row][column] ?? null,
                  paging: { offset, pageSize: limit, count: pageTotalRows, reveal: jumpToBrowseRow },
                })}
                style={{ "--sqlite-value-columns-width": `${sqliteValueColumnsWidth}px`, "--sqlite-visible-columns": displayedColumns.length } as React.CSSProperties}>
                <colgroup><col className="sqlite-action-col" />{displayedColumns.map((column, index) => <col className="sqlite-value-col" style={{ "--sqlite-column-width": `${sqliteColumnWidths[index]}px` } as React.CSSProperties} key={column} />)}</colgroup>
                <thead><tr><th className="sqlite-action-cell" scope="col">{t.row}
                  {rowLabelName !== undefined && <span className="sqlite-row-label-heading" title={rowLabelName}>{rowLabelName}</span>}
                </th>{displayedColumns.map((column, index) => <th className={sortColumn === column ? "is-sorted" : ""} key={column} title={column}><button className="sqlite-column-sort" type="button" onClick={() => toggleSqliteSort(column)} aria-label={`${t.sort_by} ${column}${sortColumn === column ? `, ${sortDirection}` : ""}`}><span className="sqlite-column-label">{column}</span>{sortColumn === column ? (sortDirection === "asc" ? <CaretUpOutlined aria-hidden="true" /> : <CaretDownOutlined aria-hidden="true" />) : null}</button><span className="sqlite-column-resizer" role="separator" aria-label={`${t.resize} ${column}`} aria-orientation="vertical" tabIndex={0} onPointerDown={(event) => beginSqliteColumnResize(event, column, sqliteColumnWidths[index])} onDoubleClick={(event) => { event.stopPropagation(); resizeSqliteColumn(column, sqliteColumnPreferredWidth(column)); }} onKeyDown={(event) => { if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return; event.preventDefault(); resizeSqliteColumn(column, sqliteColumnWidths[index] + (event.key === "ArrowRight" ? 12 : -12) * (event.shiftKey ? 3 : 1)); }} /></th>)}</tr></thead>
                <tbody>{data.values.map((row, rowIndex) => {
                  const target = sqliteRowTarget(data, rowIndex);
                  const position = offset + rowIndex + 1;
                  return <tr key={target ? sqliteRowTargetKey(target) : `index:${rowIndex}`} className={selectedCell?.rowIndex === rowIndex ? "sqlite-row-selected" : undefined}>
                  <th className="sqlite-action-cell" scope="row">
                    <span className="sqlite-row-number">#{position.toLocaleString()}</span>
                    <div className="button-row compact-buttons sqlite-row-action-buttons">
                    <AButton variant="text" icon={<FileSearchOutlined aria-hidden="true" />} aria-label={`${t.sqliteInspectRow} ${position}`} title={t.sqliteInspectRow}
                      onClick={event => inspectBrowseRow(rowIndex, event.currentTarget)} />
                    <AButton variant="text" icon={<CopyOutlined aria-hidden="true" />} aria-label={sqliteRowActions.copy} title={sqliteRowActions.copy} onClick={() => copySqliteRow(data, row)} />
                    {editingEnabled && data.editable && target && <>
                      <AButton variant="text" icon={<EditOutlined aria-hidden="true" />} aria-label={sqliteRowActions.edit} title={sqliteRowActions.edit} onClick={() => startEdit(rowIndex)} />
                      <Popconfirm title={`${t.sqliteDeleteRow}: ${rowTargetLabel(target)}?`} description={hasDraft ? t.sqliteDraftDiscardDetail : undefined} okText={t.sqliteDeleteRow} cancelText={t.cancelEdit} okButtonProps={{ danger: true }} onConfirm={() => deleteRow(target, row)}><AButton variant="text" danger icon={<DeleteOutlined aria-hidden="true" />} aria-label={sqliteRowActions.delete} title={sqliteRowActions.delete} /></Popconfirm>
                    </>}
                    </div>
                    {rowLabelName !== undefined && <SqliteRowLabel label={rowLabelName} column={rowLabelIndex} value={row[rowLabelIndex] ?? null}
                      onInspect={trigger => inspectBrowseRow(rowIndex, trigger, rowLabelIndex)} />}
                  </th>
                  {browseVisibleIndices.map(columnIndex => {
                    const column = data.columns[columnIndex];
                    const value = row[columnIndex] ?? null;
                    const preview = displaySqliteCell(value, SQLITE_CELL_PREVIEW_LIMIT);
                    const active = selectedCell?.rowIndex === rowIndex && selectedCell.columnIndex === columnIndex;
                    const inlineEditing = active && cellEditOpen;
                    return <td className={`${active ? "active-cell" : ""} ${inlineEditing ? "editing-cell" : ""}`} key={column}
                      title={inlineEditing ? undefined : preview} tabIndex={-1} data-sqlite-column={columnIndex}
                      onClick={event => {
                        if (inlineEditing) return;
                        const trigger = event.currentTarget;
                        const touch = "pointerType" in event.nativeEvent && event.nativeEvent.pointerType === "touch";
                        changeBrowseView(() => {
                          selectBrowseCell(rowIndex, column);
                          if (touch && (!editingEnabled || !data.editable)) inspectBrowseRow(rowIndex, trigger, columnIndex);
                        });
                      }}
                      onDoubleClick={event => {
                        if (inlineEditing) return;
                        if (editingEnabled && data.editable) openInlineEditor(rowIndex, column, value);
                        else inspectBrowseRow(rowIndex, event.currentTarget, columnIndex);
                      }}>{inlineEditing ? (
                      <div className="sqlite-inline-field" onClick={(event) => event.stopPropagation()} onDoubleClick={(event) => event.stopPropagation()}>
                        <SqliteFieldEditor t={t} name={column} inline draft={selectedCellDraft} onChange={(draft) => { setSelectedCellDraft(draft); setWriteError(""); }}
                          onKeyDown={(event) => {
                            if (event.nativeEvent.isComposing || event.target instanceof HTMLSelectElement) return;
                            if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); saveSelectedCell(); }
                            else if (event.key === "Escape") { event.preventDefault(); setCellEditOpen(false); setWriteError(""); }
                          }} />
                        {writeError && <div className="analysis-text-warn" role="alert">{writeError}</div>}
                        <div className="button-row compact-buttons">
                          <AButton size="small" variant="text" onClick={saveSelectedCell}>{t.save}</AButton>
                          <AButton size="small" variant="text" onClick={() => { setCellEditOpen(false); setWriteError(""); }}>{t.cancelEdit}</AButton>
                        </div>
                      </div>
                    ) : preview}</td>;
                  })}
                </tr>;
                })}</tbody>
              </table> : <div className="empty-state">--</div>}
            </div>
          </div>

          {selectedCell && <div className="tool-panel sqlite-simple-cell-panel">
            <div className="panel-heading-row"><PanelTitle title={`${selectedCell.column}`} /><div className="button-row compact-buttons"><span className="status-pill">{selectedCell.rowid == null && !selectedCell.primaryKey ? `${t.row} ${offset + selectedCell.rowIndex + 1}` : rowTargetLabel(selectedCell)}</span>{selectedCell.value instanceof Uint8Array && <ASegmentedGroup value={selectedCellPreviewMode} selects="single" aria-label={t.cell_preview_format}><ASegmentedButton value="text" onClick={() => setSelectedCellPreviewMode("text")}>{t.text}</ASegmentedButton><ASegmentedButton value="hex" onClick={() => setSelectedCellPreviewMode("hex")}>Hex</ASegmentedButton></ASegmentedGroup>}</div></div>
            <InfoTable rows={[[t.componentType, typeof cellValue === "number" ? t.sqliteNumericValue : sqliteValueKind(cellValue)], [t.fileSize, formatBytes(sqliteValueSize(cellValue))], ...(cellValue instanceof Uint8Array ? [[t.signature, sqliteValueSignature(cellValue)] as [string, string]] : [])]} />
            <AutoTextarea aria-label={t.selected_cell_value} className="single-textarea sqlite-cell-value" value={selectedCellPreview} readOnly />
            <div className="action-row"><AButton variant="outlined" disabled={cellValue === "" || (cellValue instanceof Uint8Array && !cellValue.length)} onClick={copyCell}>{cellValue instanceof Uint8Array && selectedCellPreviewMode === "hex" ? t.sqliteCopyFullHex : t.copy}</AButton><AButton variant="outlined" onClick={copySelectedRow}>{t.copy_row_json}</AButton><AButton variant="outlined" onClick={downloadSelectedCell}>{t.sqliteDownloadCell}</AButton></div>
          </div>}

          {editing && <div className="tool-panel sqlite-row-editor-panel">
            <PanelTitle title={`${t.editRow}: ${rowTargetLabel(editing.target)}`} />
            <div className="sqlite-editor-fields">{editing.fields.map(({ column, draft }) =>
              <SqliteFieldEditor key={column} t={t} name={column} draft={draft} onChange={(next) => {
                setEditing((current) => current && { ...current, fields: current.fields.map((field) => field.column === column ? { ...field, draft: next } : field) });
                setWriteError("");
              }} />
            )}</div>
            {writeError && <ErrorNotice message={writeError} />}
            <div className="action-row"><AButton variant="filled" onClick={saveEdit}>{t.saveChanges}</AButton><AButton variant="text" onClick={() => { setEditing(null); setWriteError(""); }}>{t.cancelEdit}</AButton></div>
          </div>}
          {creating && <div className="tool-panel sqlite-row-editor-panel">
            <PanelTitle title={t.sqliteNewRow} />
            <div className="sqlite-editor-fields">{Array.from(writableColumns.values(), ({ name, type }) =>
              <SqliteFieldEditor key={name} t={t} name={name} draft={creating[name]}
                defaultKind={preferredSqliteWriteKind(type)} onChange={(draft) => {
                  setCreating((current) => current && { ...current, [name]: draft });
                  setWriteError("");
                }} />
            )}</div>
            {writeError && <ErrorNotice message={writeError} />}
            <div className="action-row"><AButton variant="filled" onClick={saveCreate}>{t.saveChanges}</AButton><AButton variant="text" onClick={() => { setCreating(null); setWriteError(""); }}>{t.cancelEdit}</AButton></div>
          </div>}
        </div>}

        {sqlitePage === "sql" && <div className="tool-panel wide-panel sqlite-simple-sql-panel">
          <div className="panel-heading-row"><PanelTitle title={t.sqliteSql} />{queryMutating ? <Popconfirm disabled={!editingEnabled} title={t.run_this_modifying_sql_statement} description={hasDraft ? t.sqliteDraftDiscardDetail : undefined} okText={t.run} cancelText={t.cancelEdit} onConfirm={runQuery}><AButton variant="filled" danger disabled={!queryPlan.statements.length || !editingEnabled}>{t.runSql}</AButton></Popconfirm> : <AButton variant="filled" disabled={!queryPlan.statements.length} onClick={runQuery}>{t.runSql}</AButton>}</div>
          <details className="sqlite-query-examples">
            <summary>{t.query_examples}</summary>
            <div className="sqlite-template-list">{sqliteTemplates.slice(0, 6).map((template) => <button className="sqlite-template-item" type="button" key={template.label} onClick={() => { setSql(template.sql); setQueryError(""); }}><strong>{template.label}</strong><span>{template.detail}</span></button>)}</div>
          </details>
          <AutoTextarea className="single-textarea sqlite-query-input" aria-label={t.sqliteSql} value={sql} onChange={(event) => { setSql(event.currentTarget.value); setQueryError(""); }} />
          {queryError && <ErrorNotice message={queryError} />}
          {renderQueryResult(queryResultSql, queryResult)}
        </div>}

        {visualQueryOpened && dbRef.current && <SqliteVisualQueryPanel db={dbRef.current} tables={tables} initialTable={selectedTable} english={english} visible={sqlitePage === "visual"}
            onRun={runVisualQuery} onOpenSql={(query) => { setSql(query); setQueryError(""); setSqlitePage("sql"); }}
            renderResult={(query, data) => renderQueryResult(query, data, "visual")} />}

        {sqlitePage === "schema" && dbRef.current && <SqliteSchemaPanel db={dbRef.current} table={activeTable}
          columns={schemaColumns} indexes={indexes} tables={tables} objects={objects} pragmaRows={pragmaRows}
          t={t} objectType={sqliteObjectType} onSelectTable={browseTable} onBrowseTable={(name) => browseTable(name, () => setSqlitePage("data"))} />}

        {sqlitePage === "forensic" && forensicAnalysis && <SqliteForensicPanel analysis={forensicAnalysis} shm={shmInspection} shmHeader={sourceShmRef.current?.header}
          english={english} readWalFrame={(index) => {
            const inspection = forensicAnalysis.wal;
            const frame = inspection?.frames[index - 1];
            const source = sourceWalRef.current;
            return inspection && frame && source ? sqliteWalFramePayload(source.bytes, frame, inspection.info.pageSize) : null;
          }} />}

        {sqlitePage === "changes" && <div className="tool-panel wide-panel sqlite-simple-changes-panel">
          <div className="panel-heading-row"><PanelTitle title={t.sqliteChangeLog} /><div className="button-row compact-buttons">
            <AButton variant="outlined" icon={<UndoOutlined aria-hidden="true" />} disabled={!undoState} onClick={() => confirmDraftAction("discard", undoLastChange)}>{t.undo_last}</AButton>
            <AButton variant="filled" onClick={exportDatabase}>{t.sqliteExportDb}</AButton>
            <Popconfirm disabled={!dirty || !originalBytes} title={t.discard_all_changes_since_the_last_export} description={hasDraft ? t.sqliteDraftDiscardDetail : undefined} okText={t.sqliteDiscardChanges} cancelText={t.cancelEdit} okButtonProps={{ danger: true }} onConfirm={() => void discardSqliteChanges()}>
              <AButton variant="outlined" disabled={!dirty || !originalBytes}>{t.sqliteDiscardChanges}</AButton>
            </Popconfirm>
            <AButton variant="outlined" disabled={!changeLog.length} onClick={exportChangeLog}>{t.sqliteExportChangeLog}</AButton>
          </div></div>
          {changeLog.length ? <div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{sqliteLabels.time}</th><th>{sqliteLabels.action}</th><th>{sqliteLabels.table}</th><th>{sqliteLabels.row}</th><th>{sqliteLabels.column}</th><th>{sqliteLabels.detail}</th></tr></thead><tbody>{changeLog.slice().reverse().map((entry) => <tr key={entry.id}><td>{entry.at}</td><td>{entry.action}</td><td>{entry.table || "--"}</td><td>{entry.rowid ?? entry.primaryKey ?? "--"}</td><td>{entry.column ?? "--"}</td><td>{entry.detail}</td></tr>)}</tbody></table></div> : <div className="empty-state">{t.no_local_changes}</div>}
        </div>}
        </div>
      </div>}
    </div>
  );

}
