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
import type { Database } from "sql.js";
import { AButton, ASelect, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../../components/ui";
import { ErrorNotice } from "../../components/AnalysisNotice";
import type { Translation } from "../../i18n";
import type { SqliteColumnInfo, SqliteDataSet, SqliteIndexInfo, SqliteObjectInfo, SqliteTableInfo } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadJsonFile, downloadTextFile } from "../../utils/files";
import { displaySqliteValue, quoteSqlIdentifier, sqliteQueryExport } from "./analyzer";
import { checkSqliteForeignKeys, getSqliteForeignKeys, SQLITE_FOREIGN_KEY_CHECK_LIMIT } from "./schema";

const OBJECT_PAGE_SIZE = 50;
const objectTypes = ["table", "view", "index", "trigger"];
const sqliteName = (name: string) => name.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

export function SqliteSchemaPanel({ db, table, columns, indexes, tables, objects, pragmaRows, t, objectType, onSelectTable, onBrowseTable }: {
  db: Database;
  table: SqliteTableInfo | null;
  columns: SqliteColumnInfo[];
  indexes: SqliteIndexInfo[];
  tables: SqliteTableInfo[];
  objects: SqliteObjectInfo[];
  pragmaRows: Array<[string, string]>;
  t: Translation;
  objectType: (type: string) => string;
  onSelectTable: (name: string) => void;
  onBrowseTable: (name: string) => void;
}) {
  const english = t.waiting === "Waiting";
  const [objectFilter, setObjectFilter] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("");
  const [objectPage, setObjectPage] = React.useState(0);
  const [selectedObject, setSelectedObject] = React.useState<string | null>(null);
  const [check, setCheck] = React.useState<{ table: SqliteTableInfo; error?: string; data?: SqliteDataSet } | null>(null);
  const ddlPanel = React.useRef<HTMLElement>(null);
  const label = (zh: string, en: string) => english ? en : zh;
  const tableByName = React.useMemo(() => new Map(tables.map((item) => [sqliteName(item.name), item])), [tables]);
  const relationships = React.useMemo(() => tables.flatMap((item) =>
    item.type === "table" ? getSqliteForeignKeys(db, item.name).map((key) => ({ ...key, source: item.name })) : []),
  [db, tables]);
  const tableKey = sqliteName(table?.name ?? "");
  const outbound = relationships.filter((key) => sqliteName(key.source) === tableKey);
  const inbound = relationships.filter((key) => sqliteName(key.table) === tableKey);
  const currentCheck = check?.table === table ? check : null;
  const query = objectFilter.trim().toLowerCase();
  const filtered = objects.filter((object) => (!typeFilter || object.type === typeFilter)
    && (!query || [object.name, object.tblName, object.sql].some((text) => text.toLowerCase().includes(query))));
  const first = Math.min(objectPage, Math.max(0, Math.ceil(filtered.length / OBJECT_PAGE_SIZE) - 1)) * OBJECT_PAGE_SIZE;
  const objectId = (object: SqliteObjectInfo) => `${object.type}: ${object.name}`;
  const object = filtered.find((item) => objectId(item) === selectedObject);
  const selectedDdl = object ? object.sql : table?.sql || "";
  const ddlName = object?.name || table?.name || "sqlite-schema";
  const link = (name: string) => {
    const target = tableByName.get(sqliteName(name));
    return target ? <AButton variant="text" onClick={() => onSelectTable(target.name)}>{target.name}</AButton> : name;
  };
  const checkKeys = () => {
    if (!table) return;
    try { setCheck({ table, data: checkSqliteForeignKeys(db, table.name) }); }
    catch (error) { setCheck({ table, error: error instanceof Error ? error.message : String(error) }); }
  };
  const yesNo = (value: boolean) => value ? t.yes_2 : t.no_2;
  const inspectObject = (id: string) => {
    setSelectedObject(id);
    requestAnimationFrame(() => {
      ddlPanel.current?.scrollIntoView({ block: "start" });
      ddlPanel.current?.focus({ preventScroll: true });
    });
  };

  return <section className="tool-panel wide-panel sqlite-simple-schema-panel">
    <ToolPanelHeader title={table?.name ?? t.sqliteSchema} subtitle={table ? objectType(table.type) : undefined}
      actions={table && <AButton variant="outlined" onClick={() => onBrowseTable(table.name)}>{t.sqliteData}</AButton>} />
    {table && <>
      <PanelTitle title={t.columns} />
      <ResponsiveDataTable headings={[t.name, t.componentType, label("声明 NOT NULL", "Declared NOT NULL"), t.default, "PK", label("列属性", "Column attributes")]}
        rows={columns.map((column) => ({
          key: column.name,
          cells: [column.name, column.type || "—", yesNo(column.notNull), column.defaultValue ?? "—",
            column.primaryKeyOrder || "—", column.hidden ? label("隐藏", "Hidden") : column.generated ? label("生成列", "Generated") : "—"],
        }))} />
      <PanelTitle title={t.sqliteIndexes} />
      {indexes.length ? <ResponsiveDataTable headings={[t.name, t.unique, label("来源", "Origin"), label("部分索引", "Partial"), label("索引键", "Index keys")]}
        rows={indexes.map((index) => ({
          key: index.name,
          cells: [
            <AButton variant="text" onClick={() => { setObjectFilter(index.name); setTypeFilter("index"); setObjectPage(0); inspectObject(`index: ${index.name}`); }}>
              {index.name}
            </AButton>,
            yesNo(index.unique),
            ({ c: label("显式创建", "Created"), u: "UNIQUE", pk: "PRIMARY KEY" } as Record<string, string>)[index.origin] || index.origin,
            yesNo(index.partial),
            <ul className="sqlite-index-terms">{index.terms.filter((term) => term.key).map((term, index) =>
              <li key={index}>{term.column ?? (term.cid === -1 ? "rowid" : label("表达式", "Expression"))}
                {term.collation ? ` COLLATE ${term.collation}` : ""} {term.descending ? "DESC" : "ASC"}</li>)}</ul>,
          ],
        }))} /> : <p className="muted">{label("此对象没有索引。", "This object has no indexes.")}</p>}

      <ToolPanelHeader title={label("外键关系", "Foreign keys")}
        actions={table.type === "table" && outbound.length > 0 && <AButton variant="outlined" onClick={checkKeys}>
          {label("检查外键违规", "Check foreign-key violations")}
        </AButton>} />
      {outbound.length || inbound.length ? <ResponsiveDataTable
        headings={[label("方向", "Direction"), label("子表", "Child table"), label("列映射", "Column mapping"), label("父表", "Parent table"), label("外键动作", "Foreign-key actions")]}
        rows={[
          ...outbound.map((key) => ({ direction: "out", key })),
          ...inbound.filter((key) => sqliteName(key.source) !== tableKey).map((key) => ({ direction: "in", key })),
        ].map(({ direction, key }) => ({
          key: `${direction}:${key.source}:${key.id}`,
          cells: [
            direction === "out" ? label("引用", "Outgoing") : label("被引用", "Incoming"), link(key.source),
            <ul className="sqlite-index-terms">{key.from.map((name, index) => <li key={index}>
              {name} → {key.to[index] ?? label("父表主键", "Parent primary key")}
            </li>)}</ul>, link(key.table),
            <>UPDATE {key.onUpdate}<br />DELETE {key.onDelete}</>,
          ],
        }))} /> : <p className="muted">{label("此对象没有外键关系。", "This object has no foreign-key relationships.")}</p>}
      {currentCheck?.error && <ErrorNotice message={currentCheck.error} />}
      {currentCheck?.data && <div className="sqlite-fk-check">
        <ToolPanelHeader title={label("外键检查结果", "Foreign-key check results")}
          subtitle={`${currentCheck.data.values.length}${currentCheck.data.truncated ? "+" : ""} ${label("条违规", "violations")}`}
          actions={currentCheck.data.values.length > 0 && <AButton variant="outlined" onClick={() =>
            downloadJsonFile("sqlite-foreign-key-check.json", sqliteQueryExport(`PRAGMA foreign_key_check(${quoteSqlIdentifier(table.name)})`, currentCheck.data!))}>
            {t.exportJson}
          </AButton>} />
        {currentCheck.data.values.length > 0 ? <ResponsiveDataTable
          headings={[t.table, "rowid", label("父表", "Parent table"), label("外键序号", "Foreign-key ID")]}
          rows={currentCheck.data.values.map((row, index) => ({ key: index, cells: row.map(displaySqliteValue) }))} />
          : <p role="status">{label("未发现外键违规。", "No foreign-key violations found.")}</p>}
        {currentCheck.data.truncated && <p role="status">{label("最多列出", "Showing up to")} {SQLITE_FOREIGN_KEY_CHECK_LIMIT} {label("条。", "violations.")}</p>}
      </div>}
    </>}

    <ToolPanelHeader title={t.sqliteObjects} subtitle={`${filtered.length}/${objects.length}`} />
    <div className="sqlite-schema-filters">
      <input className="text-input" value={objectFilter} aria-label={t.sqliteObjectFilter} placeholder={t.sqliteObjectFilter}
        onChange={(event) => { setObjectFilter(event.currentTarget.value); setObjectPage(0); setSelectedObject(null); }} />
      <ASelect value={typeFilter} aria-label={label("对象类型", "Object type")} onChange={(value) => { setTypeFilter(String(value)); setObjectPage(0); setSelectedObject(null); }}
        options={[{ value: "", label: t.all }, ...objectTypes.map((type) => ({ value: type, label: objectType(type) }))]} />
    </div>
    {filtered.length ? <ResponsiveDataTable headings={[t.componentType, t.name, t.table, label("根页号", "Root page")]}
      pagination={{ first, total: filtered.length }}
      rows={filtered.slice(first, first + OBJECT_PAGE_SIZE).map((item) => ({
        key: objectId(item), selected: item === object,
        cells: [objectType(item.type), <AButton variant="text" aria-pressed={item === object} onClick={() => inspectObject(objectId(item))}>
          {item.name}</AButton>, link(item.tblName), item.rootpage || "—"],
      }))} /> : <div className="empty-state" role="status">{t.no_matching_entries}</div>}
    {filtered.length > OBJECT_PAGE_SIZE && <div className="button-row compact-buttons">
      <AButton disabled={first === 0} onClick={() => setObjectPage(first / OBJECT_PAGE_SIZE - 1)}>{t.previous}</AButton>
      <span role="status">{first + 1}–{Math.min(filtered.length, first + OBJECT_PAGE_SIZE)} / {filtered.length}</span>
      <AButton disabled={first + OBJECT_PAGE_SIZE >= filtered.length} onClick={() => setObjectPage(first / OBJECT_PAGE_SIZE + 1)}>{t.next}</AButton>
    </div>}
    <section className="sqlite-schema-definition" ref={ddlPanel} tabIndex={-1}>
      <ToolPanelHeader title="DDL" subtitle={ddlName} actions={selectedDdl && <>
        <AButton variant="text" onClick={() => void copyText(selectedDdl)}>{t.sqliteCopySchema}</AButton>
        <AButton variant="outlined" onClick={() => downloadTextFile(`${ddlName}.sql`, selectedDdl, "text/plain;charset=utf-8")}>{t.download}</AButton>
      </>} />
      {selectedDdl ? <pre className="result-box sqlite-schema-ddl" tabIndex={0}>{selectedDdl}</pre>
        : <p className="muted">{label("该对象未保存 CREATE 语句。", "This object has no stored CREATE statement.")}</p>}
    </section>
    <PanelTitle title={t.sqlitePragmas} /><InfoTable rows={pragmaRows} />
  </section>;
}
