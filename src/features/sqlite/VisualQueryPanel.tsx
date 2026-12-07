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

import { useMemo, useState, type ReactNode } from "react";
import { ArrowDownOutlined, LinkOutlined, PlusOutlined } from "@ant-design/icons";
import type { Database } from "sql.js";
import { ErrorNotice } from "../../components/AnalysisNotice";
import { AButton, ASelect, PanelTitle } from "../../components/ui";
import type { SqliteDataSet, SqliteTableInfo } from "../../models";
import { copyText } from "../../utils/clipboard";
import { getSqliteColumns } from "./analyzer";
import { getSqliteForeignKeys } from "./schema";
import {
  compileVisualQuery, newVisualQuery, SQLITE_VISUAL_JOIN_LIMIT, SQLITE_VISUAL_LIMIT, visualForeignKeyPairs,
  type VisualField, type VisualJoin, type VisualNode, type VisualQuery, type VisualSource,
} from "./visualQuery";

type Props = {
  db: Database;
  tables: SqliteTableInfo[];
  initialTable: string;
  english: boolean;
  visible: boolean;
  onRun: (sql: string) => SqliteDataSet;
  onOpenSql: (sql: string) => void;
  renderResult: (sql: string, data: SqliteDataSet) => ReactNode;
};

const labels = {
  zh: {
    title: "图形查询", base: "起始表", add: "添加关联表", reset: "重置查询", graph: "表与连线",
    source: "选择表或视图", related: "关联表或视图", from: "关联来源", left: "保留来源表的所有行", inner: "仅保留匹配的行",
    joinKind: "保留哪些行", sourceColumn: "来源列", targetColumn: "目标列", choose: "请选择",
    addPair: "添加匹配列", remove: "移除", suggested: "采用外键", fields: "显示字段", select: "结果列",
    addField: "添加结果列", alias: "列别名", filters: "筛选条件", addFilter: "添加条件", field: "字段",
    operator: "比较方式", kind: "值类型", value: "输入值", all: "满足全部条件", any: "满足任一条件",
    limit: "最多返回行数", distinct: "去重", order: "排序", addOrder: "添加排序", asc: "升序", desc: "降序",
    preview: "生成的 SQL", openSql: "在 SQL 编辑器打开", copy: "复制 SQL", copied: "已复制",
    run: "运行查询", text: "文本", integer: "整数", real: "小数", function: "汇总方式",
    none: "原始值", count: "计数", sum: "求和", avg: "平均", min: "最小", max: "最大", countRows: "所有行（COUNT(*)）",
    eq: "等于", ne: "不等于", gt: "大于", gte: "大于或等于", lt: "小于", lte: "小于或等于",
    contains: "包含文本（区分大小写）", null: "为空（NULL）", notNull: "不为空",
    showColumns: "从字段连线", picked: "已选字段，点击另一张卡片的字段完成连线",
    dependencies: "此表仍被其他连线引用，请先移除后续关联表。", outputHint: "默认显示所有列。也可以添加结果列，或用计数和求和等方式汇总。",
    graphHint: "添加表后可以选用外键，也可以点击两张表的字段连线。",
    sourceError: "请选择可读取的起始表。", joinError: "请为此关联选全两侧字段。", fieldError: "请选择有效字段。",
    numberError: "请输入有效数值。整数范围为 SQLite 有符号 64 位。", limitError: "行数应为 1 到 2,000 的整数。",
    aliasError: "列别名包含无效字符。", orderError: "请选择有效的排序结果列。", rowCount: "返回行数",
  },
  en: {
    title: "Visual query", base: "Starting table", add: "Add related table", reset: "Reset query", graph: "Tables and connections",
    source: "Choose a table or view", related: "Related table or view", from: "Connect from", left: "Keep all source rows", inner: "Keep matching rows only",
    joinKind: "Rows to keep", sourceColumn: "Source column", targetColumn: "Target column", choose: "Choose",
    addPair: "Add matching columns", remove: "Remove", suggested: "Use foreign key", fields: "Show fields", select: "Output columns",
    addField: "Add output column", alias: "Column alias", filters: "Filters", addFilter: "Add filter", field: "Field",
    operator: "Comparison", kind: "Value type", value: "Value", all: "Match all conditions", any: "Match any condition",
    limit: "Maximum rows", distinct: "Remove duplicates", order: "Sorting", addOrder: "Add sort", asc: "Ascending", desc: "Descending",
    preview: "Generated SQL", openSql: "Open in SQL editor", copy: "Copy SQL", copied: "Copied",
    run: "Run query", text: "Text", integer: "Integer", real: "Real", function: "Aggregate",
    none: "Raw value", count: "Count", sum: "Sum", avg: "Average", min: "Minimum", max: "Maximum", countRows: "All rows (COUNT(*))",
    eq: "Equals", ne: "Does not equal", gt: "Greater than", gte: "At least", lt: "Less than", lte: "At most",
    contains: "Contains text (case-sensitive)", null: "Is NULL", notNull: "Is not NULL",
    showColumns: "Connect fields", picked: "Field selected. Choose a field on another card to connect.",
    dependencies: "Remove the tables that depend on this connection first.", outputHint: "All columns are shown by default. Add output columns to choose fields or calculate counts and totals.",
    graphHint: "Add a table and choose a foreign key, or click fields on two table cards to connect them.",
    sourceError: "Choose a readable starting table.", joinError: "Choose both fields for this connection.", fieldError: "Choose a valid field.",
    numberError: "Enter a valid number. Integers must fit SQLite’s signed 64-bit range.", limitError: "Enter a whole number from 1 to 2,000.",
    aliasError: "The column alias contains an invalid character.", orderError: "Choose a valid output column to sort by.", rowCount: "Rows returned",
  },
};

const operators = ["eq", "ne", "gt", "gte", "lt", "lte", "contains", "null", "notNull"] as const;
const aggregations = ["", "count", "sum", "avg", "min", "max"] as const;
const INLINE_FIELDS = 32;
const columnOption = (name: string | null) => name == null ? "" : JSON.stringify(name);
const parseColumnOption = (option: string): string | null => option ? JSON.parse(option) : null;
const fieldKey = (field: VisualField) => JSON.stringify([field.node, field.column]);
const identifierLabel = (name: string) => name || '""';
type Choice<Value> = { value: Value; label: string };

function VisualSelect<Value extends string | number>({ label, value, options, onChange, searchable, disabled }: {
  label: string; value: Value; options: Choice<Value>[]; onChange: (value: Value) => void;
  searchable?: boolean; disabled?: boolean;
}) {
  return <div className="sqlite-visual-label">
    <span>{label}</span>
    <ASelect aria-label={label} value={value} options={options} onChange={onChange} disabled={disabled}
      showSearch={searchable} optionFilterProp="label" popupMatchSelectWidth={256} />
  </div>;
}
const fieldsFor = (sources: ReadonlyMap<string, VisualSource>, table?: string) => (table == null ? [] : sources.get(table)?.columns ?? [])
  .filter((column) => !column.hidden);
const replaceItem = <T,>(items: T[], index: number, value: T) => items.map((item, position) => position === index ? value : item);
const removeItem = <T,>(items: T[], index: number) => items.filter((_, position) => position !== index);

export function SqliteVisualQueryPanel({ db, tables, initialTable, english, visible, onRun, onOpenSql, renderResult }: Props) {
  const l = labels[english ? "en" : "zh"];
  const fallback = tables.some(({ name }) => name === initialTable) ? initialTable : tables[0]?.name ?? "";
  const [query, setQuery] = useState(() => newVisualQuery(fallback));
  const [pendingTable, setPendingTable] = useState<string | null>(null);
  const [selectedPort, setSelectedPort] = useState<VisualField | null>(null);
  const [execution, setExecution] = useState<{ sql: string; tables: SqliteTableInfo[]; db: Database; data?: SqliteDataSet; error?: string } | null>(null);
  const [copiedSql, setCopiedSql] = useState("");
  const loaded = useMemo(() => new Map(tables.map(({ name }) => [name, null as VisualSource | null])), [tables, db]);
  const nodes = query.nodes;
  const sources = useMemo(() => {
    const selected = new Map<string, VisualSource>();
    for (const { table } of nodes) {
      if (!loaded.has(table)) continue;
      if (!loaded.get(table)) {
        try {
          loaded.set(table, { columns: getSqliteColumns(db, table), keys: getSqliteForeignKeys(db, table) });
        } catch {
          continue;
        }
      }
      const metadata = loaded.get(table);
      if (metadata) selected.set(table, metadata);
    }
    return selected;
  }, [db, loaded, nodes]);
  const tableOptions = useMemo(() => tables.map(({ name }) => ({ value: columnOption(name), label: identifierLabel(name) })), [tables]);
  const columnOptions = useMemo(() => new Map([...sources.keys()].map(table => [table, fieldsFor(sources, table)
    .map(({ name }) => ({ value: columnOption(name), label: identifierLabel(name) }))])), [sources]);
  const availableFields = useMemo(() => nodes.flatMap(({ id, table }) => fieldsFor(sources, table).map(({ name }) => ({
    node: id, column: name, label: nodes.length > 1 ? `t${id} · ${identifierLabel(name)}` : identifierLabel(name),
  }))), [nodes, sources]);
  const fieldOptions = useMemo(() => availableFields.map(field => ({ value: fieldKey(field), label: field.label })), [availableFields]);

  const { sql, error, position } = compileVisualQuery(query, sources);
  const errors = { source: l.sourceError, join: l.joinError, field: l.fieldError, number: l.numberError,
    limit: l.limitError, alias: l.aliasError, order: l.orderError };
  const current = execution?.sql === sql && execution?.tables === tables && execution?.db === db ? execution : null;
  const fieldIndex = useMemo(() => new Map(availableFields.map(field => [fieldKey(field), field])), [availableFields]);
  const readField = (value: string) => fieldIndex.get(value) ?? null;
  const optionalFields = useMemo(() => [{ value: "", label: l.choose }, ...fieldOptions], [fieldOptions, l.choose]);
  const countFields = useMemo(() => [{ value: "", label: l.countRows }, ...fieldOptions], [fieldOptions, l.countRows]);
  const blankChoice = { value: "", label: l.choose };
  const baseValue = columnOption(nodes[0].table);
  const startingOptions = loaded.has(nodes[0].table) ? tableOptions : [{ value: baseValue, label: l.source }, ...tableOptions];
  const nextTable = pendingTable ?? tables.find(({ name }) => name !== nodes.at(-1)?.table)?.name ?? tables[0]?.name ?? null;
  const outputLabels = query.projections.length
    ? query.projections.map(({ field, aggregate, alias }, index) => alias.trim() || (aggregate
      ? `${l[aggregate]}(${field?.column ?? "*"})` : field?.column || `#${index + 1}`))
    : availableFields.map(({ label }) => label);

  function reset(table: string) {
    setQuery(newVisualQuery(table));
    setSelectedPort(null);
    setExecution(null);
    setPendingTable(null);
  }

  function addTable() {
    const table = nextTable;
    if (table == null || nodes.length >= SQLITE_VISUAL_JOIN_LIMIT) return;
    // Inspect new sources once for FK suggestions before rendering the node.
    const nextSources = new Map(sources);
    if (!sources.has(table)) {
      try {
        const metadata = { columns: getSqliteColumns(db, table), keys: getSqliteForeignKeys(db, table) };
        loaded.set(table, metadata);
        nextSources.set(table, metadata);
      } catch {
        // The connection stays incomplete and the user can remove it.
      }
    }
    const linked = nodes.map((node) => ({ node, choices: visualForeignKeyPairs(node.table, table, nextSources) })).filter(({ choices }) => choices.length);
    const suggestion = linked.length === 1 && linked[0].choices.length === 1 ? linked[0] : null;
    const from = suggestion?.node.id ?? nodes[nodes.length - 1].id;
    setQuery({ ...query, nodes: [...nodes, { id: nodes[nodes.length - 1].id + 1, table, join: {
      kind: "inner", from, pairs: suggestion?.choices[0] ?? [{ from: null, to: null }],
    } }], orders: query.projections.length ? query.orders : [] });
  }

  function setJoin(node: VisualNode, join: VisualJoin) {
    setQuery({ ...query, nodes: nodes.map((entry) => entry.id === node.id ? { ...node, join } : entry) });
  }

  function connect(field: VisualField) {
    if (!selectedPort || selectedPort.node === field.node) {
      setSelectedPort(selectedPort && fieldKey(selectedPort) === fieldKey(field) ? null : field);
      return;
    }
    const [from, to] = selectedPort.node < field.node ? [selectedPort, field] : [field, selectedPort];
    const node = nodes.find(({ id }) => id === to.node);
    if (!node?.join) return;
    const pairs = node.join.pairs;
    const pair = { from: from.column, to: to.column };
    const alreadyLinked = node.join.from === from.node && pairs.some((entry) => entry.from === pair.from && entry.to === pair.to);
    if (!alreadyLinked) {
      const nextPairs = node.join.from === from.node ? pairs.filter((entry) => entry.from !== null && entry.to !== null) : [];
      setJoin(node, { ...node.join, from: from.node, pairs: [...nextPairs, pair] });
    }
    setSelectedPort(null);
  }

  function removeTable(id: number) {
    const removed = query.projections.some(({ field }) => field?.node === id);
    setQuery({ ...query, nodes: nodes.filter((node) => node.id !== id),
      projections: query.projections.filter(({ field }) => field?.node !== id),
      filters: query.filters.filter(({ field }) => field?.node !== id), orders: removed || !query.projections.length ? [] : query.orders });
    if (selectedPort?.node === id) setSelectedPort(null);
  }

  function run() {
    if (!sql) return;
    try {
      setExecution({ sql, tables, db, data: onRun(sql) });
    } catch (caught) {
      setExecution({ sql, tables, db, error: caught instanceof Error ? caught.message : String(caught) });
    }
  }

  if (!visible) return null;
  return <div className="tool-panel sqlite-visual-panel">
    <div className="panel-heading-row">
      <PanelTitle title={l.title} />
      <AButton variant="text" onClick={() => reset(fallback)}>{l.reset}</AButton>
    </div>
    <section className="sqlite-visual-section" aria-label={l.graph}>
      <div className="sqlite-visual-controls">
        <VisualSelect label={l.base} value={baseValue} options={startingOptions} searchable
          onChange={value => reset(parseColumnOption(value) ?? "")} />
        <VisualSelect label={l.related} value={columnOption(nextTable)} options={tableOptions} searchable
          onChange={value => setPendingTable(parseColumnOption(value))} disabled={nodes.length >= SQLITE_VISUAL_JOIN_LIMIT} />
        <AButton variant="outlined" icon={<PlusOutlined aria-hidden="true" />} onClick={addTable}
          disabled={!tables.length || nodes.length >= SQLITE_VISUAL_JOIN_LIMIT}>{l.add}</AButton>
      </div>
      <p className="sqlite-visual-hint" aria-live="polite">{selectedPort ? `t${selectedPort.node} · ${selectedPort.column} — ${l.picked}` : l.graphHint}</p>
      <div className="sqlite-visual-graph">
        {nodes.map((node, index) => {
          const join = node.join;
          const parent = nodes.find(({ id }) => id === join?.from);
          const suggestions = parent && join ? visualForeignKeyPairs(parent.table, node.table, sources) : [];
          const completeJoin = join?.pairs.every(({ from, to }) => from !== null && to !== null);
          const hasDependents = nodes.some(({ join: other }) => other?.from === node.id);
          const columns = columnOptions.get(node.table) ?? [];
          return <div className="sqlite-visual-branch" key={node.id}>
            {join && parent && <div className="sqlite-visual-edge">
              <ArrowDownOutlined aria-hidden="true" />
              <details className="sqlite-visual-edge-options" open={!completeJoin || undefined}>
                <summary><strong><code>t{parent.id} → t{node.id}</code> · {join.kind === "left" ? "LEFT JOIN" : "INNER JOIN"}</strong>
                  {completeJoin && <span>{join.pairs.map(({ from, to }) => `${from} → ${to}`).join(" + ")}</span>}
                </summary>
                <div className="sqlite-visual-edge-body">
                <div className="sqlite-visual-controls">
                  <VisualSelect label={l.from} value={join.from} options={nodes.slice(0, index).map(({ id, table }) => ({ value: id, label: `t${id} · ${identifierLabel(table)}` }))}
                    onChange={from => setJoin(node, { ...join, from, pairs: [{ from: null, to: null }] })} />
                  <VisualSelect label={l.joinKind} value={join.kind} options={[{ value: "inner", label: l.inner }, { value: "left", label: l.left }]}
                    onChange={kind => setJoin(node, { ...join, kind })} />
                </div>
                {suggestions.length > 0 && <div className="sqlite-visual-actions">
                  {suggestions.map((pairs, suggestionIndex) => <AButton variant="outlined" size="small" key={suggestionIndex}
                    onClick={() => setJoin(node, { ...join, pairs })}>{l.suggested} · {pairs.map(({ from, to }) => `${from} → ${to}`).join(" + ")}</AButton>)}
                </div>}
                {join.pairs.map((pair, pairIndex) => <div className="sqlite-visual-controls" key={pairIndex}>
                  <VisualSelect label={l.sourceColumn} value={columnOption(pair.from)} searchable
                    options={[blankChoice, ...(columnOptions.get(parent.table) ?? [])]}
                    onChange={value => setJoin(node, { ...join, pairs: replaceItem(join.pairs, pairIndex, { ...pair, from: parseColumnOption(value) }) })} />
                  <VisualSelect label={l.targetColumn} value={columnOption(pair.to)} searchable options={[blankChoice, ...columns]}
                    onChange={value => setJoin(node, { ...join, pairs: replaceItem(join.pairs, pairIndex, { ...pair, to: parseColumnOption(value) }) })} />
                  {join.pairs.length > 1 && <AButton variant="text" onClick={() => setJoin(node, { ...join, pairs: removeItem(join.pairs, pairIndex) })}>{l.remove}</AButton>}
                </div>)}
                <AButton variant="text" size="small" icon={<PlusOutlined aria-hidden="true" />} disabled={join.pairs.length >= 16}
                  onClick={() => setJoin(node, { ...join, pairs: [...join.pairs, { from: null, to: null }] })}>{l.addPair}</AButton>
                </div>
              </details>
            </div>}
            <div className="sqlite-visual-node">
              <div className="panel-heading-row">
                <strong><code>t{node.id}</code> {node.table || l.source}</strong>
                {join && <AButton variant="text" size="small" disabled={hasDependents} title={hasDependents ? l.dependencies : undefined}
                  onClick={() => removeTable(node.id)}>{l.remove}</AButton>}
              </div>
              {nodes.length > 1 && <details>
                <summary><LinkOutlined aria-hidden="true" /> {l.showColumns}</summary>
                {columns.length > INLINE_FIELDS ? <div className="sqlite-visual-port-picker">
                  <ASelect aria-label={`${l.showColumns} · t${node.id}`} placeholder={l.showColumns}
                    value={selectedPort?.node === node.id ? columnOption(selectedPort.column) : undefined}
                    options={columns} showSearch optionFilterProp="label" popupMatchSelectWidth={256} allowClear
                    onClear={() => setSelectedPort(null)} onSelect={value => {
                      const name = parseColumnOption(value);
                      if (name !== null) connect({ node: node.id, column: name });
                    }} />
                </div> : <div className="sqlite-visual-ports">
                  {fieldsFor(sources, node.table).map(({ name }) => {
                    const field = { node: node.id, column: name };
                    const active = selectedPort?.node === field.node && selectedPort.column === field.column;
                    return <button key={name} type="button" className="sqlite-visual-port" aria-pressed={active}
                      onClick={() => connect(field)}>{identifierLabel(name)}</button>;
                  })}
                </div>}
              </details>}
            </div>
          </div>;
        })}
      </div>
    </section>
    <details className="sqlite-visual-section" open>
      <summary>{l.select}</summary>
      {!query.projections.length && <p className="sqlite-visual-hint">{l.outputHint}</p>}
      {query.projections.map((projection, index) => {
        const update = (patch: Partial<typeof projection>) => setQuery({ ...query, projections: replaceItem(query.projections, index, { ...projection, ...patch }) });
        return <div className="sqlite-visual-controls" key={index}>
          <VisualSelect label={l.function} value={projection.aggregate} options={aggregations.map(value => ({ value, label: value ? l[value] : l.none }))}
            onChange={aggregate => update({ aggregate, field: projection.field ?? (aggregate === "count" ? null : availableFields[0] ?? null) })} />
          <VisualSelect label={l.field} value={projection.field ? fieldKey(projection.field) : ""} searchable
            options={projection.aggregate === "count" ? countFields : optionalFields}
            onChange={value => update({ field: readField(value) })} />
          <label>{l.alias}<input className="text-input" value={projection.alias} onChange={(event) => update({ alias: event.currentTarget.value })} /></label>
          <AButton variant="text" onClick={() => setQuery({ ...query, projections: removeItem(query.projections, index), orders: [] })}>{l.remove}</AButton>
        </div>;
      })}
      <AButton variant="outlined" icon={<PlusOutlined aria-hidden="true" />} disabled={!availableFields.length || query.projections.length >= 32}
        onClick={() => setQuery({ ...query, orders: query.projections.length ? query.orders : [],
          projections: [...query.projections, { field: availableFields[0], aggregate: "", alias: "" }] })}>{l.addField}</AButton>
    </details>
    <details className="sqlite-visual-section" open>
      <summary>{l.filters}</summary>
      {query.filters.length > 1 && <div className="sqlite-visual-controls"><VisualSelect label={l.filters} value={query.match}
        options={[{ value: "all", label: l.all }, { value: "any", label: l.any }]}
        onChange={match => setQuery({ ...query, match })} /></div>}
      {query.filters.map((filter, index) => {
        const update = (patch: Partial<typeof filter>) => setQuery({ ...query, filters: replaceItem(query.filters, index, { ...filter, ...patch }) });
        const usesValue = filter.operator !== "null" && filter.operator !== "notNull";
        return <div className="sqlite-visual-controls" key={index}>
          <VisualSelect label={l.field} value={filter.field ? fieldKey(filter.field) : ""} searchable options={optionalFields}
            onChange={value => update({ field: readField(value) })} />
          <VisualSelect label={l.operator} value={filter.operator} options={operators.map(value => ({ value, label: l[value] }))}
            onChange={operator => update({ operator })} />
          {usesValue && filter.operator !== "contains" && <VisualSelect label={l.kind} value={filter.kind}
            options={[{ value: "text", label: l.text }, { value: "integer", label: l.integer }, { value: "real", label: l.real }]}
            onChange={kind => update({ kind })} />}
          {usesValue && <label>{l.value}<input className="text-input" value={filter.value} onChange={(event) => update({ value: event.currentTarget.value })} /></label>}
          <AButton variant="text" onClick={() => setQuery({ ...query, filters: removeItem(query.filters, index) })}>{l.remove}</AButton>
        </div>;
      })}
      <AButton variant="outlined" icon={<PlusOutlined aria-hidden="true" />} disabled={!availableFields.length || query.filters.length >= 24}
        onClick={() => setQuery({ ...query, filters: [...query.filters, { field: availableFields[0], operator: "eq", kind: "text", value: "" }] })}>{l.addFilter}</AButton>
    </details>
    <details className="sqlite-visual-section sqlite-visual-order">
      <summary>{l.order}</summary>
      {query.orders.map((order, index) => {
        const update = (patch: Partial<typeof order>) => setQuery({ ...query, orders: replaceItem(query.orders, index, { ...order, ...patch }) });
        return <div className="sqlite-visual-controls" key={index}>
          <VisualSelect label={l.field} value={order.output} searchable options={outputLabels.map((label, index) => ({ value: index + 1, label: `${index + 1}. ${label}` }))}
            onChange={output => update({ output })} />
          <VisualSelect label={l.order} value={order.direction} options={[{ value: "asc", label: l.asc }, { value: "desc", label: l.desc }]}
            onChange={direction => update({ direction })} />
          <AButton variant="text" onClick={() => setQuery({ ...query, orders: removeItem(query.orders, index) })}>{l.remove}</AButton>
        </div>;
      })}
      <AButton variant="outlined" icon={<PlusOutlined aria-hidden="true" />} disabled={!outputLabels.length || query.orders.length >= 8}
        onClick={() => setQuery({ ...query, orders: [...query.orders, { output: 1, direction: "asc" }] })}>{l.addOrder}</AButton>
    </details>
    <div className="sqlite-visual-controls sqlite-visual-run">
      <label>{l.limit}<input className="text-input" type="number" min={1} max={SQLITE_VISUAL_LIMIT} value={Number.isNaN(query.limit) ? "" : query.limit}
        onChange={(event) => setQuery({ ...query, limit: event.currentTarget.valueAsNumber })} /></label>
      <label className="sqlite-visual-check"><input type="checkbox" checked={query.distinct} onChange={(event) => setQuery({ ...query, distinct: event.currentTarget.checked })} />{l.distinct}</label>
      <AButton variant="filled" disabled={!sql} onClick={run}>{l.run}</AButton>
    </div>
    {error && <p className="sqlite-visual-hint" role="status">{position && error === "join" ? `t${nodes[position]?.id}: ` : ""}{errors[error]}</p>}
    {sql && <details className="sqlite-visual-section sqlite-visual-preview">
      <summary>{l.preview}</summary>
      <pre aria-label={l.preview}>{sql}</pre>
      <div className="sqlite-visual-actions">
        <AButton variant="outlined" onClick={() => void copyText(sql).then((ok) => { if (ok) setCopiedSql(sql); })}>{copiedSql === sql ? l.copied : l.copy}</AButton>
        <AButton variant="outlined" onClick={() => onOpenSql(sql)}>{l.openSql}</AButton>
      </div>
    </details>}
    {current?.error && <ErrorNotice message={current.error} />}
    {current?.data && current.sql && <div className="sqlite-visual-result">
      <p className="sqlite-visual-hint" role="status">{l.rowCount} {current.data.values.length}</p>
      {renderResult(current.sql, current.data)}
    </div>}
  </div>;
}
