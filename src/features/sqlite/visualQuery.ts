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

import type { SqliteColumnInfo } from "../../models";
import { quoteSqlIdentifier, quoteSqlLiteral } from "./analyzer";
import type { SqliteForeignKey } from "./schema";

export type VisualField = { node: number; column: string };
export type VisualJoinPair = { from: string | null; to: string | null };
export type VisualJoin = { from: number; kind: "inner" | "left"; pairs: VisualJoinPair[] };
export type VisualNode = { id: number; table: string; join?: VisualJoin };
export type VisualSource = { columns: SqliteColumnInfo[]; keys: SqliteForeignKey[] };
export type VisualAggregate = "count" | "sum" | "avg" | "min" | "max";
export type VisualProjection = { field: VisualField | null; aggregate: VisualAggregate | ""; alias: string };
export type VisualOperator = "eq" | "ne" | "gt" | "gte" | "lt" | "lte" | "contains" | "null" | "notNull";
export type VisualFilter = { field: VisualField | null; operator: VisualOperator; kind: "text" | "integer" | "real"; value: string };
export type VisualOrder = { output: number; direction: "asc" | "desc" };
export type VisualQuery = {
  nodes: VisualNode[];
  projections: VisualProjection[];
  filters: VisualFilter[];
  match: "all" | "any";
  orders: VisualOrder[];
  distinct: boolean;
  limit: number;
};

type VisualError = "source" | "join" | "field" | "number" | "limit" | "alias" | "order";
type CompiledVisualQuery = { sql: string; error?: never; position?: never } | { sql?: never; error: VisualError; position?: number };

export const SQLITE_VISUAL_LIMIT = 2000;
export const SQLITE_VISUAL_JOIN_LIMIT = 8;

export function newVisualQuery(table: string): VisualQuery {
  return { nodes: [{ id: 1, table }], projections: [], filters: [], match: "all", orders: [], distinct: false, limit: 200 };
}

const qualifier = (id: number) => `t${id}`;
const fieldSql = ({ node, column }: VisualField) => `${qualifier(node)}.${quoteSqlIdentifier(column)}`;
const validColumn = (source: VisualSource | undefined, column: string | null) => column !== null && source?.columns.some((entry) => !entry.hidden && entry.name === column);
const aggregateNames = { count: "COUNT", sum: "SUM", avg: "AVG", min: "MIN", max: "MAX" };
const comparison = { eq: "=", ne: "!=", gt: ">", gte: ">=", lt: "<", lte: "<=" };

function filterLiteral(filter: VisualFilter) {
  if (filter.kind === "text" || filter.operator === "contains") {
    if (!filter.value.includes("\0")) return quoteSqlLiteral(filter.value);
    const hex = [...new TextEncoder().encode(filter.value)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    return `CAST(X'${hex}' AS TEXT)`;
  }
  const input = filter.value.trim();
  if (filter.kind === "integer") {
    if (!/^[+-]?\d{1,19}$/.test(input)) return null;
    const integer = BigInt(input);
    return integer >= -(2n ** 63n) && integer < 2n ** 63n ? integer.toString() : null;
  }
  if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(input) || !Number.isFinite(Number(input))) return null;
  return `CAST(${input} AS REAL)`;
}

export function compileVisualQuery(query: VisualQuery, sources: ReadonlyMap<string, VisualSource>): CompiledVisualQuery {
  const [base, ...joins] = query.nodes;
  if (!base || !sources.has(base.table)) return { error: "source" };
  if (!Number.isInteger(query.limit) || query.limit < 1 || query.limit > SQLITE_VISUAL_LIMIT) return { error: "limit" };
  const nodes = new Map([[base.id, base.table]]);
  const sourceSql = (node: VisualNode) => `main.${quoteSqlIdentifier(node.table)} AS ${qualifier(node.id)}`;
  const joinLines: string[] = [];
  for (const [index, node] of joins.entries()) {
    const join = node.join;
    const prior = join && nodes.get(join.from);
    if (prior == null || !join?.pairs.length || nodes.has(node.id) || !join.pairs.every(({ from, to }) =>
      validColumn(sources.get(prior), from) && validColumn(sources.get(node.table), to))) {
      return { error: "join", position: index + 1 };
    }
    const conditions = join.pairs.map(({ from, to }) => `${fieldSql({ node: join.from, column: from! })} = ${fieldSql({ node: node.id, column: to! })}`);
    joinLines.push(`${join.kind === "left" ? "LEFT" : "INNER"} JOIN ${sourceSql(node)} ON ${conditions.join(" AND ")}`);
    nodes.set(node.id, node.table);
  }
  const validField = (field: VisualField | null): field is VisualField => {
    if (!field) return false;
    const table = nodes.get(field.node);
    return table != null && validColumn(sources.get(table), field.column) === true;
  };
  const groups = new Set<string>();
  const selection: string[] = [];
  let hasAggregate = false;
  const implicitFields = query.nodes.flatMap(({ id, table }) => (sources.get(table)?.columns ?? [])
    .filter((column) => !column.hidden).map((column) => ({ node: id, column: column.name })));
  for (const [index, { field, aggregate, alias }] of query.projections.entries()) {
    if ((field !== null || aggregate !== "count") && !validField(field)) return { error: "field", position: index + 1 };
    if (alias.includes("\0")) return { error: "alias", position: index + 1 };
    const reference = field ? fieldSql(field) : "*";
    if (aggregate) hasAggregate = true;
    else groups.add(reference);
    const expression = aggregate ? `${aggregateNames[aggregate]}(${reference})` : reference;
    selection.push(alias.trim() ? `${expression} AS ${quoteSqlIdentifier(alias.trim())}` : expression);
  }
  const conditions: string[] = [];
  for (const [index, filter] of query.filters.entries()) {
    if (!validField(filter.field)) return { error: "field", position: index + 1 };
    const reference = fieldSql(filter.field);
    if (filter.operator === "null" || filter.operator === "notNull") {
      conditions.push(`${reference} IS ${filter.operator === "notNull" ? "NOT " : ""}NULL`);
      continue;
    }
    const literal = filterLiteral(filter);
    if (!literal) return { error: "number", position: index + 1 };
    conditions.push(filter.operator === "contains" ? `instr(CAST(${reference} AS TEXT), ${literal}) > 0`
      : `${reference} ${comparison[filter.operator]} ${literal}`);
  }
  const outputCount = selection.length || implicitFields.length;
  if (query.orders.some(({ output }) => !Number.isInteger(output) || output < 1 || output > outputCount)) return { error: "order" };
  const projection = selection.join(", ") || query.nodes.map(({ id }) => `${qualifier(id)}.*`).join(", ");
  const lines = [
    `SELECT ${query.distinct ? "DISTINCT " : ""}${projection}`,
    `FROM ${sourceSql(base)}`,
    ...joinLines
  ];
  if (conditions.length) lines.push(`WHERE ${conditions.join(query.match === "any" ? " OR " : " AND ")}`);
  if (hasAggregate && groups.size) lines.push(`GROUP BY ${[...groups].join(", ")}`);
  if (query.orders.length) lines.push(`ORDER BY ${query.orders.map(({ output, direction }) => `${output} ${direction === "desc" ? "DESC" : "ASC"}`).join(", ")}`);
  lines.push(`LIMIT ${query.limit};`);
  return { sql: lines.join("\n") };
}

const sqliteFold = (text: string) => text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

export function visualForeignKeyPairs(fromTable: string, toTable: string, sources: ReadonlyMap<string, VisualSource>) {
  const from = sources.get(fromTable);
  const to = sources.get(toTable);
  if (!from || !to) return [];
  const connections = (child: VisualSource, parentTable: string, parent: VisualSource, reverse: boolean) => {
    const primary = parent.columns.filter((column) => column.primaryKey).sort((a, b) => (a.primaryKeyOrder ?? 0) - (b.primaryKeyOrder ?? 0));
    const resolve = (source: VisualSource, name: string | undefined) =>
      name == null ? undefined : source.columns.find((column) => !column.hidden && sqliteFold(column.name) === sqliteFold(name))?.name;
    return child.keys.filter((key) => sqliteFold(key.table) === sqliteFold(parentTable)).flatMap((key) => {
      if (key.to.some((column) => column == null) && primary.length !== key.from.length) return [];
      const pairs = key.from.map((column, index) => {
        const childColumn = resolve(child, column);
        const parentColumn = resolve(parent, key.to[index] ?? primary[index]?.name);
        if (childColumn === undefined || parentColumn === undefined) return null;
        return reverse ? { from: parentColumn, to: childColumn } : { from: childColumn, to: parentColumn };
      });
      return pairs.length && pairs.every((pair) => pair !== null) ? [pairs] : [];
    });
  };
  return [...connections(from, toTable, to, false), ...connections(to, fromTable, from, true)];
}
