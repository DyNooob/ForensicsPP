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

import { useEffect, useRef, useState, type ReactNode } from "react";
import { ErrorNotice } from "../../components/AnalysisNotice";
import { AutoTextarea } from "../../components/AutoTextarea";
import { AButton, PanelTitle } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { SqliteDataSet } from "../../models";
import { quoteSqlIdentifier, quoteSqlLiteral } from "./analyzer";
import { createRemoteSqliteConnection, RemoteSqliteError, runRemoteSqliteQuery, type RemoteSqliteConnection } from "./remoteQuery";

const catalogSql = "SELECT name, type FROM main.sqlite_schema WHERE type IN ('table', 'view') AND name NOT GLOB 'sqlite_*' ORDER BY name";
const defaultQuery = "SELECT sqlite_version() AS sqlite_version;";

const text = {
  zh: {
    endpoint: "数据库地址", token: "访问令牌", connect: "连接", disconnect: "断开", local: "返回本地文件",
    connected: "已连接", preview: "预览数据", schema: "查看字段", refresh: "刷新表列表", filter: "筛选表和视图",
    objects: "表和视图", view: "视图", noObjects: "没有匹配的表或视图。",
    help: "支持提供 Hrana HTTP 接口的 libSQL／Turso 数据库。令牌仅保存在本次连接的内存中，建议使用服务端只读令牌。",
    queryHelp: "每次执行一条只读查询，最多返回 2,000 行。查询和令牌直接发送到填写的数据库地址。",
    catalogLimit: "表列表显示前 500 项，可以用 SQL 查询其它表。",
    errors: {
      url: "请输入有效的 HTTPS 或 libsql:// 地址。本机服务支持回环 HTTP 地址。",
      token: "访问令牌包含无效字符或超出长度限制。",
      statement: "请输入一条 SELECT、WITH 查询或 VALUES 语句。",
      size: "结果超过 16 MiB，请缩小查询范围或排除较大的列。",
      response: "服务返回了无法识别的 Hrana 响应，请核对接口地址。",
      auth: "数据库拒绝访问，请核对令牌和权限。",
      http: "数据库请求失败。",
      network: "无法连接数据库。请检查地址、网络和服务端的跨域配置。",
      timeout: "请求超时，请缩小查询范围后重试。",
      query: "数据库无法执行查询。",
    },
  },
  en: {
    endpoint: "Database URL", token: "Access token", connect: "Connect", disconnect: "Disconnect", local: "Back to local files",
    connected: "Connected", preview: "Preview rows", schema: "View columns", refresh: "Refresh tables", filter: "Filter tables and views",
    objects: "Tables and views", view: "View", noObjects: "No matching tables or views.",
    help: "Use a libSQL or Turso database with a Hrana HTTP endpoint. The token stays in memory for this connection. Use a server-issued read-only token.",
    queryHelp: "One read-only query at a time, with up to 2,000 rows. The query and token go directly to the database URL you entered.",
    catalogLimit: "The first 500 objects are listed. Use SQL to query other tables.",
    errors: {
      url: "Enter an HTTPS or libsql:// URL. HTTP is supported for loopback services.",
      token: "The access token contains unsupported characters or exceeds the length limit.",
      statement: "Enter one read-only SELECT, WITH query, or VALUES statement.",
      size: "The response exceeds 16 MiB. Narrow your query or omit large columns.",
      response: "The service did not return a recognizable Hrana response. Check the endpoint.",
      auth: "The database denied access. Check the token and permissions.",
      http: "The database request failed.",
      network: "Could not reach the database. Check the URL, network, and the server's CORS settings.",
      timeout: "The request timed out. Narrow your query and retry.",
      query: "The database could not run the query.",
    },
  },
};

type CatalogObject = { name: string; type: string };

export function SqliteRemotePanel({ t, onClose, renderResult }: {
  t: Translation;
  onClose: () => void;
  renderResult: (sql: string, data: SqliteDataSet) => ReactNode;
}) {
  const l = text[t.waiting === "Waiting" ? "en" : "zh"];
  const [url, setUrl] = useState("");
  const tokenInput = useRef<HTMLInputElement>(null);
  const [connection, setConnection] = useState<RemoteSqliteConnection | null>(null);
  const [catalog, setCatalog] = useState<{ objects: CatalogObject[]; truncated: boolean }>({ objects: [], truncated: false });
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [sql, setSql] = useState(defaultQuery);
  const [result, setResult] = useState<{ sql: string; data: SqliteDataSet } | null>(null);
  const [error, setError] = useState<RemoteSqliteError | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function request<T>(operation: (signal: AbortSignal) => Promise<T>, accept: (value: T) => void) {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError(null);
    try {
      const value = await operation(controller.signal);
      if (!controller.signal.aborted) accept(value);
    } catch (caught) {
      if (!controller.signal.aborted) setError(caught instanceof RemoteSqliteError ? caught : new RemoteSqliteError("network"));
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  function cancel() {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
  }

  function disconnect() {
    cancel();
    setConnection(null);
    setCatalog({ objects: [], truncated: false });
    setSelected(null);
    setFilter("");
    setResult(null);
    setSql(defaultQuery);
    setError(null);
  }

  function loadCatalog(next: RemoteSqliteConnection) {
    void request((signal) => runRemoteSqliteQuery(next, catalogSql, signal, 500), (data) => {
      const objects = data.values.flatMap(([name, type]) =>
        typeof name === "string" && typeof type === "string" ? [{ name, type }] : []);
      setConnection(next);
      setCatalog({ objects, truncated: Boolean(data.truncated) });
      setSelected((previous) => objects.some(({ name }) => name === previous) ? previous : objects[0]?.name ?? null);
    });
  }

  function connect() {
    try {
      loadCatalog(createRemoteSqliteConnection(url, tokenInput.current?.value ?? ""));
    } catch (caught) {
      if (caught instanceof RemoteSqliteError) setError(caught);
      else throw caught;
    }
  }

  function run(query: string) {
    if (!connection || busy) return;
    setResult(null);
    void request((signal) => runRemoteSqliteQuery(connection, query, signal), (data) => setResult({ sql: query, data }));
  }

  const matchingObjects = catalog.objects.filter(({ name }) => name.toLowerCase().includes(filter.trim().toLowerCase()));
  const visibleSelected = matchingObjects.some(({ name }) => name === selected) ? selected : matchingObjects[0]?.name ?? null;

  function browse(schema: boolean) {
    if (visibleSelected === null) return;
    const query = schema
      ? `SELECT cid, name, type, "notnull", dflt_value, pk, hidden FROM pragma_table_xinfo(${quoteSqlLiteral(visibleSelected)}, 'main') ORDER BY cid;`
      : `SELECT * FROM main.${quoteSqlIdentifier(visibleSelected)} LIMIT 200;`;
    setSql(query);
    run(query);
  }

  const errorMessage = error && `${l.errors[error.kind]}${["http", "query"].includes(error.kind) && error.message !== error.kind ? ` ${error.message}` : ""}`;
  return (
    <div className="tool-panel wide-panel sqlite-remote-panel">
      <div className="panel-heading-row">
        <PanelTitle title={t.sqliteRemote} />
        <AButton variant="text" onClick={onClose}>{l.local}</AButton>
      </div>
      {connection ? <>
        <div className="sqlite-remote-status">
          <span role="status"><strong>{l.connected}</strong> · {new URL(connection.endpoint).host}</span>
          <AButton variant="outlined" onClick={disconnect}>{l.disconnect}</AButton>
        </div>
        <div className="sqlite-remote-catalog">
          <label>{l.filter}<input className="text-input" type="search" value={filter}
            onChange={(event) => setFilter(event.currentTarget.value)} /></label>
          <label>{l.objects}<select className="text-input" value={visibleSelected === null ? "" : JSON.stringify(visibleSelected)}
            onChange={(event) => setSelected(event.currentTarget.value ? JSON.parse(event.currentTarget.value) as string : null)}>
            {!matchingObjects.length && <option value="">{l.noObjects}</option>}
            {matchingObjects.map(({ name, type }) => <option key={name} value={JSON.stringify(name)}>{name || '""'} · {type === "view" ? l.view : t.table}</option>)}
          </select></label>
          <div className="button-row compact-buttons">
            <AButton variant="outlined" disabled={busy || visibleSelected === null} onClick={() => browse(false)}>{l.preview}</AButton>
            <AButton variant="outlined" disabled={busy || visibleSelected === null} onClick={() => browse(true)}>{l.schema}</AButton>
            <AButton variant="text" disabled={busy} onClick={() => loadCatalog(connection)}>{l.refresh}</AButton>
          </div>
        </div>
        {catalog.truncated && <p className="tool-storage-note">{l.catalogLimit}</p>}
        <p className="tool-storage-note">{l.queryHelp}</p>
        <AutoTextarea className="single-textarea sqlite-query-input" aria-label={t.sqliteSql} value={sql}
          onChange={(event) => setSql(event.currentTarget.value)}
          onKeyDown={(event) => { if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); run(sql); } }} />
        <div className="button-row compact-buttons">
          <AButton variant="filled" disabled={busy || !sql.trim()} onClick={() => run(sql)}>{t.runSql}</AButton>
          {busy && <AButton variant="outlined" onClick={cancel}>{t.cancelEdit}</AButton>}
        </div>
      </> : <form className="sqlite-remote-form" onSubmit={(event) => { event.preventDefault(); connect(); }}>
        <p className="tool-storage-note">{l.help}</p>
        <label>{l.endpoint}<input className="text-input" placeholder="libsql://…" autoFocus inputMode="url" spellCheck={false}
          value={url} disabled={busy} onChange={(event) => setUrl(event.currentTarget.value)} /></label>
        <label>{l.token}<input className="text-input" type="password" autoComplete="off" maxLength={8192}
          ref={tokenInput} disabled={busy} /></label>
        <div className="button-row compact-buttons">
          <AButton htmlType="submit" variant="filled" disabled={busy || !url.trim()}>{l.connect}</AButton>
          {busy && <AButton variant="outlined" onClick={cancel}>{t.cancelEdit}</AButton>}
        </div>
      </form>}
      {busy && <p className="tool-storage-note" role="status">{t.waiting}…</p>}
      {errorMessage && <ErrorNotice message={errorMessage} />}
      {result && renderResult(result.sql, result.data)}
    </div>
  );
}
