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
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, InfoTable, PanelTitle } from "../components/ui";
import { copy } from "../i18n";
import { downloadBlob } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { parseHttpMessage } from "../features/http/analyzer";
import type { HttpPayload, ResponseTo } from "../features/http/analyzer";
import { hexPreview } from "../utils/binary";

export { parseHttpMessage };

const MAX_HTTP_FILE_BYTES = 16 * 1024 * 1024;
const HEX_PREVIEW_BYTES = 128;

function DataTable({ columns, rows }: { columns: string[]; rows: string[][] }) {
  if (!rows.length) return <div className="empty-state">--</div>;
  return (
    <div className="table-scroll compact-scroll">
      <table className="data-table">
        <thead><tr>{columns.map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead>
        <tbody>{rows.map((row, rowIndex) => (
          <tr key={rowIndex}>{row.map((value, columnIndex) => <td key={columnIndex}>{value || "--"}</td>)}</tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function PayloadPanel({ payload, title, label, filename, downloadLabel, t }: {
  payload: HttpPayload;
  title: string;
  label: string;
  filename: string;
  downloadLabel: string;
  t: (typeof copy)["zh"];
}) {
  const text = payload.text;
  const save = () => downloadBlob(`${filename}.${text === null ? "bin" : "txt"}`, new Blob([payload.bytes.slice()], {
    type: text === null ? "application/octet-stream" : "text/plain;charset=utf-8"
  }));
  return (
    <div className="tool-panel wide-panel http-body-panel">
      <div className="panel-heading-row">
        <PanelTitle title={title} />
        <div className="button-row compact-buttons">
          {text && <AButton variant="text" onClick={() => void copyText(text)}>{t.copy}</AButton>}
          <AButton variant="outlined" onClick={save}>{downloadLabel}</AButton>
        </div>
      </div>
      {text === null ? (
        <>
          <p className="tool-storage-note">{t.httpBinaryPreview.replace("{count}", String(Math.min(HEX_PREVIEW_BYTES, payload.bytes.length)))}</p>
          <pre className="http-hex-preview" aria-label={label}>{hexPreview(payload.bytes, HEX_PREVIEW_BYTES)}</pre>
        </>
      ) : text ? (
        <AutoTextarea aria-label={label} className="single-textarea http-body-textarea" value={text} spellCheck={false} readOnly />
      ) : <p className="tool-storage-note">{t.httpEmptyDecodedBody}</p>}
    </div>
  );
}

export function HttpTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [text, setText] = useStoredState("http.text.v4", "");
  const [imported, setImported] = React.useState<{ text: string; bytes: Uint8Array } | null>(null);
  const [responseTo, setResponseTo] = React.useState<ResponseTo>("unknown");
  const [error, setError] = React.useState("");
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const requestRef = React.useRef(0);
  const changeInput = (value: string) => {
    requestRef.current += 1;
    setImported(null);
    setError("");
    setText(value);
  };
  const replaceInput = (value: string) => {
    setResponseTo("unknown");
    changeInput(value);
  };
  useHomeToolDraft("http", active, replaceInput);
  React.useEffect(() => {
    if (active) return;
    requestRef.current += 1;
  }, [active]);
  const importedBytes = imported?.text === text ? imported.bytes : null;
  const parsed = React.useMemo(() => parseHttpMessage(active ? (importedBytes ?? text) : "", responseTo), [active, importedBytes, responseTo, text]);
  const hasInput = Boolean(text.trim());

  const examples = {
    request: "GET /search?q=forensics&page=2 HTTP/1.1\nHost: example.test\nUser-Agent: ForensicsPP\nCookie: session=abc123; theme=light\nAccept: application/json\n\n",
    response: "HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\nContent-Length: 21\nSet-Cookie: session=abc123; HttpOnly; Secure\n\n{\"ok\":true,\"count\":2}",
    chunked: "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nTransfer-Encoding: chunked\r\nTrailer: X-Report-Status\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Report-Status: complete\r\n\r\n"
  };

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const requestId = ++requestRef.current;
    setError("");
    if (file.size > MAX_HTTP_FILE_BYTES) {
      setError(t.the_file_exceeds_the_16_mib_limit);
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (active && requestId === requestRef.current) {
        const value = new TextDecoder().decode(bytes);
        replaceInput(value);
        setImported({ text: value, bytes });
      }
    } catch (caught) {
      if (active && requestId === requestRef.current) setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const typeLabel = parsed.kind === "request"
    ? (t.httpRequest)
    : parsed.kind === "response" ? (t.httpResponse) : (t.unknown);
  const lengthDetails = {
    match: t.httpLengthMatch,
    mismatch: Number(parsed.expectedBodyLength) > parsed.bodyBytes ? t.httpLengthShort : t.httpLengthExtra,
    invalid: t.httpLengthInvalid,
    "transfer-encoded": t.httpLengthTransferEncoded,
    "chunked-complete": t.httpChunkedComplete,
    "chunked-partial": t.httpChunkedPartial,
    "chunked-invalid": t.httpChunkedInvalid,
    "incomplete-headers": t.httpIncompleteHeaders,
    bodyless: t.httpBodyless,
    "forbidden-framing": t.httpForbiddenFraming,
    "unexpected-data": t.httpUnexpectedTrailing,
    tunnel: t.httpTunnel,
    upgrade: t.httpUpgrade,
    unspecified: "--"
  };
  const decoded = parsed.lengthStatus === "chunked-complete";
  const rawTransfer = parsed.lengthStatus === "chunked-partial" || parsed.lengthStatus === "chunked-invalid" || parsed.lengthStatus === "transfer-encoded";
  const bodyTitle = decoded ? t.httpDecodedBody : rawTransfer ? t.httpRawTransferBody : t.httpMessageBody;
  const trailingTitle = parsed.lengthStatus === "tunnel" ? t.httpTunnelData
    : parsed.lengthStatus === "upgrade" ? t.httpUpgradeData
    : decoded ? t.httpPostChunkData : t.httpTrailingData;
  const summaryRows: Array<[string, string]> = [
    [t.message_type, hasInput ? typeLabel : "--"],
    [t.start_line, parsed.startLine || "--"],
    [t.method_status, parsed.methodOrStatus || "--"],
    [t.target, parsed.target || "--"],
    ["HTTP", parsed.version || "--"],
    ["Host", parsed.host || "--"],
    ["Content-Type", parsed.contentType || "--"],
    [t.httpHeaders, String(parsed.headers.length)],
    [rawTransfer ? t.httpWireBodySize : t.body_size, `${parsed.bodyBytes.toLocaleString()} B`],
    ["Content-Length", parsed.contentLength || "--"],
    [t.httpLengthCheck, lengthDetails[parsed.lengthStatus]]
  ];
  if (parsed.wireBodyBytes !== null) summaryRows.push([t.httpWireBodySize, `${parsed.wireBodyBytes.toLocaleString()} B`]);
  if (parsed.trailingBytes) summaryRows.push([trailingTitle, `${parsed.trailingBytes.toLocaleString()} B`]);

  return (
    <div className={`tool-grid http-workbench ${hasInput ? "has-http" : "empty-http"}`}>
      <div className="tool-panel wide-panel http-source-panel">
        <div className="panel-heading-row">
          <PanelTitle title={t.http_message} />
          <div className="button-row compact-buttons">
            <AButton variant="text" onClick={() => replaceInput(examples.request)}>{t.request_example}</AButton>
            <AButton variant="text" onClick={() => replaceInput(examples.response)}>{t.response_example}</AButton>
            <AButton variant="text" onClick={() => replaceInput(examples.chunked)}>{t.httpChunkedExample}</AButton>
          </div>
        </div>
        <AutoTextarea
          className="single-textarea http-source-textarea"
          aria-label={t.raw_http_message}
          value={text}
          spellCheck={false}
          placeholder={t.paste_a_raw_http_request_or_response}
          onChange={(event) => {
            const value = event.currentTarget.value;
            if (value) changeInput(value);
            else replaceInput("");
          }}
          onPaste={(event) => {
            const editor = event.currentTarget;
            if (editor.selectionStart !== 0 || editor.selectionEnd !== editor.value.length) return;
            setResponseTo("unknown");
            const value = event.clipboardData.getData("text/plain");
            // The native textarea normalizes CRLF to LF before onChange.
            if (!value.includes("\r")) return;
            event.preventDefault();
            replaceInput(value);
          }}
        />
        <input ref={inputRef} type="file" accept=".txt,.http,.bin,text/plain,application/octet-stream" hidden aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <div className="action-row">
          <AButton variant="filled" onClick={() => inputRef.current?.click()}>{t.open_file}</AButton>
          <AButton variant="outlined" disabled={!text} onClick={() => void copyText(text)}>{t.copy}</AButton>
          <AButton variant="text" disabled={!text && !error} onClick={() => replaceInput("")}>{t.clear}</AButton>
        </div>
        {importedBytes && <p className="tool-storage-note">{t.httpImportedBytes}</p>}
        {error && <ErrorNotice message={error} />}
      </div>

      {hasInput && (
        <>
          <div className="tool-panel wide-panel http-summary-panel">
            <PanelTitle title={t.summary} />
            {parsed.kind === "response" && (
              <label className="http-response-context">
                <span>{t.httpResponseTo}</span>
                <select value={responseTo} onChange={(event) => setResponseTo(event.currentTarget.value as ResponseTo)}>
                  <option value="unknown">{t.httpOrdinaryResponse}</option>
                  <option value="HEAD">HEAD</option>
                  <option value="CONNECT">CONNECT</option>
                </select>
              </label>
            )}
            <InfoTable rows={summaryRows} />
          </div>

          <div className="tool-panel wide-panel http-headers-panel">
            <div className="panel-heading-row">
              <PanelTitle title={t.httpHeaders} />
              <AButton variant="text" disabled={!parsed.headers.length} onClick={() => void copyText(parsed.headers.map((row) => `${row.name}: ${row.value}`).join("\n"))}>{t.copy}</AButton>
            </div>
            <DataTable columns={[t.name, t.httpHeaderValue]} rows={parsed.headers.map((row) => [row.name, row.value])} />
          </div>

          {(parsed.params.length > 0 || parsed.cookies.length > 0) && (
            <div className="http-detail-grid wide-panel">
              {parsed.params.length > 0 && (
                <div className="tool-panel http-params-panel">
                  <PanelTitle title={t.httpParams} />
                  <DataTable columns={[t.iocSource, t.name, t.httpHeaderValue]} rows={parsed.params.map((row) => [row.source, row.name, row.value])} />
                </div>
              )}
              {parsed.cookies.length > 0 && (
                <div className="tool-panel http-cookies-panel">
                  <PanelTitle title="Cookies" />
                  <DataTable columns={[t.iocSource, t.name, t.httpHeaderValue, t.httpCookieAttrs]} rows={parsed.cookies.map((row) => [row.source, row.name, row.value, row.attributes])} />
                </div>
              )}
            </div>
          )}

          {(parsed.bodyBytes > 0 || decoded) && <PayloadPanel payload={parsed.payload} title={bodyTitle}
            label={decoded || rawTransfer ? bodyTitle : t.http_body} filename={decoded ? "http-decoded-body" : rawTransfer ? "http-wire-body" : "http-body"}
            downloadLabel={decoded || rawTransfer ? t.download : t.httpDownloadBody} t={t} />}

          {parsed.trailers.length > 0 && (
            <div className="tool-panel wide-panel http-trailers-panel">
              <div className="panel-heading-row">
                <PanelTitle title={t.httpTrailers} />
                <AButton variant="text" onClick={() => void copyText(parsed.trailers.map((row) => `${row.name}: ${row.value}`).join("\n"))}>{t.copy}</AButton>
              </div>
              <DataTable columns={[t.name, t.httpHeaderValue]} rows={parsed.trailers.map((row) => [row.name, row.value])} />
            </div>
          )}

          {parsed.trailingBytes > 0 && <PayloadPanel payload={parsed.trailingPayload} title={trailingTitle}
            label={trailingTitle} filename="http-trailing-data" downloadLabel={t.download} t={t} />}
        </>
      )}
    </div>
  );
}
