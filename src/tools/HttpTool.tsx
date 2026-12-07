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

import { DownOutlined } from "@ant-design/icons";
import { Dropdown } from "antd";
import { copyText } from "../utils/clipboard";
import { ErrorNotice, FileOpenFeedback } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AButton, InfoTable, PanelTitle } from "../components/ui";
import type { Translation } from "../i18n";
import { downloadBlob } from "../utils/files";
import { storageClearedEvent, useStoredState } from "../utils/storage";
import { parseHttpMessage, readHttpPayload, reconcileHttpEditorText } from "../features/http/analyzer";
import type { HttpSourceRange, ResponseTo } from "../features/http/analyzer";
import { PayloadPanel } from "../features/http/PayloadPanel";
import { HttpFieldsTable } from "../features/http/FieldsTable";

export { parseHttpMessage };

const MAX_HTTP_FILE_BYTES = 16 * 1024 * 1024;
const FILE_PREVIEW_BYTES = 8 * 1024;
type SourceReview = { range: HttpSourceRange; returnToField: () => void };

const editorText = (value: string) => value.replace(/\r\n?/g, "\n");

function previewText(bytes: Uint8Array, hasMoreBytes: boolean) {
  return editorText(new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes, { stream: hasMoreBytes }))
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "�");
}

function filePreviewWindow(bytes: Uint8Array, field?: HttpSourceRange) {
  let start = 0;
  if (field && field.end > FILE_PREVIEW_BYTES) {
    const room = Math.max(0, FILE_PREVIEW_BYTES - (field.end - field.start));
    start = Math.max(0, field.start - Math.min(room, 1024));
    // Skip a partial UTF-8 sequence in the context before the field.
    for (let n = 0; start > 0 && start < field.start && n < 3 && (bytes[start] & 0xc0) === 0x80; n++) start++;
  }
  const end = Math.min(bytes.length, start + FILE_PREVIEW_BYTES);
  const text = previewText(bytes.subarray(start, end), end < bytes.length);
  if (!field) return { start, end, text, selection: null, clipped: false };
  const selectedEnd = Math.min(field.end, end);
  const from = previewText(bytes.subarray(start, field.start), true).length;
  const through = previewText(bytes.subarray(start, selectedEnd), selectedEnd === end && end < bytes.length).length;
  return { start, end, text, selection: { from, through }, clipped: selectedEnd < field.end };
}

export function HttpTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [text, setText, textReady] = useStoredState("http.text.v4", "");
  const [imported, setImported] = React.useState<{ file: File; bytes: Uint8Array<ArrayBuffer> } | null>(null);
  const [revision, setRevision] = React.useState(0);
  const [responseTo, setResponseTo] = React.useState<ResponseTo>("unknown");
  const [sourceReview, setSourceReview] = React.useState<SourceReview | null>(null);
  const [error, setError] = React.useState("");
  const [attempt, setAttempt] = React.useState<File | null>(null);
  const [examplesOpen, setExamplesOpen] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const editorRef = React.useRef<HTMLTextAreaElement | null>(null);
  const sourceReviewBar = React.useRef<HTMLDivElement>(null);
  const pendingSourceReveal = React.useRef<SourceReview | null>(null);
  const runtime = useToolRuntime("http", active, { background: true });
  const { reset } = runtime;
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  useWorkspaceSessionData(Boolean(imported || attempt));
  const useTextInput = React.useCallback(() => {
    reset();
    setAttempt(null);
    setImported(null);
    setSourceReview(null);
    pendingSourceReveal.current = null;
    setError("");
    setRevision(current => current + 1);
  }, [reset]);
  const returnToDraft = React.useCallback(() => {
    setResponseTo("unknown");
    useTextInput();
  }, [useTextInput]);
  const changeInput = (value: string) => {
    useTextInput();
    setText(value);
  };
  const replaceInput = (value: string) => {
    returnToDraft();
    setText(value);
  };
  useHomeToolDraft("http", active, {
    ready: textReady,
    hasExistingWork: Boolean(text || imported || loading),
    apply: replaceInput,
  });
  React.useEffect(() => {
    window.addEventListener(storageClearedEvent, returnToDraft);
    return () => window.removeEventListener(storageClearedEvent, returnToDraft);
  }, [returnToDraft]);
  React.useLayoutEffect(() => { if (!active) setExamplesOpen(false); }, [active]);
  const source = imported?.bytes ?? text;
  const parsed = React.useMemo(() => parseHttpMessage(source, responseTo), [source, responseTo]);
  const hasInput = typeof source === "string" ? Boolean(source.trim()) : source.length > 0;
  const filePreview = React.useMemo(() => imported && filePreviewWindow(imported.bytes, sourceReview?.range), [imported, sourceReview]);
  React.useLayoutEffect(() => {
    const editor = editorRef.current;
    if (!active || !sourceReview || !editor || pendingSourceReveal.current !== sourceReview) return;
    pendingSourceReveal.current = null;
    const { start, end } = sourceReview.range;
    const selection = filePreview?.selection ?? {
      from: editorText(text.slice(0, start)).length,
      through: editorText(text.slice(0, end)).length,
    };
    revealTextareaSelection(editor, selection.from, selection.through);
    sourceReviewBar.current?.scrollIntoView({ block: "start", inline: "nearest" });
  }, [active, filePreview, sourceReview, text]);

  const examples = [
    { key: "request", label: t.request_example, value: "GET /search?q=forensics&page=2 HTTP/1.1\nHost: example.test\nUser-Agent: ForensicsPP\nCookie: session=abc123; theme=light\nAccept: application/json\n\n" },
    { key: "response", label: t.response_example, value: "HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\nContent-Length: 21\nSet-Cookie: session=abc123; HttpOnly; Secure\n\n{\"ok\":true,\"count\":2}" },
    { key: "chunked", label: t.httpChunkedExample, value: "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nTransfer-Encoding: chunked\r\nTrailer: X-Report-Status\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Report-Status: complete\r\n\r\n" }
  ];
  const focusEditor = () => requestAnimationFrame(() => editorRef.current?.focus());
  const fieldSource = ({ start, end }: HttpSourceRange) => {
    const locate = (returnToField: () => void) => {
      const review = { range: { start, end }, returnToField };
      pendingSourceReveal.current = review;
      setSourceReview(review);
    };
    if (!imported) return { text: text.slice(start, end), locate };
    const bytes = imported.bytes.subarray(start, end);
    return { text: readHttpPayload(bytes).text, file: { bytes, offset: start }, locate };
  };

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    runtime.cancel();
    setAttempt(file);
    setError("");
    const oversized = file.size > MAX_HTTP_FILE_BYTES;
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (oversized) throw new Error(t.the_file_exceeds_the_16_mib_limit);
        const bytes = new Uint8Array(await file.arrayBuffer());
        signal.throwIfAborted();
        runtime.commit(requestId, () => {
          setResponseTo("unknown");
          setSourceReview(null);
          pendingSourceReveal.current = null;
          setImported({ file, bytes });
          setRevision(current => current + 1);
          setAttempt(null);
        });
      }, { recovery: oversized ? "reset" : "retry" });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
    }
  };

  const saveSource = () => {
    if (imported) downloadBlob(imported.file.name, new Blob([imported.bytes], { type: "application/octet-stream" }));
    else downloadBlob("http-message.http", new Blob([text], { type: "application/octet-stream" }));
  };
  const copySource = () => {
    const value = imported ? readHttpPayload(imported.bytes).text : text;
    setError(value === null ? t.httpFileCopyBinary : "");
    if (value) void copyText(value);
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
  const canUnpackContent = decoded || parsed.lengthStatus === "match"
    || (parsed.lengthStatus === "unspecified" && parsed.kind !== "unknown");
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
  if (parsed.contentCodings.length) summaryRows.push(["Content-Encoding", parsed.contentCodings.join(", ")]);
  if (parsed.wireBodyBytes !== null) summaryRows.push([t.httpWireBodySize, `${parsed.wireBodyBytes.toLocaleString()} B`]);
  if (parsed.trailingBytes) summaryRows.push([trailingTitle, `${parsed.trailingBytes.toLocaleString()} B`]);
  const headerColumns = [{ id: "name", label: t.name }, { id: "value", label: t.httpHeaderValue }];
  const parameterColumns = [{ id: "source", label: t.iocSource }, ...headerColumns];
  const backToField = sourceReview && <AButton variant="text" onClick={() => {
    pendingSourceReveal.current = null;
    setSourceReview(null);
    sourceReview.returnToField();
  }}>{t.httpBackToField}</AButton>;

  return (
    <div className={`tool-grid http-workbench ${hasInput ? "has-http" : "empty-http"}`}>
      <div className="tool-panel wide-panel http-source-panel">
        <div className="panel-heading-row">
          <PanelTitle title={t.http_message} />
          <div className="button-row compact-buttons http-source-entry">
            <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.open_file}</AButton>
            <Dropdown trigger={["click"]} placement="bottomRight" overlayClassName="http-example-menu"
              autoFocus open={examplesOpen} onOpenChange={setExamplesOpen} menu={{
              items: examples.map(({ key, label, value }) => ({ key, label, onClick: () => {
                replaceInput(value);
                focusEditor();
              } }))
            }}>
              <AButton variant="outlined" aria-haspopup="menu" aria-expanded={examplesOpen}>{t.example}<DownOutlined aria-hidden="true" /></AButton>
            </Dropdown>
          </div>
        </div>
        {imported && filePreview ? <div className="http-file-source">
          <p className="http-file-meta"><strong>{imported.file.name}</strong> <span>{imported.bytes.length.toLocaleString()} B</span></p>
          <div ref={sourceReviewBar} className="http-source-review-bar">
            <p className="tool-storage-note http-file-range">{t.httpImportedBytes
              .replace("{offset}", `0x${filePreview.start.toString(16).toUpperCase()}`)
              .replace("{count}", (filePreview.end - filePreview.start).toLocaleString())}</p>
            {backToField}
            {filePreview.clipped && <p className="tool-storage-note http-field-clipped" role="status">{t.httpFieldPreviewClipped}</p>}
          </div>
          <AutoTextarea ref={editorRef} className="single-textarea http-file-preview" aria-label={t.httpFilePreview}
            value={filePreview.text} spellCheck={false} readOnly />
        </div> : <>
          {backToField && <div ref={sourceReviewBar} className="http-source-review-bar">{backToField}</div>}
          <AutoTextarea
            ref={editorRef}
            className="single-textarea http-source-textarea"
            aria-label={t.raw_http_message}
            value={text}
            spellCheck={false}
            placeholder={t.paste_a_raw_http_request_or_response}
            onChange={(event) => {
              const value = event.currentTarget.value;
              if (value) changeInput(reconcileHttpEditorText(text, value));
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
        </>}
        <input ref={inputRef} type="file" accept=".txt,.http,.bin,text/plain,application/octet-stream" hidden aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <div className="action-row">
          <AButton variant="outlined" disabled={!imported && !text} onClick={saveSource}>{t.httpDownloadOriginal}</AButton>
          <AButton variant="text" disabled={imported ? !imported.bytes.length : !text} onClick={copySource}>{t.copy}</AButton>
          {imported ? <AButton variant="text" onClick={() => {
            returnToDraft();
            focusEditor();
          }}>{t.httpReturnToDraft}</AButton>
            : <AButton variant="text" disabled={!text && !error && !attempt} onClick={() => replaceInput("")}>{t.clear}</AButton>}
        </div>
        <FileOpenFeedback fileName={attempt?.name ?? ""} currentName={imported?.file.name ?? (text.trim() ? t.raw_http_message : undefined)}
          loading={loading} cancelled={cancelled} error={runtime.error?.error ?? ""} onCancel={runtime.cancel}
          onRetry={attempt && (cancelled || runtime.error?.recovery === "retry") ? () => void loadFile(attempt) : undefined} t={t} />
        {error && <ErrorNotice message={error} />}
      </div>

      {hasInput && (
        <React.Fragment key={revision}>
          <div className="tool-panel wide-panel http-summary-panel">
            <PanelTitle title={t.summary} />
            {parsed.kind === "response" && (
              <label className="http-response-context">
                <span>{t.httpResponseTo}</span>
                <select value={responseTo} onChange={(event) => {
                  setSourceReview(null);
                  pendingSourceReveal.current = null;
                  setResponseTo(event.currentTarget.value as ResponseTo);
                }}>
                  <option value="unknown">{t.httpOrdinaryResponse}</option>
                  <option value="HEAD">HEAD</option>
                  <option value="CONNECT">CONNECT</option>
                </select>
              </label>
            )}
            <InfoTable rows={summaryRows} />
          </div>

          <HttpFieldsTable className="wide-panel http-headers-panel" columns={headerColumns}
            rows={parsed.headers.map(row => [row.name, row.value])} label={t.httpHeaders} fileName="http-headers.json"
            sourceAt={index => fieldSource(parsed.headers[index])} copyHeaderLines t={t} />

          {(parsed.params.length > 0 || parsed.cookies.length > 0) && (
            <div className="http-detail-grid wide-panel">
              {parsed.params.length > 0 && (
                <HttpFieldsTable className="http-params-panel" columns={parameterColumns}
                  rows={parsed.params.map(row => [row.source, row.name, row.value])} label={t.httpParams} fileName="http-parameters.json" t={t} />
              )}
              {parsed.cookies.length > 0 && (
                <HttpFieldsTable className="http-cookies-panel" columns={[...parameterColumns, { id: "attributes", label: t.httpCookieAttrs }]}
                  rows={parsed.cookies.map(row => [row.source, row.name, row.value, row.attributes])}
                  label={t.httpCookies} fileName="http-cookies.json" t={t} />
              )}
            </div>
          )}

          {(parsed.bodyBytes > 0 || decoded) && <PayloadPanel key={responseTo} payload={parsed.payload} title={bodyTitle}
            label={decoded || rawTransfer ? bodyTitle : t.http_body} filename={decoded ? "http-decoded-body" : rawTransfer ? "http-wire-body" : "http-body"}
            downloadLabel={decoded || rawTransfer ? t.download : t.httpDownloadBody} wireBody={parsed.wireBody}
            contentCodings={canUnpackContent ? parsed.contentCodings : undefined} contentCharset={parsed.contentCharset} t={t} />}

          {parsed.trailers.length > 0 && (
            <HttpFieldsTable className="wide-panel http-trailers-panel" columns={headerColumns}
              rows={parsed.trailers.map(row => [row.name, row.value])} label={t.httpTrailers} fileName="http-trailers.json"
              sourceAt={index => fieldSource(parsed.trailers[index])} copyHeaderLines t={t} />
          )}

          {parsed.trailingBytes > 0 && <PayloadPanel key={`trailing-${responseTo}`} payload={parsed.trailingPayload} title={trailingTitle}
            label={trailingTitle} filename="http-trailing-data" downloadLabel={t.download} t={t} />}
        </React.Fragment>
      )}
    </div>
  );
}
