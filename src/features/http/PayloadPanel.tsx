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

import { Pagination } from "antd";
import React from "react";
import { AutoTextarea } from "../../components/AutoTextarea";
import { AButton, PanelTitle } from "../../components/ui";
import type { Translation } from "../../i18n";
import { hexPreview } from "../../utils/binary";
import { copyText } from "../../utils/clipboard";
import { downloadBlob } from "../../utils/files";
import { readHttpPayload, type HttpPayload } from "./analyzer";
import { decodeHttpContent, httpContentDecodingAvailable, HttpDecodedSizeError } from "./contentCoding";

const BYTE_PAGE_SIZE = 256;
const TEXT_PAGE_SIZE = 16 * 1024;
const highSurrogate = /[\uD800-\uDBFF]/;
const lowSurrogate = /[\uDC00-\uDFFF]/;
type PreviewMode = "hex" | "text";
type PayloadView = "body" | "wire" | "content";
type ViewPosition = { hex: number; text: number; forceHex: boolean };
const INITIAL_POSITION: ViewPosition = { hex: 1, text: 1, forceHex: false };

export function HttpPagination({ label, page, count, onChange, t }: {
  label: string;
  page: number;
  count: number;
  onChange: (page: number) => void;
  t: Translation;
}) {
  if (count <= 1) return null;
  return <Pagination simple current={page} total={count} pageSize={1} showSizeChanger={false}
    aria-label={label} locale={{ jump_to: t.page, prev_page: t.previous_page, next_page: t.next_page }} onChange={onChange} />;
}

function textPageOffsets(text: string) {
  const offsets = [0];
  while (offsets[offsets.length - 1] + TEXT_PAGE_SIZE < text.length) {
    const end = offsets[offsets.length - 1] + TEXT_PAGE_SIZE;
    const splitPair = (text[end - 1] === "\r" && text[end] === "\n")
      || (highSurrogate.test(text[end - 1]) && lowSurrogate.test(text[end]));
    offsets.push(splitPair ? end - 1 : end);
  }
  offsets.push(text.length);
  return offsets;
}

function PayloadPreview({ payload, label, position, onPageChange, t }: {
  payload: HttpPayload; label: string; position: ViewPosition; onPageChange: (mode: PreviewMode, page: number) => void; t: Translation;
}) {
  const { bytes, text } = payload;
  const offsets = React.useMemo(() => text === null ? null : textPageOffsets(text), [text]);
  const mode = position.forceHex || text === null ? "hex" : "text";
  const count = mode === "hex" ? Math.ceil(bytes.length / BYTE_PAGE_SIZE) : (offsets?.length ?? 1) - 1;
  const page = Math.min(position[mode], Math.max(count, 1));
  const start = (page - 1) * BYTE_PAGE_SIZE;
  const end = Math.min(start + BYTE_PAGE_SIZE, bytes.length);
  const displayedHex = mode === "hex" && bytes.length ? hexPreview(bytes.subarray(start, end), BYTE_PAGE_SIZE) : "";

  return <>
    {payload.charset && bytes.length > 0 && <p className="tool-storage-note">
      {(text === null ? t.httpDeclaredCharsetUnreadable : t.httpPreviewCharset).replace("{charset}", payload.charset)}
    </p>}
    {bytes.length > 0 && <div className="http-pagination">
      <p className="tool-storage-note" role="status">{mode === "hex"
        ? t.httpHexRange.replace("{start}", String(start)).replace("{end}", String(end - 1)).replace("{total}", bytes.length.toLocaleString())
        : bytes.length.toLocaleString() + " B"}</p>
      <HttpPagination label={label} page={page} count={count} t={t} onChange={page => onPageChange(mode, page)} />
      {mode === "hex" && <AButton variant="text" onClick={() => void copyText(displayedHex)}>{t.httpCopyHexPage}</AButton>}
    </div>}
    {!bytes.length ? <p className="tool-storage-note">{t.httpEmptyDecodedBody}</p>
      : mode === "hex" ? <pre className="http-hex-preview" aria-label={label}>{displayedHex}</pre>
      : <AutoTextarea key={page} aria-label={label} className="single-textarea http-body-textarea"
          value={text?.slice(offsets?.[page - 1], offsets?.[page]) ?? ""} spellCheck={false} readOnly />}
  </>;
}

export function PayloadPanel({ payload, title, label, filename, downloadLabel, t, wireBody, contentCodings = [], contentCharset }: {
  payload: HttpPayload;
  title: string;
  label: string;
  filename: string;
  downloadLabel: string;
  t: Translation;
  wireBody?: Uint8Array | null;
  contentCodings?: readonly string[];
  contentCharset?: string;
}) {
  type DecodeResult = HttpPayload | "reading" | "limit" | "error";
  const [view, setView] = React.useState<PayloadView>("body");
  const [positions, setPositions] = React.useState<Partial<Record<PayloadView, ViewPosition>>>({});
  const position = positions[view] ?? INITIAL_POSITION;
  const { forceHex } = position;
  const updatePosition = (patch: Partial<ViewPosition>) => setPositions(previous => ({
    ...previous, [view]: { ...(previous[view] ?? INITIAL_POSITION), ...patch },
  }));
  const [decoded, setDecoded] = React.useState<DecodeResult | null>(null);
  const pending = React.useRef<AbortController | null>(null);
  React.useEffect(() => () => pending.current?.abort(), []);

  const canDecode = httpContentDecodingAvailable(contentCodings);
  const showWire = view === "wire" && wireBody;
  const wirePayload = React.useMemo(() => showWire ? readHttpPayload(showWire) : null, [showWire]);
  const contentMode = view === "content";
  const current = contentMode ? (decoded && typeof decoded === "object" ? decoded : null) : wirePayload ?? payload;
  const currentText = current?.text;
  const canToggleHex = Boolean(current?.bytes.length && current.text !== null);
  const currentLabel = contentMode ? t.httpDecodedContent : showWire ? t.httpRawTransferBody : label;
  const currentFile = contentMode ? "http-content" : showWire ? "http-wire-body" : filename;
  const save = () => {
    if (!current) return;
    const binary = current.text === null;
    downloadBlob(currentFile + (binary ? ".bin" : ".txt"), new Blob([current.bytes.slice()], {
      type: binary ? "application/octet-stream" : `text/plain;charset=${current.charset ?? "utf-8"}`
    }));
  };
  const openContent = async () => {
    setView("content");
    if (pending.current || (decoded && typeof decoded === "object")) return;
    const controller = new AbortController();
    pending.current = controller;
    setDecoded("reading");
    try {
      const bytes = await decodeHttpContent(payload.bytes, contentCodings, controller.signal);
      if (!controller.signal.aborted) setDecoded(readHttpPayload(bytes, undefined, contentCharset));
    } catch (error) {
      if (!controller.signal.aborted) setDecoded(error instanceof HttpDecodedSizeError ? "limit" : "error");
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  };

  return <div className="tool-panel wide-panel http-body-panel">
    <div className="panel-heading-row">
      <PanelTitle title={title} />
      <div className="button-row compact-buttons">
        {currentText && !forceHex && <AButton variant="text" onClick={() => void copyText(currentText)}>{t.copy}</AButton>}
        <AButton variant="outlined" disabled={!current} onClick={save}>{downloadLabel}</AButton>
      </div>
    </div>
    {(wireBody || canDecode) && <div className="button-row compact-buttons http-body-views">
      <AButton variant={view === "body" ? "filled" : "outlined"} aria-pressed={view === "body"}
        onClick={() => setView("body")}>{wireBody ? t.httpDecodedBody : t.httpCapturedBody}</AButton>
      {wireBody && <AButton variant={view === "wire" ? "filled" : "outlined"} aria-pressed={view === "wire"}
        onClick={() => setView("wire")}>{t.httpRawTransferBody}</AButton>}
      {canDecode && <AButton variant={contentMode ? "filled" : "outlined"} aria-pressed={contentMode}
        onClick={() => void openContent()}>{t.httpDecodedContent}</AButton>}
    </div>}
    {canToggleHex && <div className="button-row compact-buttons http-preview-format" role="group" aria-label={t.httpPreviewFormat}>
      <AButton variant={forceHex ? "outlined" : "filled"} aria-pressed={!forceHex} onClick={() => updatePosition({ forceHex: false })}>{t.text}</AButton>
      <AButton variant={forceHex ? "filled" : "outlined"} aria-pressed={forceHex} onClick={() => updatePosition({ forceHex: true })}>{t.httpHexView}</AButton>
    </div>}
    {contentCodings.length > 0 && !canDecode && <p className="tool-storage-note">{t.httpCannotDecodeContent}</p>}
    {current ? <PayloadPreview key={view} payload={current} label={currentLabel} position={position}
      onPageChange={(mode, page) => updatePosition({ [mode]: page })} t={t} />
      : <p className="tool-storage-note" role="status">{decoded === "limit" ? t.httpContentLimit
        : decoded === "error" ? t.httpContentDecodeError : t.httpDecodingContent}</p>}
  </div>;
}
