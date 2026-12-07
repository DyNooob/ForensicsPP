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
import { BytePageNavigation, HexByteRows } from "../../components/BytePreview";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { hexPreview, parseByteOffset } from "../../utils/binary";
import { copyText } from "../../utils/clipboard";
import { downloadBlob } from "../../utils/files";
import { findHexMatchInBytes, type HexSearchDirection } from "./hexSearch";
import { INSTANT_HEX_SEARCH_BYTES, searchLoadedBytes } from "./searchLoadedBytes";

const TEXT_PAGE_BYTES = 12_000;
const HEX_PAGE_BYTES = 256;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const nonTextControls = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

type Mode = "text" | "hex";
type Span = { start: number; end: number };
type SearchResult = (Span & { wrapped: boolean; direction: HexSearchDirection }) | "missing" | "cancelled" | "failed";

function utf8Boundary(bytes: Uint8Array, offset: number) {
  if (offset >= bytes.length) return bytes.length;
  let start = offset;
  while (start > Math.max(0, offset - 3) && (bytes[start] & 0xc0) === 0x80) start--;
  return start;
}

function readText(bytes: Uint8Array, start: number, end: number) {
  try {
    const text = utf8.decode(bytes.subarray(start, end));
    return nonTextControls.test(text) ? null : text;
  } catch {
    return null;
  }
}

function textHighlight(bytes: Uint8Array, page: Span, span: Span) {
  const start = Math.max(page.start, utf8Boundary(bytes, span.start));
  let end = Math.min(page.end, span.end);
  while (end < page.end && (bytes[end] & 0xc0) === 0x80) end++;
  return [
    utf8.decode(bytes.subarray(page.start, start)).length,
    utf8.decode(bytes.subarray(page.start, end)).length,
  ] as const;
}

function markedValue(value: string, first: number, last: number) {
  return <>{value.slice(0, first)}<mark>{value.slice(first, last)}</mark>{value.slice(last)}</>;
}

export function ByteRangePreview({ bytes, name, label, findLabel, offsetLabel, initialMode, active, t }: {
  bytes: Uint8Array;
  name: string;
  label: string;
  findLabel: string;
  offsetLabel: string;
  initialMode?: Mode;
  active: boolean;
  t: Translation;
}) {
  const [mode, setMode] = React.useState<Mode>(() => initialMode ?? (readText(bytes, 0, utf8Boundary(bytes, TEXT_PAGE_BYTES)) === null ? "hex" : "text"));
  const [searchMode, setSearchMode] = React.useState(mode);
  const [anchor, setAnchor] = React.useState(0);
  const [jumpDraft, setJumpDraft] = React.useState<string | null>(null);
  const [jumpInvalid, setJumpInvalid] = React.useState(false);
  const [jumpHighlight, setJumpHighlight] = React.useState<Span | null>(null);
  const [query, setQuery] = React.useState("");
  const [searching, setSearching] = React.useState(false);
  const [result, setResult] = React.useState<SearchResult | null>(null);
  const searchRequest = React.useRef<AbortController | null>(null);
  const viewport = React.useRef<HTMLDivElement>(null);
  const jumpErrorId = React.useId();

  const size = mode === "hex" ? HEX_PAGE_BYTES : TEXT_PAGE_BYTES;
  const count = Math.ceil(bytes.length / size);
  const pageBoundary = (page: number) => mode === "hex" ? Math.min(page * size, bytes.length) : utf8Boundary(bytes, page * size);
  const nominalPage = Math.floor(anchor / size);
  // A UTF-8 character that straddles a page belongs to the later page.
  const page = nominalPage + Number(nominalPage + 1 < count && pageBoundary(nominalPage + 1) <= anchor);
  const start = pageBoundary(page);
  const end = pageBoundary(page + 1);
  const windowBytes = bytes.subarray(start, end);
  const text = mode === "text" ? readText(bytes, start, end) : null;
  const match = typeof result === "object" ? result : null;
  const highlight = match ?? jumpHighlight;
  const textMark = text !== null && highlight && highlight.start < end && highlight.end > start
    ? textHighlight(bytes, { start, end }, highlight) : null;
  const jumpValue = jumpDraft ?? hex(anchor);
  const hexQuery = searchMode === "hex" ? query.normalize("NFKC").replace(/\s/g, "").replace(/^0x/i, "") : "";
  const validHex = /^(?:[0-9a-f]{2}){1,64}$/i.test(hexQuery);
  const pattern = React.useMemo(() => searchMode === "text" ? new TextEncoder().encode(query)
    : validHex ? Uint8Array.from(hexQuery.match(/../g) ?? [], value => Number.parseInt(value, 16)) : null, [hexQuery, query, searchMode, validHex]);
  const validPattern = pattern !== null && pattern.length > 0 && pattern.length <= 256;

  React.useEffect(() => {
    if (!active) {
      searchRequest.current = null;
      setSearching(false);
    }
    return () => searchRequest.current?.abort();
  }, [active]);

  React.useLayoutEffect(() => {
    const view = viewport.current;
    if (!view) return;
    const marker = view.querySelector("mark");
    view.scrollTop = marker
      ? view.scrollTop + marker.getBoundingClientRect().top - view.getBoundingClientRect().top - view.clientHeight / 3
      : 0;
  }, [start, mode, highlight]);

  const resetSearch = (next: SearchResult | null = null) => {
    searchRequest.current?.abort();
    searchRequest.current = null;
    setSearching(false);
    setResult(next);
    setJumpHighlight(null);
  };
  const moveTo = (offset: number, mark: boolean) => {
    resetSearch();
    setAnchor(offset);
    setJumpDraft(null);
    setJumpInvalid(false);
    if (mark) setJumpHighlight({ start: offset, end: offset + 1 });
  };
  const find = async (direction: HexSearchDirection) => {
    if (!active || !pattern || !validPattern || searchRequest.current) return;
    const from = match ? match.start + (direction === "next" ? 1 : -1) : anchor;
    const controller = new AbortController();
    searchRequest.current = controller;
    setSearching(true);
    setJumpHighlight(null);
    try {
      const found = bytes.length <= INSTANT_HEX_SEARCH_BYTES ? findHexMatchInBytes(bytes, pattern, from, direction)
        : await searchLoadedBytes(bytes, pattern, from, direction, controller.signal);
      if (controller.signal.aborted) return;
      if (!found) {
        setResult("missing");
        return;
      }
      setResult({ start: found.offset, end: found.offset + pattern.length, wrapped: found.wrapped, direction });
      setAnchor(found.offset);
      setJumpDraft(null);
      setJumpInvalid(false);
      if (searchMode === "hex") setMode("hex");
    } catch {
      if (!controller.signal.aborted) setResult("failed");
    } finally {
      if (searchRequest.current === controller) {
        searchRequest.current = null;
        setSearching(false);
      }
    }
  };
  const saveRange = (range: Span) => {
    const leaf = (name.split(/[\\/]/).pop() || "bytes").slice(0, 110);
    downloadBlob(`${leaf}-${hex(range.start)}.bin`,
      new Blob([bytes.subarray(range.start, range.end).slice()], { type: "application/octet-stream" }));
  };
  const searchStatus = searching ? t.binary_hex_searching
    : result === "missing" ? t.no_matching_entries
      : result === "cancelled" ? t.binary_hex_cancelled
        : match ? t.byteRangeMatch.replace("{first}", hex(match.start)).replace("{last}", hex(match.end - 1))
          + (match.wrapped ? ` · ${match.direction === "previous" ? t.binary_hex_wrapped_to_end : t.binary_hex_wrapped}` : "") : "";
  if (!bytes.length) return <p className="tool-storage-note">{t.byteRangeEmpty}</p>;

  return <div className="byte-range-preview" tabIndex={-1} aria-label={label}>
    <div className="button-row compact-buttons byte-range-format" role="group" aria-label={t.byteRangeFormat}>
      {(["text", "hex"] as const).map(value => <AButton key={value} variant={mode === value ? "filled" : "outlined"} aria-pressed={mode === value}
        onClick={() => { setMode(value); setJumpDraft(null); setJumpInvalid(false); }}>{value === "text" ? t.text : t.httpHexView}</AButton>)}
    </div>
    <details className="byte-range-search">
      <summary>{findLabel}</summary>
      <form className="byte-range-search-form" onSubmit={event => { event.preventDefault(); void find("next"); }}>
        <div className="byte-range-inputs">
          <select className="text-input" aria-label={t.byteRangeSearchEncoding} value={searchMode}
            onChange={event => { resetSearch(); setQuery(""); setSearchMode(event.currentTarget.value as Mode); }}>
            <option value="text">{t.byteRangeSearchUtf8}</option>
            <option value="hex">{t.httpHexView}</option>
          </select>
          <input className="text-input" type="search" aria-label={findLabel} value={query} maxLength={256}
            autoComplete="off" spellCheck={false} placeholder={searchMode === "text" ? t.byteRangeSearchUtf8 : "4D 5A"}
            aria-invalid={!!query && !validPattern}
            onChange={event => { resetSearch(); setQuery(event.currentTarget.value); }}
            onKeyDown={event => {
              if (event.key === "Enter" && event.nativeEvent.isComposing) event.preventDefault();
              else if (event.key === "Enter" && event.shiftKey) { event.preventDefault(); void find("previous"); }
            }} />
        </div>
        <div className="button-row compact-buttons">
          <AButton variant="text" disabled={!validPattern} aria-disabled={searching || !validPattern} onClick={() => void find("previous")}>{t.previous_match}</AButton>
          <AButton variant="outlined" htmlType="submit" disabled={!validPattern} aria-disabled={searching || !validPattern}>{t.next_match}</AButton>
          {searching && <AButton variant="text" onClick={() => resetSearch("cancelled")}>{t.binary_hex_cancel}</AButton>}
          {match && !searching && <AButton variant="text" onClick={() => saveRange(match)}>{t.binary_hex_save_match}</AButton>}
        </div>
      </form>
      {query && !validPattern && <p className="tool-storage-note">{searchMode === "hex" ? t.byteRangeInvalidHex : t.byteRangeTextLimit}</p>}
      {result === "failed" ? <p className="analysis-text-warn" role="alert">{t.byteRangeSearchFailed}</p>
        : <p className="tool-storage-note byte-range-search-status" role="status">{searchStatus}</p>}
    </details>

    <p className="tool-storage-note byte-range-offsets" role="status">{t.byteRangeOffsets
      .replace("{first}", hex(start)).replace("{last}", hex(end - 1)).replace("{total}", bytes.length.toLocaleString())}</p>
    <form className="byte-range-inputs" onSubmit={event => {
      event.preventDefault();
      const offset = parseByteOffset(jumpValue, bytes.length - 1);
      if (offset === null) setJumpInvalid(true);
      else moveTo(offset, true);
    }}>
      <input className="text-input" value={jumpValue} aria-label={offsetLabel} aria-invalid={jumpInvalid}
        aria-describedby={jumpInvalid ? jumpErrorId : undefined} maxLength={32} autoComplete="off" spellCheck={false}
        onChange={event => { setJumpDraft(event.currentTarget.value); setJumpInvalid(false); }} />
      <AButton variant="outlined" htmlType="submit">{t.binary_hex_go_to_offset}</AButton>
    </form>
    {jumpInvalid && <p className="analysis-text-warn" id={jumpErrorId} role="alert">
      {t.binary_hex_offset_range.replace("{last}", hex(bytes.length - 1))}
    </p>}
    <BytePageNavigation t={t} page={page} count={count} scope={mode} onChange={value => moveTo(pageBoundary(value), false)}
      className="byte-range-pager" label={label} />
    <div className="button-row compact-buttons">
      <AButton variant="text" disabled={mode === "text" && !text}
        onClick={() => void copyText(mode === "text" ? text ?? "" : hexPreview(windowBytes, windowBytes.length))}>
        {mode === "hex" ? t.bytePreviewCopyHex : t.byteRangeCopyText}</AButton>
      <AButton variant="outlined" onClick={() => saveRange({ start, end })}>{t.bytePreviewSavePage}</AButton>
    </div>
    {mode === "text" && text === null ? <p className="tool-storage-note">{t.byteRangeNotUtf8}</p>
      : <div className="byte-range-viewport structured-full-value"
        ref={viewport} role="region" aria-label={label} tabIndex={0}>
        {mode === "hex" ? <HexByteRows bytes={windowBytes} offset={start} highlight={highlight} />
          : textMark ? markedValue(text ?? "", ...textMark) : text}
      </div>}
  </div>;
}
