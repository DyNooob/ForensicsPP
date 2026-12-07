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
import { Modal } from "antd";
import { localizeAnalysisText } from "../../core/analysisPresentation";
import { pngTextDecodeMessage } from "../../features/png/presentation";
import type { Translation } from "../../i18n";
import type { ImageInfo, PngTextEntry } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadTextFile, formatBytes } from "../../utils/files";
import { AButton, ASelect } from "../ui";
import { ImageResultPages } from "./ImageByteRange";
import { PngChunkInspector } from "./PngChunkDirectory";
import { tiffPageLabel } from "./TiffPreviewPane";

type Payload = ImageInfo["hiddenPayloads"][number];
type HiddenEntry = { id: string; title: string; source: string; text: string } & (
  { kind: "file"; payload: Payload; index: number } |
  { kind: "png"; entry: PngTextEntry; crcMismatch: boolean } |
  { kind: "lsb"; index: number }
);
type SourceFile = { file: File; bytes: Uint8Array };
type DownloadPayload = (payload: Payload, index: number) => void;
const PAGE_SIZE = 24;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

function entryOffset(entry: HiddenEntry, t: Translation) {
  if (entry.kind === "png") return `${t.imageFileOffset} +${hex(entry.entry.offset)}`;
  if (entry.kind !== "file") return "";
  const { offset, offsetBasis } = entry.payload;
  return `${offsetBasis === "lsb-stream" ? t.imageStreamOffset : t.imageFileOffset} +${hex(offset)}`;
}

function entryPreview(entry: HiddenEntry, english: boolean) {
  if (entry.kind === "png" && entry.entry.decodeError) return pngTextDecodeMessage(entry.entry.decodeError, english);
  if (!entry.text) return entry.kind === "file" ? (english ? "Preview unavailable" : "暂无预览") : (english ? "Empty text" : "空文本");
  const limit = 180;
  return entry.text.length > limit ? `${entry.text.slice(0, limit).replace(/[\uD800-\uDBFF]$/, "")}…` : entry.text;
}

function HiddenEntryDetails({ item, image, source, onDownload, t, english }: {
  item: HiddenEntry; image: ImageInfo; source: SourceFile | null; onDownload: DownloadPayload; t: Translation; english: boolean;
}) {
  const [showOriginal, setShowOriginal] = React.useState(false);
  const offset = entryOffset(item, t);
  const png = item.kind === "png" ? item.entry : null;
  const error = png?.decodeError ? pngTextDecodeMessage(png.decodeError, english) : null;
  const originalOffset = png?.offset ?? (item.kind === "file" && item.payload.offsetBasis === "file" ? item.payload.offset : null);
  const chunkIndex = originalOffset === null ? -1 : image.pngChunks.findIndex(chunk =>
    png ? chunk.offset === originalOffset : chunk.dataOffset === originalOffset);
  const originalChunk = image.pngChunks[chunkIndex];
  const contentLabel = item.kind === "file" ? t.preview : (english ? "Result text" : "结果文本");
  const saveText = () => {
    const name = image.name.replace(/\.[^.]+$/, "");
    const suffix = item.kind === "png" ? `${item.entry.chunk}-${hex(item.entry.offset)}` : item.kind === "lsb" ? `lsb-${item.index + 1}` : "";
    const page = item.kind === "lsb" && image.hiddenScan?.pixelScope?.tiffPage;
    downloadTextFile(`${name}${page ? `-page-${page.page}` : ""}-${suffix}.txt`, item.text, "text/plain;charset=utf-8");
  };

  return <>
    <div className="image-hidden-origin">
      <span>{item.source}</span>
      {offset && <code>{offset}</code>}
      {item.kind === "file" && <span>{formatBytes(item.payload.size)}</span>}
      {item.kind === "png" && item.crcMismatch && <strong className="analysis-text-danger">{english ? "CRC mismatch" : "CRC 校验失败"}</strong>}
      {png?.compressed && <span>{english ? "Compressed text" : "压缩文本"}</span>}
      {png?.languageTag && <span>{english ? "Language" : "语言"} {png.languageTag}</span>}
      {png?.translatedKeyword && <span>{english ? "Translated keyword" : "译名"} {png.translatedKeyword}</span>}
    </div>
    <div className="button-row compact-buttons image-hidden-detail-actions">
      {item.kind === "file"
        ? <AButton variant="outlined" onClick={() => onDownload(item.payload, item.index)}>{t.download}</AButton>
        : <AButton variant="outlined" disabled={Boolean(error)} onClick={saveText}>{english ? "Save text" : "保存文本"}</AButton>}
      <AButton variant="text" disabled={Boolean(error) || !item.text} onClick={() => void copyText(item.text)}>
        {item.kind === "file" ? (english ? "Copy preview" : "复制预览") : (english ? "Copy text" : "复制文本")}
      </AButton>
    </div>
    {source && originalChunk && <details className="image-hidden-original" onToggle={event => setShowOriginal(event.currentTarget.open)}>
      <summary>{english ? "Original PNG chunk" : "PNG 原始块"} · {hex(originalChunk.offset)}</summary>
      {showOriginal && <PngChunkInspector selection={{ chunk: originalChunk, number: chunkIndex + 1, targetOffset: null }}
        file={source.file} bytes={source.bytes} english={english} t={t} />}
    </details>}
    {error ? <p className="analysis-text-warn">{error}</p> : <label className="stack-label image-hidden-detail-text">{contentLabel}
      <textarea className="text-input" value={item.text} readOnly spellCheck={false} rows={7} />
    </label>}
  </>;
}

export function ImageHiddenDirectory({ image, source, onDownload, t, english }: {
  image: ImageInfo; source: SourceFile | null; onDownload: DownloadPayload; t: Translation; english: boolean;
}) {
  const [kind, setKind] = React.useState<"all" | HiddenEntry["kind"]>("all");
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [selection, setSelection] = React.useState<HiddenEntry | null>(null);
  const [open, setOpen] = React.useState(false);
  const listRef = React.useRef<HTMLUListElement>(null);
  const deferredQuery = React.useDeferredValue(query);
  const term = deferredQuery.trim();
  const tiffPage = image.hiddenScan?.pixelScope?.tiffPage;
  const items = React.useMemo<HiddenEntry[]>(() => {
    const badCrcOffsets = new Set(image.pngChunks.filter(chunk => !chunk.ok).map(chunk => chunk.offset));
    const page = tiffPage && tiffPageLabel(tiffPage, english);
    return [
      ...image.hiddenPayloads.map((payload, index) => ({
        kind: "file" as const, id: `file:${index}`, title: payload.label, text: payload.preview,
        source: [localizeAnalysisText(payload.source, english), payload.offsetBasis === "lsb-stream" && page].filter(Boolean).join(" · "), payload, index
      })),
      ...image.pngTextEntries.map(entry => ({
        kind: "png" as const, id: `png:${entry.offset}`, title: entry.keyword, text: entry.text,
        source: `PNG ${entry.chunk}`, crcMismatch: badCrcOffsets.has(entry.offset), entry
      })),
      ...image.lsbCandidates.map((candidate, index) => ({
        kind: "lsb" as const, id: `lsb:${index}`, title: candidate.mode, text: candidate.text, source: page || t.lsbCandidates, index
      }))
    ];
  }, [image.hiddenPayloads, image.pngTextEntries, image.pngChunks, image.lsbCandidates, english, t.lsbCandidates, tiffPage]);
  const matches = React.useMemo(() => {
    const address = term.normalize("NFKC");
    const offsetQuery = /^0x[0-9a-f]+$/i.test(address) ? Number(address) : null;
    const search = term ? new RegExp(term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "iu") : null;
    return items.filter(item => {
      if (kind !== "all" && item.kind !== kind) return false;
      if (!search) return true;
      if (offsetQuery !== null && (
        (item.kind === "file" && item.payload.offset === offsetQuery) || (item.kind === "png" && item.entry.offset === offsetQuery)
      )) return true;
      return search.test(item.title) || search.test(item.source) || search.test(item.text) || (item.kind === "png" && (
        search.test(item.entry.languageTag ?? "") || search.test(item.entry.translatedKeyword ?? "") ||
        Boolean(item.entry.decodeError && search.test(pngTextDecodeMessage(item.entry.decodeError, english)))
      ));
    });
  }, [english, items, kind, term]);
  const count = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const current = Math.min(page, count - 1);
  const first = current * PAGE_SIZE;
  const visible = matches.slice(first, first + PAGE_SIZE);
  const changePage = (next: number) => {
    setPage(next);
    if (listRef.current) listRef.current.scrollTop = 0;
  };

  if (!items.length) return null;
  const typeLabel = english ? "Result type" : "结果类型";
  return <section className="image-hidden-directory" aria-label={english ? "Hidden data results" : "隐藏内容结果"}>
    <div className="image-hidden-filters">
      <label className="stack-label">{english ? "Find hidden data" : "查找隐藏内容"}
        <input className="text-input" type="search" autoComplete="off" value={query} maxLength={2048}
          placeholder={english ? "Keyword, content, source or 0x offset" : "关键词、内容、来源或 0x 偏移"}
          onChange={event => { setQuery(event.currentTarget.value); changePage(0); }} />
      </label>
      <div className="stack-label">{typeLabel}
        <ASelect aria-label={typeLabel} value={kind} popupMatchSelectWidth onChange={(value: typeof kind) => { setKind(value); changePage(0); }}
          options={[
            { value: "all", label: `${t.all} (${items.length})` },
            { value: "file", label: `${t.extractedPayloads} (${image.hiddenPayloads.length})` },
            { value: "png", label: `${t.pngTextMetadata} (${image.pngTextEntries.length})` },
            { value: "lsb", label: `${t.lsbCandidates} (${image.lsbCandidates.length})` },
          ]} />
      </div>
    </div>
    <div className="image-hidden-navigation">
      <span className="tool-storage-note" role="status" aria-atomic="true">
        {matches.length ? `${first + 1}–${first + visible.length} / ${matches.length.toLocaleString()}` : "0"}
        {matches.length !== items.length && ` · ${items.length.toLocaleString()} ${english ? "total" : "条结果"}`}
      </span>
      <ImageResultPages t={t} page={current} count={count} scope={matches} onChange={changePage} />
    </div>
    {visible.length ? <ul ref={listRef} className="image-hidden-results" aria-busy={query !== deferredQuery}>
      {visible.map(item => {
        const offset = entryOffset(item, t);
        const name = [item.title, item.source, offset].filter(Boolean).join(" · ");
        const error = item.kind === "png" && item.entry.decodeError;
        return <li key={item.id} className="image-hidden-result" data-kind={item.kind}>
          <div className="image-hidden-result-content">
            <button type="button" className="image-hidden-result-title" aria-haspopup="dialog" aria-label={name}
              onClick={() => { setSelection(item); setOpen(true); }}>{item.title}</button>
            <div className="image-hidden-origin">
              <span>{item.source}</span>
              {offset && <code>{offset}</code>}
              {item.kind === "file" && <span>{formatBytes(item.payload.size)}</span>}
              {item.kind === "png" && item.crcMismatch && <strong className="analysis-text-danger">{english ? "CRC mismatch" : "CRC 校验失败"}</strong>}
            </div>
            <div className={`image-hidden-result-preview${error ? " analysis-text-warn" : ""}`}>{entryPreview(item, english)}</div>
          </div>
          {item.kind === "file"
            ? <AButton className="image-hidden-result-action" variant="outlined" aria-label={`${t.download} · ${name}`}
              onClick={() => onDownload(item.payload, item.index)}>{t.download}</AButton>
            : <AButton className="image-hidden-result-action" variant="text" disabled={Boolean(error) || !item.text}
              aria-label={`${t.copy} · ${name}`} onClick={() => void copyText(item.text)}>{t.copy}</AButton>}
        </li>;
      })}
    </ul> : <div className="empty-state">{english ? "No matching hidden data." : "没有匹配的隐藏内容。"}</div>}
    <Modal open={open} onCancel={() => setOpen(false)} centered destroyOnHidden width={600} footer={null}
      className="image-hidden-modal" title={selection?.title}>
      {selection && <HiddenEntryDetails key={selection.id} item={selection} image={image} source={source}
        onDownload={onDownload} t={t} english={english} />}
    </Modal>
  </section>;
}
