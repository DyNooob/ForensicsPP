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
import { pngChunkSeverity } from "../../features/png/parser";
import { pngTextDecodeMessage } from "../../features/png/presentation";
import type { Translation } from "../../i18n";
import type { PngChunkInfo, PngTextEntry } from "../../models";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton, ASelect, InfoTable, ResponsiveDataTable } from "../ui";
import { ImageByteRange, ImageResultPages } from "./ImageByteRange";

const CHUNKS_PER_PAGE = 32;
const hexOffset = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const containsOffset = (chunk: PngChunkInfo, offset: number) => offset >= chunk.offset && offset < chunk.endOffset;

type ChunkEntry = { chunk: PngChunkInfo; number: number };
type SelectedChunk = ChunkEntry & { targetOffset: number | null };
type ChunkFilter = "all" | "crc" | "findings";

function chunkFlags(chunk: PngChunkInfo, english: boolean) {
  return [
    chunk.ancillary ? (english ? "Ancillary" : "辅助块") : (english ? "Critical" : "关键块"),
    chunk.privateUse ? (english ? "Private" : "私有") : (english ? "Public" : "公开"),
    chunk.safeToCopy ? (english ? "Safe to copy" : "可安全复制") : (english ? "Unsafe to copy" : "不可随意复制"),
  ].join(" · ");
}

export function PngChunkInspector({ selection, file, bytes, text, english, t }: {
  selection: SelectedChunk; file: File; bytes: Uint8Array; text?: PngTextEntry; english: boolean; t: Translation;
}) {
  const { chunk, targetOffset } = selection;
  const save = () => {
    const name = file.name.replace(/\.[^.]+$/, "");
    const type = /^[A-Za-z]{4}$/.test(chunk.type) ? chunk.type : "chunk";
    downloadBlob(`${name}-${selection.number}-${type}-${hexOffset(chunk.offset)}.bin`,
      file.slice(chunk.offset, chunk.endOffset, "application/octet-stream"));
  };
  return <>
    <InfoTable rows={[
      [english ? "File range" : "文件字节范围", `${hexOffset(chunk.offset)}–${hexOffset(chunk.endOffset - 1)}`],
      [english ? "Payload offset" : "载荷偏移", hexOffset(chunk.dataOffset)],
      [english ? "Payload length" : "载荷长度", `${chunk.length.toLocaleString()} B`],
      [english ? "Stored CRC" : "保存的 CRC", chunk.crc],
      [english ? "Computed CRC" : "计算的 CRC", chunk.computed],
      [english ? "Flags" : "属性", chunkFlags(chunk, english)],
    ]} />
    {chunk.risk.length > 0 && <ul className={`png-chunk-findings ${pngChunkSeverity(chunk) === "danger" ? "analysis-text-danger" : ""}`}>
      {chunk.risk.map(risk => <li key={risk}>{localizeAnalysisText(risk, english)}</li>)}
    </ul>}
    <ImageByteRange bytes={bytes} offset={chunk.offset} endOffset={chunk.endOffset} targetOffset={targetOffset}
      label={english ? "Original chunk bytes" : "块的原始字节"} english={english} t={t}
      actions={<AButton variant="outlined" onClick={save}>{english ? "Save full chunk" : "保存完整块"}</AButton>} />
    {text && <details className="png-format-findings">
      <summary>{text.decodeError ? (english ? "Text decoding issue" : "文本解码问题") : (english ? "Decoded text" : "解码文本")} · {text.keyword}</summary>
      {text.decodeError ? <p className="analysis-text-warn">{pngTextDecodeMessage(text.decodeError, english)}</p> : <pre>{text.text}</pre>}
    </details>}
  </>;
}

export function PngChunkDirectory({ chunks, text, source, english, t }: {
  chunks: PngChunkInfo[]; text: PngTextEntry[]; source: { file: File; bytes: Uint8Array }; english: boolean; t: Translation;
}) {
  const [query, setQuery] = React.useState("");
  const [filter, setFilter] = React.useState<ChunkFilter>("all");
  const [page, setPage] = React.useState(0);
  const [selection, setSelection] = React.useState<SelectedChunk | null>(null);
  const [inspectorOpen, setInspectorOpen] = React.useState(false);
  const table = React.useRef<HTMLDivElement>(null);
  const normalized = query.normalize("NFKC").trim().toLowerCase();
  const targetOffset = /^0x[0-9a-f]+$/.test(normalized) ? Number(normalized) : null;
  const targetNumber = /^#?\d+$/.test(normalized) ? Number(normalized.replace(/^#/, "")) : null;
  const matches = React.useMemo(() => chunks.flatMap((chunk, index): ChunkEntry[] => {
    if ((filter === "crc" && chunk.ok) || (filter === "findings" && !chunk.risk.length)) return [];
    const number = index + 1;
    const match = targetOffset !== null ? containsOffset(chunk, targetOffset)
      : targetNumber !== null ? targetNumber === number
      : chunk.type.toLowerCase().includes(normalized);
    return match ? [{ chunk, number }] : [];
  }), [chunks, filter, normalized, targetNumber, targetOffset]);
  const pages = Math.max(1, Math.ceil(matches.length / CHUNKS_PER_PAGE));
  const currentPage = Math.min(page, pages - 1);
  const first = currentPage * CHUNKS_PER_PAGE;
  const rows = matches.slice(first, first + CHUNKS_PER_PAGE);
  const goToPage = (next: number) => {
    setPage(next);
    if (table.current) table.current.scrollTop = 0;
  };
  const close = () => setInspectorOpen(false);
  const statusLabel = english ? "Chunk status" : "块状态";
  return <section className="png-chunk-directory" aria-label={english ? "PNG chunk directory" : "PNG 块目录"}>
    <div className="png-chunk-filters">
      <label className="stack-label">{english ? "Find a PNG chunk" : "查找 PNG 块"}
        <input className="text-input" type="search" autoComplete="off" value={query}
          placeholder={english ? "Type, #42 or 0x100" : "类型、#42 或 0x100"}
          onChange={event => { setQuery(event.currentTarget.value); goToPage(0); }} />
      </label>
      <div className="stack-label">{statusLabel}
        <ASelect aria-label={statusLabel} value={filter} popupMatchSelectWidth onChange={(value: ChunkFilter) => { setFilter(value); goToPage(0); }}
          options={[
            { value: "all", label: t.all },
            { value: "crc", label: english ? "CRC mismatch" : "CRC 校验失败" },
            { value: "findings", label: english ? "Has findings" : "有检查项" },
          ]} />
      </div>
    </div>
    <div className="png-chunk-navigation">
      <span className="tool-storage-note" role="status" aria-atomic="true">
        {matches.length ? `${first + 1}–${first + rows.length} / ${matches.length.toLocaleString()}` : "0"}
        {matches.length !== chunks.length && (english ? ` · ${chunks.length.toLocaleString()} parsed` : ` · 共解析 ${chunks.length.toLocaleString()} 块`)}
      </span>
      <ImageResultPages t={t} page={currentPage} count={pages} scope={`${filter}:${normalized}`} onChange={goToPage} />
    </div>
    {rows.length ? <ResponsiveDataTable scrollClassName="image-chunk-scroll" scrollRef={table}
      label={english ? "PNG chunks" : "PNG 块"} pagination={{ first, total: matches.length }}
      headings={["#", english ? "Chunk" : "类型", english ? "File offset" : "文件偏移", english ? "Payload length" : "载荷长度", "CRC", english ? "Flags" : "属性"]}
      rows={rows.map(({ chunk, number }) => ({
        key: chunk.offset,
        severity: chunk.risk.length ? pngChunkSeverity(chunk) : undefined,
        cells: [number, <code>{chunk.type}</code>, <AButton variant="text" className="png-chunk-offset"
          aria-label={english ? `Inspect ${chunk.type} #${number} at ${hexOffset(chunk.offset)}` : `查看 ${chunk.type} #${number} 在 ${hexOffset(chunk.offset)} 的字节`}
          onClick={() => { setSelection({ chunk, number, targetOffset }); setInspectorOpen(true); }}>
          <code>{hexOffset(chunk.offset)}</code>
        </AButton>, formatBytes(chunk.length), chunk.ok ? (english ? "Passed" : "通过")
          : <strong className="analysis-text-danger">{english ? "Mismatch" : "校验失败"}</strong>, chunkFlags(chunk, english)],
      }))} /> : <div className="empty-state">{english ? "No matching PNG chunks." : "没有匹配的 PNG 块。"}</div>}
    <Modal open={inspectorOpen} onCancel={close} centered destroyOnHidden width={580} footer={null}
      className="png-chunk-modal" title={selection && `${selection.chunk.type} #${selection.number} · ${hexOffset(selection.chunk.offset)}`}>
      {selection && <PngChunkInspector key={`${selection.number}-${selection.targetOffset}`} selection={selection}
        file={source.file} bytes={source.bytes} text={text.find(entry => entry.offset === selection.chunk.offset)} english={english} t={t} />}
    </Modal>
  </section>;
}
