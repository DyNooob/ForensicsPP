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
import { ANIMATION_PREVIEW_PIXELS } from "../../features/image/animationPreview";
import { buildWebpFramePatch } from "../../features/image/webp";
import type { Translation } from "../../i18n";
import type { WebpChunk, WebpFrame, WebpStructure } from "../../models";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable } from "../ui";
import { AnimationFramePreview } from "./AnimationFramePreview";
import { ImageByteRange, ImageResultPages } from "./ImageByteRange";

const PAGE_SIZE = 32;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const ms = (value: number) => `${value.toLocaleString()} ms`;
const rectangle = (frame: WebpFrame) => `${frame.width} × ${frame.height} @ (${frame.left}, ${frame.top})`;
type Source = { file: File; bytes: Uint8Array };
type View = "frames" | "chunks";
type Controls = { query: string; filter: string; page: number };
type Entry = { number: number; chunk: WebpChunk; frame?: WebpFrame };

function FramePreview({ webp, frame, file, profile, stem, english }: {
  webp: WebpStructure; frame: WebpFrame; file: File; profile?: WebpChunk; stem: string; english: boolean;
}) {
  const buildPatch = React.useCallback(() => buildWebpFramePatch(file, frame, profile), [file, frame, profile]);
  const canCompose = webp.logicalEnd > 0 && !webp.invalidFrameCount && webp.canvasWidth > 0 && webp.canvasHeight > 0
    && webp.canvasWidth * webp.canvasHeight <= ANIMATION_PREVIEW_PIXELS;
  return <AnimationFramePreview file={file} endOffset={webp.logicalEnd} type="image/webp"
    index={frame.index} canCompose={canCompose} buildPatch={buildPatch} filename={`${stem}-frame-${frame.index + 1}`} english={english} />;
}

export function WebpDirectory({ webp, source, t, english }: {
  webp: WebpStructure; source: Source; t: Translation; english: boolean;
}) {
  const [view, setView] = React.useState<View>(webp.frames.length ? "frames" : "chunks");
  const [controls, setControls] = React.useState<Record<View, Controls>>({
    frames: { query: "", filter: "", page: 0 },
    chunks: { query: "", filter: "", page: 0 },
  });
  const [selected, setSelected] = React.useState<number | null>(null);
  const [open, setOpen] = React.useState(false);
  const scroll = React.useRef<HTMLDivElement>(null);
  const chunkView = view === "chunks";
  const { query, filter, page } = controls[view];
  const { entries, kinds, profile } = React.useMemo(() => {
    const framesByOffset = new Map(webp.frames.map(frame => [frame.offset, frame]));
    const chunks = webp.chunks.map((chunk, index): Entry => ({ number: index + 1, chunk, frame: framesByOffset.get(chunk.offset) }));
    const frames = webp.frames.map((frame): Entry => ({
      number: frame.index + 1,
      chunk: { fourcc: "ANMF", offset: frame.offset, size: frame.endOffset - frame.offset - 8,
        dataOffset: frame.offset + 8, dataEnd: frame.endOffset, endOffset: frame.endOffset },
      frame
    }));
    return { entries: { chunks, frames }, kinds: [...new Set(webp.chunks.map(chunk => chunk.fourcc))].sort(),
      profile: webp.chunks.find(chunk => chunk.fourcc === "ICCP" && chunk.size > 0) };
  }, [webp.chunks, webp.frames]);
  const scope = React.useMemo(() => entries[view].filter(({ chunk, frame }) => {
    if (!filter) return true;
    if (view === "chunks") return chunk.fourcc === filter;
    if (!frame) return false;
    if (filter === "alpha") return frame.hasAlpha;
    if (filter === "zero") return frame.durationMs === 0;
    return frame.disposeToBackground;
  }), [entries, view, filter]);
  const normalized = query.normalize("NFKC").trim().toUpperCase();
  const offset = /^0X[0-9A-F]+$/.test(normalized) ? Number(normalized) : null;
  const ordinal = /^#?\d+$/.test(normalized) ? Number(normalized.replace(/^#/, "")) : null;
  const matches = React.useMemo(() => {
    if (!normalized) return scope;
    return scope.filter(({ number, chunk }) => offset !== null ? offset >= chunk.offset && offset < chunk.endOffset
      : ordinal !== null ? number === ordinal : chunk.fourcc.toUpperCase().includes(normalized));
  }, [scope, normalized, offset, ordinal]);
  const pageCount = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const first = current * PAGE_SIZE;
  const visible = matches.slice(first, first + PAGE_SIZE);
  const position = selected === null ? -1 : scope.findIndex(entry => entry.chunk.offset === selected);
  const entry = position < 0 ? undefined : scope[position];
  const parsed = chunkView ? webp.chunkCount : webp.frameCount;
  const stem = source.file.name.replace(/\.[^.]+$/, "");
  const update = (next: Partial<Controls>) => {
    setControls(old => ({ ...old, [view]: { ...old[view], ...next } }));
    if (scroll.current) scroll.current.scrollTop = 0;
  };
  const switchView = (next: View) => {
    setView(next);
    if (scroll.current) scroll.current.scrollTop = 0;
  };
  const step = (movement: number) => {
    const next = scope[position + movement];
    if (next) setSelected(next.chunk.offset);
  };
  const invalidLabel = english ? "Frame header or image data invalid" : "帧头或图像数据无效";
  const typeName = chunkView ? (english ? "Chunk" : "数据块") : (english ? "Frame" : "帧");
  return <section className="webp-directory" aria-label={english ? "WebP directory" : "WebP 目录"}>
    <ASegmentedGroup className="webp-directory-tabs" value={view} selects="single" aria-label={english ? "WebP directory view" : "WebP 目录视图"}>
      {webp.frames.length > 0 && <ASegmentedButton value="frames" onClick={() => switchView("frames")}>{english ? "Frames" : "帧"} ({webp.frameCount.toLocaleString()})</ASegmentedButton>}
      <ASegmentedButton value="chunks" onClick={() => switchView("chunks")}>{english ? "RIFF chunks" : "RIFF 数据块"} ({webp.chunkCount.toLocaleString()})</ASegmentedButton>
    </ASegmentedGroup>
    {parsed > entries[view].length && <p className="analysis-text-warn">{english
      ? `The directory indexes the first ${entries[view].length.toLocaleString()} of ${parsed.toLocaleString()} parsed entries.`
      : `共解析 ${parsed.toLocaleString()} 条，目录提供前 ${entries[view].length.toLocaleString()} 条。`}</p>}
    <div className="webp-directory-filters">
      <label className="stack-label">{chunkView ? (english ? "Find a chunk" : "查找数据块") : (english ? "Find a frame" : "查找帧")}
        <input type="search" className="text-input" value={query} maxLength={48} autoComplete="off"
          placeholder={chunkView ? "ANMF, #42, 0x100" : "#42, 0x100"}
          onChange={event => update({ query: event.currentTarget.value, page: 0 })} />
      </label>
      <div className="stack-label">{chunkView ? (english ? "Chunk type" : "块类型") : (english ? "Frame properties" : "帧属性")}
        <ASelect aria-label={chunkView ? (english ? "Chunk type" : "块类型") : (english ? "Frame properties" : "帧属性")}
          value={filter} popupMatchSelectWidth onChange={(value: string) => update({ filter: value, page: 0 })}
          options={[{ value: "", label: t.all }, ...(chunkView ? kinds.map(kind => ({ value: kind, label: kind })) : [
            { value: "alpha", label: english ? "Alpha channel" : "含透明通道" },
            { value: "zero", label: english ? "Zero duration" : "零时长" },
            { value: "dispose", label: english ? "Restore background" : "恢复背景" },
          ])]} />
      </div>
    </div>
    <div className="webp-directory-navigation">
      <span className="tool-storage-note" role="status">{visible.length ? `${first + 1}–${first + visible.length} / ${matches.length.toLocaleString()}` : "0"}</span>
      <ImageResultPages t={t} page={current} count={pageCount} scope={matches} onChange={next => update({ page: next })} />
    </div>
    {visible.length ? <ResponsiveDataTable scrollClassName="image-chunk-scroll webp-directory-scroll" scrollRef={scroll}
      label={chunkView ? (english ? "WebP RIFF chunks" : "WebP RIFF 数据块") : (english ? "WebP animation frames" : "WebP 动画帧")}
      headings={["#", chunkView ? "FourCC" : (english ? "Frame rectangle" : "帧区域"), english ? "File offset" : "文件偏移",
        chunkView ? (english ? "Payload" : "载荷") : (english ? "Duration" : "时长"), english ? "Details" : "详情"]}
      pagination={{ first, total: matches.length }} rows={visible.map(({ number, chunk, frame }) => {
        const invalid = chunk.fourcc === "ANMF" && !frame;
        const description = chunkView
          ? invalid ? invalidLabel : frame ? `#${frame.index + 1} · ${ms(frame.durationMs)}` : "–"
          : frame?.hasAlpha ? (english ? "Alpha" : "透明") : (english ? "Opaque" : "不透明");
        return { key: chunk.offset, severity: invalid ? "warn" : undefined, cells: [number,
          chunkView ? chunk.fourcc : frame && rectangle(frame),
          <AButton variant="text" className="webp-directory-offset"
            aria-label={english ? `Inspect ${typeName.toLowerCase()} #${number} at ${hex(chunk.offset)}` : `查看${typeName} #${number}，偏移 ${hex(chunk.offset)}`}
            onClick={() => { setSelected(chunk.offset); setOpen(true); }}><code>{hex(chunk.offset)}</code></AButton>,
          chunkView ? formatBytes(chunk.size) : frame && ms(frame.durationMs),
          description
        ] };
      })} /> : <div className="empty-state">{english ? "No matching entries." : "没有匹配的条目。"}</div>}
    <Modal open={open && Boolean(entry)} onCancel={() => setOpen(false)} centered destroyOnHidden width={640} footer={null}
      className="webp-directory-modal" title={entry && `${typeName} #${entry.number} · ${hex(entry.chunk.offset)}`}>
      {entry && <>
        <div className="button-row compact-buttons webp-inspector-navigation">
          <AButton variant="outlined" aria-disabled={position <= 0} onClick={() => step(-1)}>
            {chunkView ? (english ? "Previous chunk" : "上一块") : (english ? "Previous frame" : "上一帧")}
          </AButton>
          <AButton variant="outlined" aria-disabled={position >= scope.length - 1} onClick={() => step(1)}>
            {chunkView ? (english ? "Next chunk" : "下一块") : (english ? "Next frame" : "下一帧")}
          </AButton>
        </div>
        {entry.frame && <FramePreview webp={webp} frame={entry.frame} file={source.file} profile={profile} stem={stem} english={english} />}
        {!entry.frame && entry.chunk.fourcc === "ANMF" && <p className="analysis-text-warn">{invalidLabel}</p>}
        <EntryDetails key={entry.chunk.offset} entry={entry} source={source} targetOffset={offset} stem={stem} english={english} t={t} />
      </>}
    </Modal>
  </section>;
}

function EntryDetails({ entry, source, targetOffset, stem, english, t }: {
  entry: Entry; source: Source; targetOffset: number | null; stem: string; english: boolean; t: Translation;
}) {
  const { chunk, frame } = entry;
  const save = (start: number, end: number, suffix: string) => downloadBlob(`${stem}-${suffix}-${hex(start)}.bin`,
    source.file.slice(start, end, "application/octet-stream"));
  const range = (start: number, end: number) => `${hex(start)}–${hex(end - 1)}`;
  const facts: [string, string][] = [
    ["FourCC", chunk.fourcc],
    [english ? "Original file range" : "原始文件范围", range(chunk.offset, chunk.endOffset)],
    [english ? "Payload bytes" : "载荷字节数", chunk.size.toLocaleString()],
    [english ? "Pad byte" : "对齐填充", chunk.endOffset === chunk.dataEnd ? "–" : hex(chunk.dataEnd)],
  ];
  if (frame) facts.push(
    [english ? "Frame" : "帧", `#${frame.index + 1} · ${rectangle(frame)}`],
    [english ? "Declared start" : "声明起始时间", frame.startTimeMs === null ? "–" : ms(frame.startTimeMs)],
    [english ? "Declared duration" : "声明时长", ms(frame.durationMs)],
    [english ? "Compositing" : "合成方式", frame.blend ? (english ? "Alpha blend" : "透明度混合") : (english ? "Replace rectangle" : "覆盖区域")],
    [english ? "After display" : "显示后", frame.disposeToBackground ? (english ? "Restore background" : "恢复背景") : (english ? "Keep" : "保留")],
    [frame.bitstream.fourcc, range(frame.bitstream.offset, frame.bitstream.endOffset)],
  );
  if (frame?.alpha) facts.push(["ALPH", range(frame.alpha.offset, frame.alpha.endOffset)]);
  return <>
    <InfoTable rows={facts} />
    <ImageByteRange bytes={source.bytes} offset={chunk.offset} endOffset={chunk.endOffset} targetOffset={targetOffset}
      label={english ? "Original RIFF chunk bytes" : "RIFF 数据块原始字节"} english={english} t={t}
      actions={<>
        <AButton variant="outlined" onClick={() => save(chunk.offset, chunk.endOffset, chunk.fourcc.trim())}>
          {english ? "Save original chunk" : "保存原始数据块"}
        </AButton>
        {chunk.size > 0 && <AButton variant="text" onClick={() => save(chunk.dataOffset, chunk.dataEnd, chunk.fourcc.trim() + "-payload")}>
          {english ? "Save payload" : "保存载荷"}
        </AButton>}
      </>} />
  </>;
}
