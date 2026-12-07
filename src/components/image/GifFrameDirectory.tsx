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
import { buildGifFramePatch } from "../../features/image/gifFramePreview";
import type { Translation } from "../../i18n";
import type { GifFrame, GifStructure } from "../../models";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton, ASelect, InfoTable, ResponsiveDataTable } from "../ui";
import { ImageResultPages } from "./ImageByteRange";
import { AnimationFramePreview } from "./AnimationFramePreview";

const PAGE_SIZE = 32;
const address = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const milliseconds = (value: number) => `${(value * 10).toLocaleString()} ms`;
const rectangle = (frame: GifFrame) => `${frame.width} × ${frame.height} @ (${frame.left}, ${frame.top})`;
type GifSource = { file: File; bytes: Uint8Array };
type FrameFilter = "all" | "transparent" | "local" | "zero";

function disposalName(method: string, english: boolean) {
  const names: Record<string, [string, string]> = {
    "n/a": ["未提供", "Absent"], unspecified: ["未指定", "Unspecified"],
    "leave-in-place": ["保留画面", "Keep image"],
    "restore-background": ["恢复为背景", "Restore background"],
    "restore-previous": ["恢复上一画面", "Restore previous"],
  };
  return names[method]?.[english ? 1 : 0] ?? (english ? `Reserved (${method})` : `保留值（${method}）`);
}

function GifFramePreview({ source, gif, frame, fileStem, english }: {
  source: GifSource; gif: GifStructure; frame: GifFrame; fileStem: string; english: boolean;
}) {
  const buildPatch = React.useCallback(() => buildGifFramePatch(source.file, source.bytes, frame), [source, frame]);
  const canCompose = gif.screenWidth > 0 && gif.screenHeight > 0 && gif.screenWidth * gif.screenHeight <= ANIMATION_PREVIEW_PIXELS;
  return <AnimationFramePreview file={source.file} endOffset={gif.logicalEnd >= 0 ? gif.logicalEnd : source.file.size}
    type="image/gif" index={frame.index} canCompose={canCompose} buildPatch={buildPatch}
    filename={`${fileStem}-frame-${frame.index + 1}`} english={english} />;
}

export function GifFrameDirectory({ gif, source, english, t }: {
  gif: GifStructure; source: GifSource; english: boolean; t: Translation;
}) {
  const [query, setQuery] = React.useState("");
  const [filter, setFilter] = React.useState<FrameFilter>("all");
  const [page, setPage] = React.useState(0);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [open, setOpen] = React.useState(false);
  const table = React.useRef<HTMLDivElement>(null);
  const normalized = query.normalize("NFKC").trim();
  const scope = React.useMemo(() => {
    if (filter === "all") return gif.frames;
    return gif.frames.filter(frame => filter === "transparent" ? frame.transparentFlag
      : filter === "local" ? frame.localColorTable : frame.controlOffset !== null && frame.delayCentiseconds === 0);
  }, [gif.frames, filter]);
  const matches = React.useMemo(() => {
    if (!normalized) return scope;
    const number = /^#?\d+$/.test(normalized) ? Number(normalized.replace(/^#/, "")) : null;
    const offset = /^0x[\da-f]+$/i.test(normalized) ? Number(normalized) : null;
    return scope.filter(frame => {
      if (number !== null) return frame.index + 1 === number;
      if (offset !== null) return (offset >= frame.offset && offset < frame.endOffset) ||
        (frame.controlOffset !== null && offset >= frame.controlOffset && offset < frame.controlOffset + 8);
      return false;
    });
  }, [scope, normalized]);
  const pageCount = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const first = current * PAGE_SIZE;
  const visible = matches.slice(first, first + PAGE_SIZE);
  const position = selected === null ? -1 : scope.findIndex(frame => frame.index === selected);
  const frame = position < 0 ? undefined : scope[position];
  const controlOffset = frame?.controlOffset ?? null;
  const stem = source.file.name.replace(/\.[^.]+$/, "");
  const go = (next: number) => {
    setPage(next);
    if (table.current) table.current.scrollTop = 0;
  };
  const save = (start: number, end: number, suffix: string) => {
    if (frame) downloadBlob(`${stem}-frame-${frame.index + 1}-${suffix}-${address(start)}.bin`,
      source.file.slice(start, end, "application/octet-stream"));
  };
  const yes = english ? "Yes" : "是";
  const no = english ? "No" : "否";
  return <section className="gif-frame-directory" aria-label={english ? "GIF frame directory" : "GIF 帧目录"}>
    {gif.frames.length < gif.frameCount && <p className="analysis-text-warn">{english
      ? `The directory indexes the first ${gif.frames.length.toLocaleString()} of ${gif.frameCount.toLocaleString()} frames.`
      : `共解析 ${gif.frameCount.toLocaleString()} 帧，目录提供前 ${gif.frames.length.toLocaleString()} 帧的详情。`}</p>}
    <div className="gif-frame-filters">
      <label className="stack-label">{english ? "Find a frame" : "查找帧"}
        <input className="text-input" type="search" autoComplete="off" maxLength={24} value={query}
          placeholder={english ? "Frame #42 or file offset 0x100" : "帧号 #42 或文件偏移 0x100"}
          onChange={event => { setQuery(event.currentTarget.value); go(0); }} />
      </label>
      <div className="stack-label">{english ? "Frame properties" : "帧属性"}
        <ASelect aria-label={english ? "Frame properties" : "帧属性"} value={filter} popupMatchSelectWidth
          onChange={(value: FrameFilter) => { setFilter(value); go(0); }} options={[
            { value: "all", label: t.all },
            { value: "transparent", label: english ? "Uses transparency" : "启用透明色" },
            { value: "local", label: english ? "Has local color table" : "有局部色表" },
            { value: "zero", label: english ? "Declares zero delay" : "声明零延迟" },
          ]} />
      </div>
    </div>
    <div className="gif-frame-navigation">
      <span className="tool-storage-note" role="status">
        {visible.length ? `${first + 1}–${first + visible.length} / ${matches.length.toLocaleString()}` : "0"}
        {matches.length !== gif.frameCount && (english ? ` · ${gif.frameCount.toLocaleString()} parsed` : ` · 共解析 ${gif.frameCount.toLocaleString()} 帧`)}
      </span>
      <ImageResultPages t={t} page={current} count={pageCount} scope={matches} onChange={go} />
    </div>
    {visible.length ? <ResponsiveDataTable scrollClassName="image-chunk-scroll gif-frame-scroll" scrollRef={table}
      label={english ? "GIF frames" : "GIF 帧"} pagination={{ first, total: matches.length }}
      headings={["#", english ? "File offset" : "文件偏移", english ? "Frame rectangle" : "更新区域", english ? "Delay" : "延迟", english ? "Disposal" : "帧处置", english ? "Transparency" : "透明色"]}
      rows={visible.map(item => ({ key: item.index, cells: [item.index + 1,
        <AButton variant="text" className="gif-frame-offset" onClick={() => { setSelected(item.index); setOpen(true); }}
          aria-label={english ? `Inspect frame ${item.index + 1} at ${address(item.offset)}` : `查看第 ${item.index + 1} 帧，偏移 ${address(item.offset)}`}>
          <code>{address(item.offset)}</code>
        </AButton>, rectangle(item), item.controlOffset !== null ? milliseconds(item.delayCentiseconds) : "–",
        disposalName(item.disposalMethod, english), item.transparentFlag ? `${yes} (${item.transparentColorIndex})` : no,
      ] }))} /> : <div className="empty-state">{english ? "No matching indexed frames." : "已索引帧中没有匹配项。"}</div>}
    <Modal open={open && Boolean(frame)} onCancel={() => setOpen(false)} centered destroyOnHidden width={640} footer={null}
      className="gif-frame-modal" title={frame && `${english ? "Frame" : "帧"} #${frame.index + 1} · ${address(frame.offset)}`}>
      {frame && <>
        <div className="button-row compact-buttons gif-frame-inspector-navigation">
          <AButton variant="outlined" disabled={position <= 0} onClick={() => setSelected(scope[position - 1].index)}>{english ? "Previous frame" : "上一帧"}</AButton>
          <AButton variant="outlined" disabled={position >= scope.length - 1} onClick={() => setSelected(scope[position + 1].index)}>{english ? "Next frame" : "下一帧"}</AButton>
        </div>
        <GifFramePreview source={source} gif={gif} frame={frame} fileStem={stem} english={english} />
        <div className="button-row compact-buttons gif-frame-source-actions">
          <AButton variant="outlined" onClick={() => save(frame.offset, frame.endOffset, "image-block")}>{english ? "Save original image block" : "保存原始图像块"}</AButton>
          {controlOffset !== null && <AButton variant="text" onClick={() => save(controlOffset, controlOffset + 8, "control-block")}>
            {english ? "Save graphic control block" : "保存图形控制块"}
          </AButton>}
        </div>
        <InfoTable rows={[
          [english ? "Frame rectangle" : "更新区域", rectangle(frame)],
          [english ? "Declared start" : "声明起始时间", milliseconds(frame.startCentiseconds)],
          [english ? "Declared delay" : "声明延迟", frame.controlOffset === null ? "–" : milliseconds(frame.delayCentiseconds)],
          [english ? "Disposal" : "帧处置", disposalName(frame.disposalMethod, english)],
          [english ? "Transparency" : "透明色", frame.transparentFlag ? `${yes} (${frame.transparentColorIndex})` : no],
          [english ? "Local color table" : "局部色表", frame.localColorTable ? yes : no],
          [english ? "Image block range" : "图像块范围", `${address(frame.offset)}–${address(frame.endOffset - 1)} · ${formatBytes(frame.endOffset - frame.offset)}`],
          [english ? "LZW start" : "LZW 起始偏移", address(frame.dataOffset)],
          [english ? "Graphic control offset" : "图形控制偏移", frame.controlOffset === null ? "–" : address(frame.controlOffset)],
        ]} />
      </>}
    </Modal>
  </section>;
}
