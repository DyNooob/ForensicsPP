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

import { useMemo } from "react";
import type { ImageTiffDirectoryRef, TiffDirectoryRecord } from "../../models";
import { AButton, ALinearProgress, ASelect } from "../ui";
import type { ImageViewState } from "./ImageViewer";
import { ImageViewer } from "./ImageViewer";
import type { TiffPageIssue, TiffPageRaster } from "./useTiffPageRaster";

const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const dimensions = ({ width, height, orientation }: NonNullable<TiffDirectoryRecord["raster"]>) =>
  orientation >= 5 && orientation <= 8 ? `${height} × ${width}` : `${width} × ${height}`;

export function tiffPageLabel({ page, offset }: ImageTiffDirectoryRef, english: boolean) {
  return `${english ? `TIFF page ${page}` : `TIFF 第 ${page} 页`} · ${hex(offset)}`;
}

export function tiffPreviewMessage(issue: TiffPageIssue, english: boolean) {
  switch (issue.issue) {
    case "limit": return english ? "Page exceeds the preview limit of 16,777,216 pixels or the raster size limit." : "此页超过 1677 万像素或光栅数据的预览上限。";
    case "compression": return english ? `TIFF compression ${issue.compression} has no local preview decoder.` : `本地预览暂不支持 TIFF 压缩方式 ${issue.compression}。`;
    case "corrupt": return english ? "The TIFF pixel data is incomplete or damaged." : "TIFF 像素数据不完整或已损坏。";
    default: return english ? "The TIFF page layout could not be decoded." : "此 TIFF 页的像素布局无法解码。";
  }
}

type TiffPagePickerProps = {
  pages: readonly TiffDirectoryRecord[]; index: number; onChange: (offset: number) => void; english: boolean; showDimensions?: boolean;
};

export function TiffPagePicker({ pages, index, onChange, english, showDimensions = true }: TiffPagePickerProps) {
  const options = useMemo(() => pages.map((record, i) => ({
    value: record.offset,
    label: [
      `${i + 1} / ${pages.length}`, `0x${record.offset.toString(16).toUpperCase()}`,
      showDimensions && record.raster ? dimensions(record.raster) : "",
    ].filter(Boolean).join(" · "),
  })), [pages, showDimensions]);
  if (pages.length < 2) return null;
  const label = english ? "Image page" : "图像页";
  return <div className="tiff-preview-pager">
    <AButton variant="outlined" aria-disabled={index === 0} className="tiff-preview-previous"
      onClick={() => index > 0 && onChange(pages[index - 1].offset)}>{english ? "Previous" : "上一页"}</AButton>
    <div className="stack-label">{label}
      <ASelect aria-label={label} value={pages[index]?.offset} options={options}
        showSearch optionFilterProp="label" popupMatchSelectWidth={220} onChange={onChange} />
    </div>
    <AButton variant="outlined" aria-disabled={index + 1 >= pages.length} className="tiff-preview-next"
      onClick={() => index + 1 < pages.length && onChange(pages[index + 1].offset)}>{english ? "Next" : "下一页"}</AButton>
  </div>;
}

export function TiffPreviewPane({ pages, index, file, onChange, onInspect, english, first, raster, views, onExpand }: Omit<TiffPagePickerProps, "showDimensions"> & {
  file: File;
  onInspect: (offset: number) => void;
  first: { src: string; decoded: boolean; filename: string | null; issue?: TiffPageIssue };
  raster?: TiffPageRaster;
  views: Map<string, ImageViewState>;
  onExpand: (src: string, label: string, filename: string | null, view: ImageViewState) => void;
}) {
  const page = pages[index];
  const activeOffset = page?.offset ?? null;
  const isFirst = index === 0;
  const src = isFirst ? (first.decoded ? first.src : null) : raster && "src" in raster ? raster.src : null;
  const issue = isFirst ? first.issue : raster && "issue" in raster ? raster : null;
  const loading = Boolean(page && !isFirst && !raster);
  const stem = file.name.replace(/\.[^.]+$/, "") || "image";
  const pageName = english ? `TIFF image ${index + 1}` : `TIFF 第 ${index + 1} 页`;
  const label = `${file.name} · ${pageName}`;
  const filename = isFirst && first.filename === file.name ? file.name : `${stem}-page-${index + 1}.png`;
  const viewKey = `tiff:${activeOffset}`;

  return <section className="tiff-preview-pane" aria-label={english ? "TIFF page preview" : "TIFF 分页预览"} aria-busy={loading}>
    {!!page && <div className="tiff-preview-controls">
      <TiffPagePicker pages={pages} index={index} onChange={onChange} english={english} />
      <div className="button-row compact-buttons tiff-preview-actions">
        <AButton variant="text" onClick={() => onInspect(page.offset)}>{english ? "Inspect directory" : "检查目录"} · {hex(page.offset)}</AButton>
        {src && filename.endsWith(".png") && <AButton variant="outlined" className="tiff-preview-download" href={src} download={filename}>
          {english ? "Save page PNG" : "保存本页 PNG"}
        </AButton>}
      </div>
    </div>}
    {loading && <><ALinearProgress /><p role="status" className="tool-storage-note">{english ? "Decoding TIFF page locally…" : "正在本地解码此页…"}</p></>}
    {!loading && !src && <p role="status" className="empty-state">{issue ? tiffPreviewMessage(issue, english)
      : (english ? "No TIFF pixels are available for this page." : "此页没有可预览的 TIFF 像素。")}</p>}
    {src && <ImageViewer key={viewKey} src={src} label={label} english={english}
      initialView={views.get(viewKey)} onViewChange={view => views.set(viewKey, view)}
      onExpand={view => onExpand(src, label, filename, view)} />}
  </section>;
}
