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
import { readJpegComment, renderJpegThumbnailPixels } from "../../features/image/jpeg";
import type { Translation } from "../../i18n";
import type { JpegMarker, JpegStructure, JpegThumbnail } from "../../models";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton, ASelect, InfoTable, ResponsiveDataTable } from "../ui";
import { ImageByteRange, ImageResultPages } from "./ImageByteRange";

const PAGE_SIZE = 32;
const MAX_PREVIEW_PIXELS = 16_777_216;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const containsOffset = (item: JpegMarker, offset: number) => offset >= item.offset && offset < item.endOffset;
type Source = { file: File; bytes: Uint8Array };
type IndexedMarker = { number: number; item: JpegMarker };
type MarkerFilter = "all" | "thumbnail" | "app" | "comment" | "scan";

function JpegThumbnailView({ thumbnail, source, filename, english }: {
  thumbnail: JpegThumbnail; source: Source; filename: string; english: boolean;
}) {
  const [preview, setPreview] = React.useState<{ url: string; blob: Blob } | null>();
  const { encoding, offset, endOffset, width, height } = thumbnail;
  React.useEffect(() => {
    let active = true;
    let url = "";
    const show = (blob: Blob | null) => {
      if (!active) return;
      if (blob) url = URL.createObjectURL(blob);
      setPreview(blob ? { url, blob } : null);
    };
    if (width * height > MAX_PREVIEW_PIXELS) show(null);
    else if (encoding === "jpeg") show(source.file.slice(offset, endOffset, "image/jpeg"));
    else {
      const pixels = renderJpegThumbnailPixels(source.bytes, thumbnail);
      const surface = document.createElement("canvas");
      surface.width = width;
      surface.height = height;
      const context = surface.getContext("2d");
      if (pixels && context) {
        context.putImageData(new ImageData(pixels, width, height), 0, 0);
        surface.toBlob(blob => { surface.width = 1; surface.height = 1; show(blob); }, "image/png");
      } else show(null);
    }
    return () => { active = false; if (url) URL.revokeObjectURL(url); };
  }, [thumbnail, source, encoding, offset, endOffset, width, height]);
  const title = english ? "Embedded thumbnail" : "嵌入缩略图";
  const saveRaw = () => {
    const extension = encoding === "jpeg" ? "jpg" : encoding === "rgb" ? "rgb" : "bin";
    downloadBlob(`${filename}-thumbnail-${hex(offset)}.${extension}`,
      source.file.slice(offset, endOffset, encoding === "jpeg" ? "image/jpeg" : "application/octet-stream"));
  };
  return <div className="jpeg-thumbnail-preview" data-encoding={encoding}>
    {preview ? <div className="jpeg-thumbnail-image"><img src={preview.url} alt={title} onError={() => setPreview(null)} /></div>
      : <p className="tool-storage-note" role="status">{preview === null
        ? (english ? "Thumbnail preview unavailable." : "无法预览该缩略图。")
        : (english ? "Loading thumbnail…" : "正在生成缩略图预览…")}</p>}
    <div className="jpeg-thumbnail-meta">
      <strong>{title}</strong> <span>{width} × {height}</span>
      <span>{encoding === "indexed" ? (english ? "RGB palette + indices" : "RGB 色表与索引") : encoding.toUpperCase()}</span>
      <code>{hex(offset)}–{hex(endOffset - 1)}</code>
    </div>
    <div className="button-row compact-buttons jpeg-thumbnail-actions">
      <AButton variant="outlined" onClick={saveRaw}>{english ? "Save original thumbnail bytes" : "保存原始缩略图数据"}</AButton>
      {preview && encoding !== "jpeg" && <AButton variant="text" onClick={() => downloadBlob(`${filename}-thumbnail-${hex(offset)}-preview.png`, preview.blob)}>
        {english ? "Save PNG preview" : "保存 PNG 预览"}
      </AButton>}
    </div>
  </div>;
}

export function JpegMarkerDirectory({ jpeg, source, english, t }: {
  jpeg: JpegStructure; source: Source; english: boolean; t: Translation;
}) {
  const [query, setQuery] = React.useState("");
  const [filter, setFilter] = React.useState<MarkerFilter>("all");
  const [page, setPage] = React.useState(0);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [open, setOpen] = React.useState(false);
  const table = React.useRef<HTMLDivElement>(null);
  const normalized = query.normalize("NFKC").trim().toUpperCase();
  const targetOffset = /^0X[0-9A-F]+$/.test(normalized) ? Number(normalized) : null;
  const scope = React.useMemo(() => jpeg.markers.flatMap((item, index): IndexedMarker[] => {
    if ((filter === "thumbnail" && !item.thumbnail && !item.invalidThumbnail) ||
        (filter === "app" && !item.label.startsWith("APP")) || (filter === "comment" && item.label !== "COM") ||
        (filter === "scan" && item.label !== "SOS" && !item.label.startsWith("RST"))) return [];
    return [{ item, number: index + 1 }];
  }), [jpeg.markers, filter]);
  const matches = React.useMemo(() => {
    if (!normalized) return scope;
    const ordinal = /^#?\d+$/.test(normalized) ? Number(normalized.replace(/^#/, "")) : null;
    return scope.filter(({ item, number }) => targetOffset !== null ? containsOffset(item, targetOffset)
      : ordinal !== null ? ordinal === number : `${item.marker} ${item.label} ${item.detail ?? ""}`.toUpperCase().includes(normalized));
  }, [scope, targetOffset, normalized]);
  const pageCount = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const first = current * PAGE_SIZE;
  const visible = matches.slice(first, first + PAGE_SIZE);
  const position = selected === null ? -1 : scope.findIndex(record => record.number === selected);
  const selection = position < 0 ? undefined : scope[position];
  const filename = source.file.name.replace(/\.[^.]+$/, "");
  const changePage = (next: number) => { setPage(next); if (table.current) table.current.scrollTop = 0; };
  const stepMarker = (step: number) => {
    const next = scope[position + step];
    if (next) setSelected(next.number);
  };
  const rangeWarning = english ? "Thumbnail bytes could not be verified." : "无法核验该缩略图的字节范围。";

  return <section className="jpeg-marker-directory" aria-label={english ? "JPEG marker directory" : "JPEG 标记目录"}>
    {jpeg.markers.length < jpeg.markerCount && <p className="analysis-text-warn">{english
      ? `The directory indexes the first ${jpeg.markers.length.toLocaleString()} of ${jpeg.markerCount.toLocaleString()} markers.`
      : `共解析 ${jpeg.markerCount.toLocaleString()} 个标记，目录提供前 ${jpeg.markers.length.toLocaleString()} 个。`}</p>}
    <div className="jpeg-marker-filters">
      <label className="stack-label">{english ? "Find a JPEG marker" : "查找 JPEG 标记"}
        <input className="text-input" type="search" autoComplete="off" maxLength={80} value={query}
          placeholder={english ? "APP1, FFDA, #42, 0x100" : "APP1、FFDA、#42、0x100"}
          onChange={event => { setQuery(event.currentTarget.value); changePage(0); }} />
      </label>
      <div className="stack-label">{english ? "Marker category" : "标记类别"}
        <ASelect aria-label={english ? "Marker category" : "标记类别"} value={filter} popupMatchSelectWidth
          onChange={(value: MarkerFilter) => { setFilter(value); changePage(0); }} options={[
            { value: "all", label: t.all },
            { value: "thumbnail", label: english ? "Thumbnail declarations" : "缩略图声明" },
            { value: "app", label: english ? "Application segments" : "应用段" },
            { value: "comment", label: english ? "Comments" : "注释" },
            { value: "scan", label: english ? "Scan and restart markers" : "扫描和重启标记" },
          ]} />
      </div>
    </div>
    <div className="jpeg-marker-navigation">
      <span className="tool-storage-note" role="status">{visible.length ? `${first + 1}–${first + visible.length} / ${matches.length.toLocaleString()}` : "0"}</span>
      <ImageResultPages t={t} page={current} count={pageCount} scope={matches} onChange={changePage} />
    </div>
    {visible.length ? <ResponsiveDataTable scrollClassName="image-chunk-scroll jpeg-marker-scroll" scrollRef={table}
      label={english ? "JPEG markers" : "JPEG 标记"} pagination={{ first, total: matches.length }}
      headings={["#", english ? "Marker" : "标记", english ? "File offset" : "文件偏移", english ? "Payload" : "载荷", english ? "Content" : "内容"]}
      rows={visible.map(({ item, number }) => ({ key: item.offset, severity: item.invalidThumbnail ? "warn" : undefined, cells: [
        number, `${item.label} · ${item.marker}`,
        <AButton variant="text" className="jpeg-marker-offset" aria-label={english
          ? `Inspect ${item.label} #${number} at ${hex(item.offset)}` : `查看 ${item.label} #${number}，偏移 ${hex(item.offset)}`}
          onClick={() => { setSelected(number); setOpen(true); }}><code>{hex(item.offset)}</code></AButton>,
        formatBytes(item.endOffset - item.dataOffset),
        [item.detail, item.thumbnail && `${item.thumbnail.width} × ${item.thumbnail.height}`, item.invalidThumbnail && rangeWarning].filter(Boolean).join(" · ") || "–"
      ] }))} /> : <div className="empty-state">{english ? "No matching JPEG markers." : "没有匹配的 JPEG 标记。"}</div>}
    <Modal open={open && Boolean(selection)} onCancel={() => setOpen(false)} centered destroyOnHidden width={640} footer={null}
      className="jpeg-marker-modal" title={selection && `${selection.item.label} #${selection.number} · ${hex(selection.item.offset)}`}>
      {selection && <>
        <div className="button-row compact-buttons jpeg-marker-inspector-navigation">
          <AButton variant="outlined" aria-disabled={position <= 0} onClick={() => stepMarker(-1)}>{english ? "Previous marker" : "上一标记"}</AButton>
          <AButton variant="outlined" aria-disabled={position >= scope.length - 1} onClick={() => stepMarker(1)}>{english ? "Next marker" : "下一标记"}</AButton>
        </div>
        <MarkerDetails key={selection.number} item={selection.item} source={source} filename={filename} targetOffset={targetOffset} english={english} t={t} rangeWarning={rangeWarning} />
      </>}
    </Modal>
  </section>;
}

function MarkerDetails({ item, source, filename, targetOffset, english, t, rangeWarning }: {
  item: JpegMarker; source: Source; filename: string; targetOffset: number | null; english: boolean; t: Translation; rangeWarning: string;
}) {
  const saveMarker = () => downloadBlob(`${filename}-${item.label}-${hex(item.offset)}.bin`,
    source.file.slice(item.offset, item.endOffset, "application/octet-stream"));
  return <>
    <InfoTable rows={[
      [english ? "Marker" : "标记", `${item.label} · ${item.marker}${item.detail ? ` · ${item.detail}` : ""}`],
      [english ? "File range" : "文件字节范围", `${hex(item.offset)}–${hex(item.endOffset - 1)}`],
      [english ? "Payload offset" : "载荷偏移", item.endOffset === item.dataOffset ? "–" : hex(item.dataOffset)],
      [english ? "Payload length" : "载荷长度", `${(item.endOffset - item.dataOffset).toLocaleString()} B`],
    ]} />
    {item.label === "SOS" && <p className="tool-storage-note">{english ? "Scan header byte range" : "字节范围对应扫描头"}</p>}
    {item.invalidThumbnail && <p className="analysis-text-warn">{rangeWarning}</p>}
    {item.thumbnail && <JpegThumbnailView thumbnail={item.thumbnail} source={source} filename={filename} english={english} />}
    {item.label === "COM" && <details className="jpeg-format-findings">
      <summary>{english ? "Comment text preview" : "注释文本预览"}</summary>
      <pre>{readJpegComment(source.bytes, item.dataOffset, item.endOffset)}</pre>
    </details>}
    <ImageByteRange bytes={source.bytes} offset={item.offset} endOffset={item.endOffset} targetOffset={targetOffset}
      label={english ? "Original JPEG marker bytes" : "JPEG 标记原始字节"} english={english} t={t}
      actions={<AButton variant="outlined" onClick={saveMarker}>{english ? "Save full marker" : "保存完整标记"}</AButton>} />
  </>;
}
