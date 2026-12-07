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
import { bmpScanlineAt, formatBmpColor, readBmpPaletteColor, readBmpPixel } from "../../features/image/bmpInspection";
import type { Translation } from "../../i18n";
import type { BmpRange, BmpStructure } from "../../models";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable } from "../ui";
import { ImageByteRange, ImageResultPages } from "./ImageByteRange";

const PAGE_SIZE = 32;
const MAX_COLOR_SEARCH = 4096;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const rangeText = ({ offset, end }: BmpRange) => `${hex(offset)}–${hex(end - 1)}`;
type View = "regions" | "palette" | "scanlines";
type Source = { file: File; bytes: Uint8Array };
type Region = BmpRange & { label: string; suffix: string };
type Selection = { view: View; index: number };

function buildRegions(bmp: BmpStructure, english: boolean): Region[] {
  if (!bmp.dib) return [];
  const regions: Region[] = [{ offset: 0, end: 14, label: english ? "File header" : "文件头", suffix: "file-header" }];
  const add = (range: BmpRange | null, label: string, suffix: string) => {
    if (range && range.end > range.offset) regions.push({ ...range, label, suffix });
  };
  add(bmp.dib, bmp.dibHeaderType, "dib-header");
  add(bmp.masks, english ? "Channel masks" : "通道掩码", "channel-masks");
  add(bmp.palette, english ? "Color table" : "调色板", "palette");
  add(bmp.pixels, bmp.scanlines && bmp.scanlines.storedRows < bmp.height
    ? (english ? "Complete scanlines" : "完整扫描行") : (english ? "Pixel data" : "像素数据"), "pixels");
  if (bmp.profile) add(bmp.profile, bmp.profile.kind === "linked"
    ? (english ? "Linked profile path (raw bytes)" : "链接色彩配置路径（原始字节）")
    : (english ? "Embedded color profile" : "嵌入色彩配置"), "profile");
  return regions;
}

function ColorSwatch({ value }: { value: string }) {
  return <span className="bmp-color"><span aria-hidden="true" style={{ backgroundColor: value }} />{value}</span>;
}

export function BmpDirectory({ bmp, source, english, t }: {
  bmp: BmpStructure; source: Source; english: boolean; t: Translation;
}) {
  const [view, setView] = React.useState<View>("regions");
  const [controls, setControls] = React.useState({ regions: { query: "", page: 0 }, palette: { query: "", page: 0 }, scanlines: { query: "", page: 0 } });
  const [selection, setSelection] = React.useState<Selection | null>(null);
  const [backTo, setBackTo] = React.useState<Selection | null>(null);
  const [column, setColumn] = React.useState("0");
  const [pixelMoved, setPixelMoved] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const scroll = React.useRef<HTMLDivElement>(null);
  const title = React.useRef<HTMLSpanElement>(null);
  const regions = React.useMemo(() => buildRegions(bmp, english), [bmp, english]);
  const paletteCount = bmp.palette?.entries ?? 0;
  const rowCount = bmp.scanlines?.storedRows ?? 0;
  const firstY = bmp.topDown ? 0 : bmp.height - rowCount;
  const { query, page } = controls[view];
  const normalized = query.normalize("NFKC").trim().toUpperCase();
  const address = /^0X[\dA-F]+$/.test(normalized) ? Number(normalized) : null;
  const indexed = /^#?\d+$/.test(normalized) ? Number(normalized.replace(/^#/, "")) : null;
  const regionView = view === "regions";
  const paletteView = view === "palette";
  const items = React.useMemo(() => {
    if (!normalized && view !== "regions") return null;
    if (view === "regions") return regions.flatMap(({ offset, end, label, suffix }, i) => {
      const hit = address !== null ? address >= offset && address < end
        : indexed !== null ? indexed === i + 1 : `${label} ${suffix}`.toUpperCase().includes(normalized);
      return hit ? [i] : [];
    });
    if (view === "palette" && bmp.palette) {
      const { offset, end, entryBytes } = bmp.palette;
      if (address !== null) return address >= offset && address < end ? [Math.floor((address - offset) / entryBytes)] : [];
      if (/^#[\dA-F]{6}$/.test(normalized)) {
        return Array.from({ length: Math.min(paletteCount, MAX_COLOR_SEARCH) }, (_, index) => index)
          .filter(index => {
            const color = readBmpPaletteColor(source.bytes, bmp, index);
            return color && formatBmpColor(color) === normalized;
          });
      }
      return indexed !== null && indexed >= 0 && indexed < paletteCount ? [indexed] : [];
    }
    if (address !== null && bmp.pixels && bmp.rowStride && address >= bmp.pixels.offset && address < bmp.pixels.end) {
      const stored = Math.floor((address - bmp.pixels.offset) / bmp.rowStride);
      return [bmp.topDown ? stored : bmp.height - 1 - stored];
    }
    return indexed !== null && indexed >= firstY && indexed < firstY + rowCount ? [indexed] : [];
  }, [address, bmp, firstY, indexed, normalized, paletteCount, regions, rowCount, source.bytes, view]);
  const count = items?.length ?? (paletteView ? paletteCount : rowCount);
  const pageCount = Math.max(1, Math.ceil(count / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const first = current * PAGE_SIZE;
  const selectIndices = Array.from({ length: Math.min(PAGE_SIZE, count - first) }, (_, index) =>
    items?.[first + index] ?? first + index + (paletteView ? 0 : firstY));

  const update = (next: Partial<(typeof controls)[View]>) => {
    setControls(old => ({ ...old, [view]: { ...old[view], ...next } }));
    if (scroll.current) scroll.current.scrollTop = 0;
  };
  const switchView = (next: View) => {
    setView(next);
    if (scroll.current) scroll.current.scrollTop = 0;
  };
  const inspect = (entry: Selection) => {
    setPixelMoved(false);
    if (entry.view === "scanlines") {
      const row = bmpScanlineAt(bmp, entry.index);
      const x = row && address !== null && address >= row.offset && address < row.colorEnd
        ? Math.min(bmp.width - 1, Math.floor((address - row.offset) * 8 / bmp.bpp)) : 0;
      setColumn(String(x));
    }
    setSelection(entry);
    setOpen(true);
  };
  const related = (entry: Selection, remember = false) => {
    setBackTo(remember ? selection : null);
    setSelection(entry);
    title.current?.focus({ preventScroll: true });
    const body = title.current?.closest(".ant-modal-content")?.querySelector(".ant-modal-body");
    if (body) body.scrollTop = 0;
  };

  const selectedRegion = selection?.view === "regions" ? regions[selection.index] : null;
  const selectedColor = selection?.view === "palette" ? readBmpPaletteColor(source.bytes, bmp, selection.index) : null;
  const selectedRow = selection?.view === "scanlines" ? bmpScanlineAt(bmp, selection.index) : null;
  const selectedRange = selectedRegion ?? selectedColor ?? selectedRow;
  const columnInput = column.normalize("NFKC").trim();
  const pixel = selectedRow && /^\d+$/.test(columnInput) ? readBmpPixel(source.bytes, bmp, selectedRow, Number(columnInput)) : null;
  const paletteIndex = pixel?.paletteIndex;
  const minimum = selection?.view === "scanlines" ? firstY : 0;
  const maximum = selection?.view === "scanlines" ? firstY + rowCount - 1 : selection?.view === "palette" ? paletteCount - 1 : regions.length - 1;
  const step = (direction: number) => {
    if (!selection) return;
    const index = selection.index + direction;
    if (index >= minimum && index <= maximum) related({ ...selection, index });
  };
  const rangeLabel = selectedRegion?.label ?? (selectedColor ? (english ? "Palette index" : "颜色索引") : (english ? "Display row Y" : "显示行 Y"));
  const inspectLabel = selectedRange && selection && [rangeLabel, selection.view === "regions" ? "" : String(selection.index), hex(selectedRange.offset)]
    .filter(Boolean).join(" · ");
  const stem = source.file.name.replace(/\.[^.]+$/, "");
  const suffix = selectedRegion?.suffix ?? (selectedColor ? `palette-${selection?.index}` : `row-${selection?.index}`);
  const save = (range: BmpRange, label: string) => downloadBlob(`${stem}-${label}-${hex(range.offset)}.bin`,
    source.file.slice(range.offset, range.end, "application/octet-stream"));

  const facts: [string, string][] = selectedRange ? [
    [english ? "Original file range" : "原始文件范围", rangeText(selectedRange)],
    [english ? "Length" : "长度", `${(selectedRange.end - selectedRange.offset).toLocaleString()} B`],
  ] : [];
  if (selectedColor) facts.push(
    ["RGB", formatBmpColor(selectedColor)],
    [english ? "Storage format" : "存储格式", bmp.palette?.entryBytes === 3 ? "RGBTRIPLE (BGR)" : "RGBQUAD (BGR + 1)"],
  );
  if (selectedColor?.reserved != null) facts.push([english ? "Reserved byte" : "保留字节", hex(selectedColor.reserved)]);
  if (selectedRow) facts.push(
    [english ? "Display row Y" : "显示行 Y", String(selectedRow.y)],
    [english ? "Stored row index" : "文件中的行索引", String(selectedRow.storedIndex)],
    [english ? "Pixel bytes" : "像素字节", rangeText({ offset: selectedRow.offset, end: selectedRow.colorEnd })],
    [english ? "Padding" : "对齐填充", `${selectedRow.end - selectedRow.colorEnd} B`],
  );
  const hasSearchedOffset = selectedRange && address !== null && address >= selectedRange.offset && address < selectedRange.end;
  const targetOffset = !pixelMoved && hasSearchedOffset ? address : pixel?.offset ?? address;

  return <section className="bmp-directory" aria-label={english ? "BMP structure directory" : "BMP 结构目录"}>
    <ASegmentedGroup className="bmp-directory-tabs" value={view} selects="single" aria-label={english ? "BMP directory view" : "BMP 目录视图"}>
      <ASegmentedButton value="regions" onClick={() => switchView("regions")}>{english ? "File regions" : "文件区域"}</ASegmentedButton>
      {paletteCount > 0 && <ASegmentedButton value="palette" onClick={() => switchView("palette")}>
        {english ? "Palette" : "调色板"} ({paletteCount.toLocaleString()})
      </ASegmentedButton>}
      {rowCount > 0 && <ASegmentedButton value="scanlines" onClick={() => switchView("scanlines")}>
        {english ? "Scanlines" : "扫描行"} ({rowCount.toLocaleString()})
      </ASegmentedButton>}
    </ASegmentedGroup>
    {bmp.palette && bmp.palette.entries < bmp.palette.declaredEntries && <p className="analysis-text-warn">
      {english ? `Readable palette entries: ${bmp.palette.entries.toLocaleString()} of ${bmp.palette.declaredEntries.toLocaleString()}`
        : `调色板可读取 ${bmp.palette.entries.toLocaleString()} 条，文件声明 ${bmp.palette.declaredEntries.toLocaleString()} 条。`}
    </p>}
    {rowCount > 0 && rowCount < bmp.height && <p className="analysis-text-warn">
      {english ? `Readable scanlines: ${rowCount.toLocaleString()} of ${bmp.height.toLocaleString()}`
        : `可读取 ${rowCount.toLocaleString()} 条完整扫描行，文件声明 ${bmp.height.toLocaleString()} 条。`}
    </p>}
    <label className="stack-label">{regionView ? (english ? "Find a region" : "查找区域") : paletteView
      ? (english ? "Find a color" : "查找颜色") : (english ? "Find a display row" : "查找显示行")}
      <input type="search" className="text-input" maxLength={64} autoComplete="off" value={query}
        placeholder={regionView ? (english ? "Pixel data, #2, 0x100" : "像素数据、#2、0x100") : paletteView ? "#42, #FF0000, 0x100" : "#42, 0x100"}
        onChange={event => update({ query: event.currentTarget.value, page: 0 })} />
    </label>
    {paletteView && paletteCount > MAX_COLOR_SEARCH && /^#[\dA-F]{6}$/.test(normalized) && <p className="tool-storage-note">
      {english ? `RGB search covers the first ${MAX_COLOR_SEARCH.toLocaleString()} entries.` : `RGB 查找覆盖前 ${MAX_COLOR_SEARCH.toLocaleString()} 个颜色。`}
    </p>}
    <div className="bmp-directory-navigation">
      <span role="status" className="tool-storage-note">{count ? `${first + 1}–${Math.min(first + PAGE_SIZE, count)} / ${count.toLocaleString()}` : "0"}</span>
      <ImageResultPages t={t} page={current} count={pageCount} scope={items ?? view} onChange={next => update({ page: next })} />
    </div>
    {count > 0 ? <ResponsiveDataTable scrollClassName="image-chunk-scroll bmp-directory-scroll" scrollRef={scroll}
      className={view === "scanlines" ? "bmp-scanline-table" : undefined}
      label={regionView ? (english ? "BMP file regions" : "BMP 文件区域") : paletteView ? (english ? "BMP palette" : "BMP 调色板") : (english ? "BMP scanlines" : "BMP 扫描行")}
      headings={[regionView ? "#" : paletteView ? (english ? "Index" : "索引") : "Y",
        regionView ? (english ? "Region" : "区域") : paletteView ? "RGB" : (english ? "Stored row" : "文件行"),
        english ? "File offset" : "文件偏移", english ? "Size" : "大小", english ? "Details" : "详情"]}
      pagination={{ first, total: count }}
      rows={selectIndices.flatMap(index => {
        const region = regionView ? regions[index] : null;
        const color = paletteView ? readBmpPaletteColor(source.bytes, bmp, index) : null;
        const row = view === "scanlines" ? bmpScanlineAt(bmp, index) : null;
        const range = region ?? color ?? row;
        if (!range) return [];
        const number = regionView ? index + 1 : index;
        const description = region ? "–" : color ? (color.reserved === null ? "RGBTRIPLE" : `BGR + ${hex(color.reserved)}`)
          : row ? (english ? `Padding ${row.end - row.colorEnd} B` : `填充 ${row.end - row.colorEnd} B`) : "–";
        return [{ key: range.offset, cells: [number, region?.label ?? (color ? <ColorSwatch value={formatBmpColor(color)} /> : `#${row?.storedIndex}`),
          <AButton variant="text" className="bmp-directory-offset" aria-label={english
            ? `Inspect #${number} at ${hex(range.offset)}` : `查看 #${number}，偏移 ${hex(range.offset)}`}
            onClick={() => inspect({ view, index })}><code>{hex(range.offset)}</code></AButton>,
          formatBytes(range.end - range.offset), description,
        ] }];
      })} /> : <div className="empty-state">{english ? "No matching results." : "没有匹配的结果。"}</div>}

    <Modal title={<span ref={title} tabIndex={-1}>{inspectLabel}</span>} open={open && Boolean(selectedRange)}
      centered destroyOnHidden width={640} footer={null} className="bmp-directory-modal"
      onCancel={() => { setOpen(false); setBackTo(null); setColumn("0"); }}>
      {selectedRange && selection && <>
        <div className="button-row compact-buttons bmp-inspector-navigation">
          <AButton variant="outlined" aria-disabled={selection.index <= minimum} onClick={() => step(-1)}>{english ? "Previous entry" : "上一项"}</AButton>
          <AButton variant="outlined" aria-disabled={selection.index >= maximum} onClick={() => step(1)}>{english ? "Next entry" : "下一项"}</AButton>
          {backTo && <AButton variant="text" onClick={() => related(backTo)}>{english ? "Back to scanline" : "返回扫描行"}</AButton>}
        </div>
        {selectedColor && <ColorSwatch value={formatBmpColor(selectedColor)} />}
        <InfoTable rows={facts} />
        {selectedRow && <section className="bmp-pixel-inspector" aria-label={english ? "Pixel inspection" : "像素检查"}>
          <label className="stack-label">{english ? "Pixel column X" : "像素列 X"}
            <input type="text" inputMode="numeric" className="text-input" value={column} maxLength={10}
              aria-invalid={!pixel && Boolean(columnInput)} onChange={event => { setColumn(event.currentTarget.value); setPixelMoved(true); }} />
          </label>
          {pixel ? <div className="button-row compact-buttons bmp-pixel-details">
            <code>{hex(pixel.offset)}</code>
            {pixel.color && <ColorSwatch value={formatBmpColor(pixel.color)} />}
            {paletteIndex !== undefined && <span>{english ? "Palette index" : "颜色索引"} {paletteIndex}</span>}
            {pixel.alpha != null && <span>{english ? "Alpha" : "透明度"} {pixel.alpha}</span>}
            {pixel.reserved != null && <span>{english ? "Reserved" : "保留字节"} {hex(pixel.reserved)}</span>}
            {!pixel.color && pixel.encoded !== undefined && <span>{english ? "Encoded value" : "原始值"} {hex(pixel.encoded)}</span>}
            {paletteIndex !== undefined && pixel.color && <AButton variant="text" onClick={() => related({ view: "palette", index: paletteIndex }, true)}>
              {english ? "Open palette entry" : "查看对应颜色"}
            </AButton>}
          </div> : <p className="tool-storage-note">{english ? `X ranges from 0 to ${bmp.width - 1}.` : `X 范围为 0 至 ${bmp.width - 1}。`}</p>}
        </section>}
        <ImageByteRange key={`${selectedRange.offset}:${targetOffset}`} bytes={source.bytes} offset={selectedRange.offset}
          endOffset={selectedRange.end} targetOffset={targetOffset} label={english ? "Original BMP bytes" : "BMP 原始字节"}
          english={english} t={t} actions={<>
            <AButton variant="outlined" onClick={() => save(selectedRange, suffix)}>
              {english ? "Save original bytes" : "保存原始字节"}
            </AButton>
            {selectedRow && selectedRow.colorEnd < selectedRow.end && <AButton variant="text" onClick={() =>
              save({ offset: selectedRow.colorEnd, end: selectedRow.end }, suffix + "-padding")}>
              {english ? "Save row padding" : "保存行填充"}
            </AButton>}
          </>} />
      </>}
    </Modal>
  </section>;
}
