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
import { openTiffDirectory } from "../../features/image/tiff";
import type { Translation } from "../../i18n";
import type { TiffDirectoryRecord, TiffStructure } from "../../models";
import { downloadBlob } from "../../utils/files";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable } from "../ui";
import { ImageByteRange, ImageResultPages } from "./ImageByteRange";

const PAGE_SIZE = 24;
const LINK_PAGE_SIZE = 12;
const hex = (value: number) => `0x${value.toString(16).toUpperCase()}`;
const formatOffset = (value: number | null) => value === null ? "–" : hex(value);
type Source = { file: File; bytes: Uint8Array };
type CatalogPosition = { offset: number; query: string; page: number; focus?: string };
type Inspection = "directory" | number;
type Field = NonNullable<ReturnType<NonNullable<ReturnType<typeof openTiffDirectory>>["read"]>>;
type ByteSpan = { offset: number; end: number };

function directoryLabel(record: TiffDirectoryRecord, index: number, english: boolean) {
  const parent = record.parent;
  if (!parent) return `IFD0 · ${hex(record.offset)}`;
  const kinds = { next: "IFD", subifd: "SubIFD", exif: "Exif IFD", gps: "GPS IFD", interop: english ? "Interop IFD" : "互操作 IFD", ifd: "IFD" };
  return `${kinds[parent.kind]} #${index + 1} · ${hex(record.offset)}`;
}

export function TiffDirectory({ tiff, source, english, t, initialOffset, onPreview }: {
  tiff: TiffStructure; source: Source; english: boolean; t: Translation;
  initialOffset?: number | null; onPreview?: (offset: number) => void;
}) {
  const startOffset = initialOffset ?? tiff.ifd0Offset ?? 0;
  const initial = { offset: startOffset, query: "", page: 0 };
  const [position, setPosition] = React.useState<CatalogPosition>(initial);
  const [trail, setTrail] = React.useState<CatalogPosition[]>([]);
  const [detail, setDetail] = React.useState<Inspection | null>(null);
  const heading = React.useRef<HTMLHeadingElement>(null);
  const scroll = React.useRef<HTMLDivElement>(null);
  const focusAfterClose = React.useRef(false);
  const records = tiff.directories;
  const byOffset = React.useMemo(() => new Map(records.map(record => [record.offset, record])), [records]);
  const record = byOffset.get(position.offset);
  const reader = React.useMemo(() => record ? openTiffDirectory(source.bytes, record) : null, [source.bytes, record]);
  const query = position.query.normalize("NFKC").trim().toUpperCase();
  const matches = React.useMemo(() => query ? reader?.find(query) ?? [] : null, [query, reader]);
  const linksByField = React.useMemo(() => {
    const links = new Map<number, number[]>();
    for (const { target, fieldOffset } of record?.links ?? []) {
      if (fieldOffset === undefined) continue;
      const offsets = links.get(fieldOffset) ?? [];
      if (!offsets.length) links.set(fieldOffset, offsets);
      offsets.push(target);
    }
    return links;
  }, [record]);
  const total = matches?.length ?? record?.entryCount ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const page = Math.min(position.page, pageCount - 1);
  const first = page * PAGE_SIZE;
  const entries = reader ? Array.from({ length: Math.min(PAGE_SIZE, total - first) }, (_, row) => {
    const index = matches?.[first + row] ?? first + row;
    return { index, entry: reader.read(index)! };
  }) : [];
  const field = typeof detail === "number" ? reader?.read(detail) : null;
  const addressedOffset = /^@(?:0X[\dA-F]+|\d+)$/.test(query) ? Number(query.slice(1)) : null;
  const issueText = { "out-of-range": t.imageTiffOutOfRange, "unsupported-type": t.imageTiffUnsupported, empty: t.imageTiffEmpty };
  const displayValue = (entry: Field) => entry.issue ? issueText[entry.issue] : `${entry.value ?? "–"}${entry.previewLimited ? " …" : ""}`;
  const listTitle = t.imageTiffEntries;
  const focusHeading = () => heading.current?.focus({ preventScroll: true });

  React.useEffect(() => {
    setPosition({ offset: startOffset, query: "", page: 0 });
    setTrail([]);
    setDetail(null);
    focusAfterClose.current = false;
  }, [source.file, startOffset]);

  const changePage = (next: number) => { setPosition(old => ({ ...old, page: next })); if (scroll.current) scroll.current.scrollTop = 0; };
  const goTo = (offset: number, retainFocus = false, origin?: string) => {
    if (!byOffset.has(offset) || offset === position.offset) return;
    const focus = origin ?? (typeof detail === "number" ? `[data-tiff-entry="${detail}"]` : undefined);
    setTrail(old => [...old.slice(-63), { ...position, page, focus }]);
    setPosition({ offset, query: "", page: 0 });
    if (scroll.current) scroll.current.scrollTop = 0;
    if (detail !== null) {
      focusAfterClose.current = true;
      setDetail(null);
    } else if (!retainFocus) focusHeading();
  };
  const stepBack = () => {
    const previous = trail.at(-1);
    if (!previous) return;
    setTrail(old => old.slice(0, -1));
    setPosition(previous);
    // Wait for the previous directory's paged rows to be committed.
    requestAnimationFrame(() => {
      const origin = previous.focus ? scroll.current?.querySelector<HTMLButtonElement>(previous.focus) : null;
      if (origin) origin.focus();
      else focusHeading();
    });
  };

  return <section className="tiff-directory" aria-label={listTitle}>
    <InfoTable rows={[
      [t.imageTiffByteOrder, tiff.endian === "little" ? t.imageTiffLittleEndian : tiff.endian === "big" ? t.imageTiffBigEndian : "–"],
      [t.imageTiffMagic, String(tiff.magic ?? "–")],
      [t.imageTiffFirstIfd, formatOffset(tiff.ifd0Offset)],
      [t.imageTiffDimensions, tiff.width && tiff.height ? `${tiff.width} × ${tiff.height}` : "–"]
    ]} />
    {tiff.directoryLimitReached && <p className="analysis-text-warn" role="status">{english
      ? "The directory index reached its scan limit. Readable entries in indexed directories are still available."
      : "目录索引达到扫描上限。已建立索引的目录仍可查看全部可读取条目。"}</p>}
    {record && <>
      <h3 ref={heading} tabIndex={-1} className="tiff-directory-heading">{listTitle} · {hex(record.offset)}</h3>
      <div className="tiff-directory-controls">
        <div className="stack-label">{english ? "Directory" : "目录"} ({records.length.toLocaleString()})
          <ASelect aria-label={english ? "Directory" : "目录"} value={record.offset}
            options={records.map((choice, index) => ({ value: choice.offset, label: directoryLabel(choice, index, english) }))}
            showSearch optionFilterProp="label" popupMatchSelectWidth={220} onChange={(offset: number) => goTo(offset, true)} />
        </div>
        <label className="stack-label">{english ? "Find a tag or offset" : "查找标签或偏移"}
          <input type="search" className="text-input" placeholder="ImageWidth, 0x100, #30, @0xAF" value={position.query}
            autoComplete="off" maxLength={100} onChange={event => {
              const query = event.currentTarget.value;
              if (scroll.current) scroll.current.scrollTop = 0;
              setPosition(old => ({ ...old, query, page: 0 }));
            }} />
        </label>
      </div>
      <div className="button-row compact-buttons tiff-directory-actions">
        {record.raster && onPreview && <AButton variant="outlined" className="tiff-directory-preview"
          onClick={() => onPreview(record.offset)}>{english ? "Preview image" : "预览此页"}</AButton>}
        {trail.length > 0 && <AButton variant="text" className="tiff-directory-back" onClick={stepBack}>{english ? "Back to previous view" : "返回上一处"}</AButton>}
        {record.parent && <AButton variant="text" onClick={() => goTo(record.parent!.offset)}>{english ? "From " : "来源 "}{hex(record.parent.offset)}</AButton>}
        <AButton variant="text" className="tiff-directory-bytes" onClick={() => setDetail("directory")}>{english ? "Inspect IFD bytes" : "查看 IFD 字节"}</AButton>
        {!!record.nextIfdOffset && (byOffset.has(record.nextIfdOffset) && record.nextIfdOffset !== record.offset
          ? <AButton variant="outlined" className="tiff-directory-next" onClick={() => goTo(record.nextIfdOffset!)}>{english ? "Next IFD " : "下一目录 "}{hex(record.nextIfdOffset)}</AButton>
          : <span className="tool-storage-note">{t.imageTiffNextIfd} {hex(record.nextIfdOffset)}</span>)}
      </div>
      <div className="tiff-directory-pagination">
        <span className="tool-storage-note" role="status">{total
          ? `${first + 1}–${Math.min(first + PAGE_SIZE, total)} / ${total.toLocaleString()}`
          : query ? (english ? "No matching entries" : "没有匹配的条目") : (english ? "No readable entries" : "没有可读取的条目")}</span>
        {(query || record.entryCount !== record.declaredEntryCount || record.nextIfdOffset === null) &&
          <span className="tool-storage-note">{t.imageTiffReadable} {record.entryCount.toLocaleString()} / {record.declaredEntryCount.toLocaleString()}</span>}
        <ImageResultPages t={t} page={page} count={pageCount} scope={`${position.offset}:${query}`} onChange={changePage} />
      </div>
      {entries.length > 0 && <ResponsiveDataTable label={listTitle} scrollRef={scroll} scrollClassName="image-chunk-scroll tiff-directory-scroll"
        pagination={{ first, total }}
        headings={["#", t.imageTiffField, english ? "File offset" : "文件偏移", t.imageTiffType, t.imageTiffCount, t.imageTiffValue]}
        rows={entries.map(({ index, entry }) => {
          const links = linksByField.get(entry.offset);
          const single = links?.length === 1 ? links[0] : undefined;
          const canFollow = single !== undefined && single !== record.offset && byOffset.has(single);
          return { key: entry.offset, severity: entry.issue === "out-of-range" ? "warn" : undefined,
            cells: [index + 1, <span>{entry.tagName} <code>{hex(entry.tag)}</code></span>,
              <AButton variant="text" className="tiff-directory-offset" data-tiff-entry={index} aria-label={`${entry.tagName} #${index + 1} · ${hex(entry.offset)}`}
                onClick={() => setDetail(index)}><code>{hex(entry.offset)}</code></AButton>, entry.type, entry.count,
              canFollow ? <AButton variant="text" data-tiff-follow={single} data-tiff-field={index} aria-label={`${entry.tagName} → ${hex(single)}`}
                onClick={() => goTo(single, false, `[data-tiff-field="${index}"]`)}><code>{hex(single)}</code></AButton> : displayValue(entry)] };
        })} />}
    </>}
    <Modal centered destroyOnHidden open={Boolean(record && detail !== null)} width={640} footer={null}
      className="tiff-directory-modal" title={field ? `${field.tagName} · ${hex(field.offset)}` : record ? `IFD · ${hex(record.offset)}` : "TIFF"}
      onCancel={() => setDetail(null)} afterClose={() => {
        if (focusAfterClose.current) { focusAfterClose.current = false; focusHeading(); }
      }}>
      {record && detail !== null && <TiffByteDetails key={field?.offset ?? record.offset} record={record} field={field || null}
        target={addressedOffset} source={source} english={english} t={t} displayValue={displayValue}
        byOffset={byOffset} onLink={goTo} />}
    </Modal>
  </section>;
}

function TiffByteDetails({ record, field, target, source, english, t, displayValue, byOffset, onLink }: {
  record: TiffDirectoryRecord; field: Field | null; target: number | null; source: Source; english: boolean; t: Translation;
  displayValue: (entry: Field) => string; byOffset: ReadonlyMap<number, TiffDirectoryRecord>; onLink: (offset: number) => void;
}) {
  const fieldBytes: ByteSpan = field ? { offset: field.offset, end: field.offset + 12 } : record;
  const value = field?.valueRange;
  const valueContainsTarget = target !== null && value && target >= value.offset && target < value.end;
  const [mode, setMode] = React.useState<"record" | "value">(valueContainsTarget ? "value" : "record");
  const [linkPage, setLinkPage] = React.useState(0);
  const span = mode === "value" && value ? value : fieldBytes;
  const label = field ? (mode === "value" ? (english ? "Value bytes" : "数值字节") : (english ? "Entry bytes" : "条目字节"))
    : (english ? "Directory bytes" : "目录字节");
  const stem = source.file.name.replace(/\.[^.]+$/, "") || "image";
  const relations = record.links.filter(link => field ? link.fieldOffset === field.offset : link.kind === "next");
  const first = linkPage * LINK_PAGE_SIZE;

  return <>
    {field ? <InfoTable rows={[
      [t.imageTiffTag, hex(field.tag)], [t.imageTiffType, field.type], [t.imageTiffCount, String(field.count)],
      [t.imageTiffValue, displayValue(field)],
      [english ? "Value offset" : "数值偏移", formatOffset(value?.offset ?? null)]
    ]} /> : <InfoTable rows={[
      [t.imageTiffReadable, `${record.entryCount} / ${record.declaredEntryCount}`],
      [t.imageTiffNextIfd, record.nextIfdOffset === 0 ? t.imageTiffNone : formatOffset(record.nextIfdOffset)]
    ]} />}
    {relations.length > 0 && <div className="tiff-directory-relations">
      <strong>{english ? "Linked directories" : "关联目录"} ({relations.length})</strong>
      <div className="button-row compact-buttons">
        {relations.slice(first, first + LINK_PAGE_SIZE).map(({ target: offset }, index) => byOffset.has(offset) && offset !== record.offset
          ? <AButton key={first + index} variant="outlined" data-tiff-link={offset} onClick={() => onLink(offset)}><code>{hex(offset)}</code></AButton>
          : <span className="tool-storage-note" key={first + index}><code>{hex(offset)}</code> {offset === record.offset
            ? (english ? "Current directory" : "当前目录") : (english ? "Unavailable" : "无法读取")}</span>)}
      </div>
      <ImageResultPages t={t} page={linkPage} count={Math.ceil(relations.length / LINK_PAGE_SIZE)} scope={field?.offset ?? record.offset} onChange={setLinkPage} />
    </div>}
    {value && <ASegmentedGroup value={mode} selects="single" aria-label={english ? "TIFF byte range" : "TIFF 字节范围"}>
      <ASegmentedButton value="record" onClick={() => setMode("record")}>{english ? "Entry bytes" : "条目字节"}</ASegmentedButton>
      <ASegmentedButton value="value" onClick={() => setMode("value")}>{english ? "Value bytes" : "数值字节"}</ASegmentedButton>
    </ASegmentedGroup>}
    <ImageByteRange key={mode} bytes={source.bytes} offset={span.offset} endOffset={span.end} targetOffset={target}
      label={label} english={english} t={t} actions={<AButton variant="outlined" className="tiff-save-bytes" onClick={() =>
        downloadBlob(`${stem}-tiff-${field ? mode : "ifd"}-${hex(span.offset)}.bin`, source.file.slice(span.offset, span.end, "application/octet-stream"))
      }>{english ? "Save original bytes" : "保存原始字节"}</AButton>} />
  </>;
}
