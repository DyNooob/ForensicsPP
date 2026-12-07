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
import { readHeifBoxFields, readHeifItemId } from "../../features/image/heifDirectory";
import type { IsoBox, IsoBoxProblem } from "../../features/isobmff/boxes";
import type { Translation } from "../../i18n";
import type { HeifDirectoryIssue, HeifStructure } from "../../models";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable } from "../ui";
import { ImageByteRange, ImageResultPages } from "./ImageByteRange";

const PAGE_SIZE = 32;
const CHILD_PAGE_SIZE = 8;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const range = (start: number, end: number) => `${hex(start)}–${hex(end - 1)}`;
type Source = { file: File; bytes: Uint8Array };
type View = "top" | "all";
type Entry = { box: IsoBox; parent?: Entry; path: string; number: number; children: Entry[]; issues: HeifDirectoryIssue[] };

function createCatalog(heif: HeifStructure, bytes: Uint8Array) {
  const byOffset = new Map<number, Entry>();
  const append = (box: IsoBox, parent?: Entry) => {
    const label = box.type.trim() || box.type;
    const entry: Entry = { box, parent, path: parent ? `${parent.path}/${label}` : label, number: 0, children: [], issues: [] };
    byOffset.set(box.offset, entry);
    parent?.children.push(entry);
    return entry;
  };
  const top = heif.boxes.map(box => append(box));
  for (const box of heif.nestedBoxes) append(box, byOffset.get(box.parentOffset));
  for (const issue of heif.directoryIssues) byOffset.get(issue.parentOffset)?.issues.push(issue);
  const all = [...byOffset.values()].sort((left, right) => left.box.offset - right.box.offset);
  all.forEach((entry, index) => { entry.number = index + 1; });
  const topNumbers = new Map(top.map((entry, index) => [entry.box.offset, index + 1]));
  const itemsByMeta = new Map<number, Map<number, Entry | null>>();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (const item of all) {
    const meta = item.parent?.parent?.box;
    if (item.box.type !== "infe" || item.parent?.box.type !== "iinf" || meta?.type !== "meta") continue;
    const itemId = readHeifItemId(view, item.box);
    if (itemId === undefined) continue;
    const items = itemsByMeta.get(meta.offset) ?? new Map<number, Entry | null>();
    items.set(itemId, items.has(itemId) ? null : item);
    itemsByMeta.set(meta.offset, items);
  }
  return { top, all, topNumbers, byOffset, itemsByMeta };
}

function issueText(problem: IsoBoxProblem, english: boolean) {
  const reasons: Record<IsoBoxProblem["kind"], [string, string]> = {
    "header-truncated": ["块头截断", "Truncated box header"],
    "body-truncated": ["块超出可读取范围", "Box extends beyond the available bytes"],
    invalid: ["块头无效", "Invalid box header"],
    limit: ["达到扫描上限", "Scan limit reached"],
  };
  const parts = [reasons[problem.kind][english ? 1 : 0], problem.type, hex(problem.offset)];
  if (problem.declaredEnd !== null) parts.push((english ? "Declared end " : "声明结束 ") + hex(problem.declaredEnd));
  return parts.filter(Boolean).join(" · ");
}

export function HeifBoxDirectory({ heif, source, english, t }: {
  heif: HeifStructure; source: Source; english: boolean; t: Translation;
}) {
  const [view, setView] = React.useState<View>("top");
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [open, setOpen] = React.useState(false);
  const [linkedFrom, setLinkedFrom] = React.useState<Entry | null>(null);
  const [childPages, setChildPages] = React.useState<Record<number, number>>({});
  const scroll = React.useRef<HTMLDivElement>(null);
  const title = React.useRef<HTMLSpanElement>(null);
  const { top, all, topNumbers, byOffset, itemsByMeta } = React.useMemo(() => createCatalog(heif, source.bytes), [heif, source.bytes]);
  const normalized = query.normalize("NFKC").trim().toUpperCase();
  const ordinal = /^#?\d+$/.test(normalized) ? Number(normalized.replace(/^#/, "")) : null;
  const offset = /^0X[0-9A-F]+$/.test(normalized) ? Number(normalized) : null;
  const scope = view === "top" ? top : all;
  const numberOf = (entry: Entry) => view === "top" ? topNumbers.get(entry.box.offset) ?? entry.number : entry.number;
  const matches = React.useMemo(() => {
    if (!normalized) return scope;
    if (ordinal !== null) return scope[ordinal - 1] ? [scope[ordinal - 1]] : [];
    if (offset !== null) return scope.filter(({ box }) => box.offset <= offset && offset < box.end).reverse();
    return scope.filter(entry => entry.path.toUpperCase().includes(normalized));
  }, [scope, normalized, ordinal, offset]);
  const pageCount = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const first = current * PAGE_SIZE;
  const entry = selected === null ? undefined : byOffset.get(selected);
  const changePage = (next: number) => { setPage(next); if (scroll.current) scroll.current.scrollTop = 0; };
  const openRelated = (record: Entry, rememberLink = false) => {
    setLinkedFrom(rememberLink && entry ? entry : null);
    setSelected(record.box.offset);
    title.current?.focus({ preventScroll: true });
    const body = title.current?.closest(".ant-modal-content")?.querySelector(".ant-modal-body");
    if (body) body.scrollTop = 0;
  };
  const path: Entry[] = [];
  for (let node = entry; node; node = node.parent) path.unshift(node);
  let meta = entry?.parent;
  while (meta && meta.box.type !== "meta") meta = meta.parent;
  const items = meta && itemsByMeta.get(meta.box.offset);
  const siblings = entry?.parent?.children ?? top;
  const index = entry ? siblings.indexOf(entry) : -1;
  const go = (step: number) => {
    const sibling = siblings[index + step];
    if (sibling) openRelated(sibling);
  };
  const stem = source.file.name.replace(/\.[^.]+$/, "");

  return <section className="heif-box-directory" aria-label={english ? "HEIF / AVIF box directory" : "HEIF／AVIF 数据块目录"}>
    {heif.problem && <p className="analysis-text-warn" role="status">{issueText(heif.problem, english)}</p>}
    {heif.directoryIssues.some(issue => "problem" in issue && issue.problem.kind === "limit") && <p className="analysis-text-warn">
      {english ? "The nested-box index reached its scan limit." : "嵌套数据块目录已达到扫描上限。"}
    </p>}
    <ASegmentedGroup className="heif-directory-tabs" value={view} selects="single" aria-label={english ? "Box directory scope" : "数据块目录范围"}>
      <ASegmentedButton value="top" onClick={() => { setView("top"); changePage(0); }}>
        {english ? "Top level" : "顶层"} ({top.length.toLocaleString()})
      </ASegmentedButton>
      {all.length > top.length && <ASegmentedButton value="all" onClick={() => { setView("all"); changePage(0); }}>
        {english ? "All levels" : "所有层级"} ({all.length.toLocaleString()})
      </ASegmentedButton>}
    </ASegmentedGroup>
    <label className="stack-label">{english ? "Find a box" : "查找数据块"}
      <input className="text-input" type="search" value={query} autoComplete="off" maxLength={100}
        placeholder={view === "all" ? "meta/iprp, #42, 0x100" : "meta, #42, 0x100"}
        onChange={event => { setQuery(event.currentTarget.value); changePage(0); }} />
    </label>
    <div className="heif-box-navigation">
      <span role="status" className="tool-storage-note">{matches.length ? `${first + 1}–${Math.min(first + PAGE_SIZE, matches.length)} / ${matches.length.toLocaleString()}` : "0"}</span>
      <ImageResultPages t={t} page={current} count={pageCount} scope={matches} onChange={changePage} />
    </div>
    {matches.length ? <ResponsiveDataTable scrollClassName="image-chunk-scroll heif-box-scroll" scrollRef={scroll}
      label={english ? "HEIF / AVIF boxes" : "HEIF／AVIF 数据块"} pagination={{ first, total: matches.length }}
      headings={["#", "FourCC", english ? "File offset" : "文件偏移", english ? "Size" : "大小", english ? "Parent" : "父级"]}
      rows={matches.slice(first, first + PAGE_SIZE).map(record => {
        const { box, parent, issues } = record;
        const number = numberOf(record);
        return { key: box.offset, severity: issues.length ? "warn" : undefined, cells: [number, box.type,
          <AButton variant="text" className="heif-box-offset" aria-label={english
            ? `Inspect ${box.type} #${number} at ${hex(box.offset)}` : `查看 ${box.type} #${number}，偏移 ${hex(box.offset)}`}
            onClick={() => { setSelected(box.offset); setOpen(true); }}><code>{hex(box.offset)}</code></AButton>,
          formatBytes(box.end - box.offset), parent ? parent.path : "–",
        ] };
      })} /> : <div className="empty-state">{english ? "No matching boxes." : "没有匹配的数据块。"}</div>}

    <Modal centered destroyOnHidden width={680} open={open && Boolean(entry)} footer={null}
      onCancel={() => { setOpen(false); setLinkedFrom(null); setChildPages({}); }} className="heif-box-modal"
      title={<span ref={title} tabIndex={-1}>{entry && `${entry.box.type} · ${hex(entry.box.offset)}`}</span>}>
      {entry && <>
        <div className="button-row compact-buttons heif-box-inspector-navigation">
          <AButton variant="outlined" aria-disabled={index <= 0} onClick={() => go(-1)}>{english ? "Previous sibling" : "上一个同级块"}</AButton>
          <AButton variant="outlined" aria-disabled={index >= siblings.length - 1} onClick={() => go(1)}>{english ? "Next sibling" : "下一个同级块"}</AButton>
        </div>
        <nav className="heif-box-path" aria-label={english ? "Box hierarchy" : "块层级"}>
          {path.map((node, depth) => <React.Fragment key={node.box.offset}>
            {depth > 0 && <span aria-hidden="true">/</span>}
            {node === entry ? <code aria-current="location">{node.box.type}</code>
              : <AButton variant="text" onClick={() => openRelated(node)}>{node.box.type}</AButton>}
          </React.Fragment>)}
        </nav>
        {linkedFrom && <AButton variant="text" className="heif-item-back" onClick={() => openRelated(linkedFrom)}>
          {english ? "Back to " : "返回 "}{linkedFrom.box.type} · {hex(linkedFrom.box.offset)}
        </AButton>}
        <HeifBoxDetails key={entry.box.offset} entry={entry} source={source} stem={stem} offset={offset} t={t} english={english}
          items={items} onSelectItem={record => openRelated(record, true)}
          childPage={childPages[entry.box.offset] ?? 0}
          onChildPage={next => setChildPages(old => ({ ...old, [entry.box.offset]: next }))}
          onSelectChild={openRelated} />
      </>}
    </Modal>
  </section>;
}

function HeifBoxDetails({ entry, source, stem, offset, childPage, onChildPage, onSelectChild, items, onSelectItem, t, english }: {
  entry: Entry; source: Source; stem: string; offset: number | null; childPage: number; onChildPage: (page: number) => void;
  onSelectChild: (entry: Entry) => void; items?: ReadonlyMap<number, Entry | null>;
  onSelectItem: (entry: Entry) => void; t: Translation; english: boolean;
}) {
  const { box, parent, children, issues } = entry;
  const save = (start: number, suffix: string) => downloadBlob(`${stem}-${box.type.trim()}-${hex(box.offset)}${suffix}.bin`,
    source.file.slice(start, box.end, "application/octet-stream"));
  const kind = box.toEof ? (english ? "Through EOF" : "延伸至文件末尾") : source.bytes[box.offset + 3] === 1 &&
    source.bytes[box.offset] === 0 && source.bytes[box.offset + 1] === 0 && source.bytes[box.offset + 2] === 0 ? "64 bit" : "32 bit";
  const fields = readHeifBoxFields(source.bytes, box, parent?.box);
  const linkedItems = [...new Set([fields?.itemId, fields?.fromItem, ...(fields?.toItems ?? [])])].flatMap(id => {
    const item = id === undefined ? undefined : items?.get(id);
    return item && item !== entry ? [{ id, item }] : [];
  });
  const facts: Array<[string, string]> = [
    [english ? "Original file range" : "原始文件范围", range(box.offset, box.end)],
    [english ? "Size field" : "长度字段", kind],
    [english ? "Header" : "块头", range(box.offset, box.dataOffset)],
    [english ? "Payload" : "载荷", box.end === box.dataOffset ? "0 B" : `${range(box.dataOffset, box.end)} · ${formatBytes(box.end - box.dataOffset)}`],
  ];
  if (fields?.identifier) facts.push(["UUID", fields.identifier]);
  if (fields?.width !== undefined) facts.push([english ? "Spatial extent" : "像素尺寸", `${fields.width} × ${fields.height}`]);
  if (fields?.itemId !== undefined) facts.push([english ? "Item ID" : "项目 ID", String(fields.itemId)]);
  if (fields?.itemType) facts.push([english ? "Item type" : "项目类型", fields.itemType]);
  if (fields?.name) facts.push([english ? "Item name" : "项目名", fields.name]);
  if (fields?.handler) facts.push([english ? "Handler type" : "处理器类型", fields.handler]);
  if (fields?.fromItem !== undefined) {
    facts.push([english ? "Source item ID" : "来源项目 ID", String(fields.fromItem)]);
    facts.push([english ? "Target item IDs" : "目标项目 ID",
      (fields.toItems?.join(", ") || "–") + ((fields.referenceCount ?? 0) > 64 ? ` … (${fields.referenceCount})` : "")]);
  }

  return <>
    <InfoTable rows={facts} />
    {linkedItems.length > 0 && <nav className="button-row compact-buttons heif-item-links" aria-label={english ? "Linked items" : "关联项目"}>
      {linkedItems.map(({ id, item }) => <AButton key={id} variant="outlined" onClick={() => onSelectItem(item)}>
        {english ? "Item" : "项目"} #{id}
      </AButton>)}
    </nav>}
    {issues.map((issue, index) => <p className="analysis-text-warn" key={index}>
      {"problem" in issue ? issueText(issue.problem, english) : (english
        ? `Declared ${issue.declaredChildren} children · found ${issue.parsedChildren}`
        : `声明 ${issue.declaredChildren} 个子块 · 找到 ${issue.parsedChildren} 个`)}
    </p>)}
    {children.length > 0 && <section className="heif-box-children" aria-label={english ? "Child boxes" : "子块"}>
      <div className="heif-box-navigation">
        <strong>{english ? "Child boxes" : "子块"} ({children.length.toLocaleString()})</strong>
        <ImageResultPages t={t} page={childPage} count={Math.ceil(children.length / CHILD_PAGE_SIZE)} scope={children} onChange={onChildPage} />
      </div>
      <ul>
        {children.slice(childPage * CHILD_PAGE_SIZE, (childPage + 1) * CHILD_PAGE_SIZE).map(child => <li key={child.box.offset}>
          <AButton variant="text" onClick={() => onSelectChild(child)}>
            <code>{child.box.type}</code><span>{hex(child.box.offset)}</span>
          </AButton>
        </li>)}
      </ul>
    </section>}
    <ImageByteRange bytes={source.bytes} offset={box.offset} endOffset={box.end} targetOffset={offset}
      label={english ? "Original box bytes" : "数据块原始字节"} english={english} t={t}
      actions={<>
        <AButton variant="outlined" onClick={() => save(box.offset, "")}>{english ? "Save full box" : "保存完整数据块"}</AButton>
        {box.end > box.dataOffset && <AButton variant="text" onClick={() => save(box.dataOffset, "-payload")}>
          {english ? "Save payload" : "保存载荷"}
        </AButton>}
      </>} />
  </>;
}
