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

import { Pagination } from "antd";
import React from "react";
import { AButton, ASelect, InfoTable, PanelTitle, ResponsiveDataTable } from "../../components/ui";
import { copyText } from "../../utils/clipboard";
import { downloadBlob, downloadJsonFile, formatBytes } from "../../utils/files";
import { sqliteHexDump } from "./analyzer";
import type { SqliteForensicAnalysis, SqlitePageInfo, SqlitePageKind } from "./forensic";
import type { SqliteShmInspection } from "./shm";
import { compareSqliteWalPageBytes, sqliteWalAdjacentPageFrames, sqliteWalTransactions } from "./wal";

const ROWS_PER_PAGE = 50;
const pageKindLabels: Record<SqlitePageKind, string> = {
  "database-header": "数据库首页",
  "table-interior": "表内部页",
  "table-leaf": "表叶子页",
  "index-interior": "索引内部页",
  "index-leaf": "索引叶子页",
  "freelist-trunk": "空闲链表主干页",
  "freelist-leaf": "空闲页",
  empty: "空页",
  unknown: "未识别页"
};

function pageKindLabel(kind: SqlitePageKind, english: boolean) {
  return english ? kind.replace(/-/g, " ") : pageKindLabels[kind];
}

function formatFileOffset(offset: number) {
  return `0x${offset.toString(16).toUpperCase()}`;
}

function pageSourceLabel(walFrame: number | null, english: boolean) {
  return walFrame ? `WAL #${walFrame}` : english ? "Main database" : "主数据库";
}

function visibleRows<T>(rows: readonly T[], index: number) {
  const start = index * ROWS_PER_PAGE;
  return rows.slice(start, start + ROWS_PER_PAGE);
}

function ForensicPagination({ label, count, index, onChange }: {
  label: string;
  count: number;
  index: number;
  onChange: (index: number) => void;
}) {
  if (count <= ROWS_PER_PAGE) return null;
  const first = index * ROWS_PER_PAGE + 1;
  const last = Math.min(first + ROWS_PER_PAGE - 1, count);
  return <div className="sqlite-forensic-pagination">
    <span role="status">{first.toLocaleString()}–{last.toLocaleString()} / {count.toLocaleString()}</span>
    <Pagination simple current={index + 1} total={count} pageSize={ROWS_PER_PAGE}
      showSizeChanger={false} onChange={(page) => onChange(page - 1)} aria-label={label} />
  </div>;
}

function ForensicJump({ label, max, english, onJump }: {
  label: string;
  max: number;
  english: boolean;
  onJump: (value: number) => void;
}) {
  const id = React.useId();
  const input = React.useRef<HTMLInputElement>(null);
  const [value, setValue] = React.useState("");
  const [invalid, setInvalid] = React.useState(false);
  const jump = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const text = value.trim();
    const number = /^[0-9]+$/.test(text) ? Number(text) : NaN;
    if (!Number.isSafeInteger(number) || number < 1 || number > max) {
      setInvalid(true);
      input.current?.focus();
      return;
    }
    setInvalid(false);
    onJump(number);
  };
  return <form className="sqlite-forensic-jump" aria-label={label} onSubmit={jump}>
    <label htmlFor={id}>{label}</label>
    <input ref={input} id={id} className="text-input" inputMode="numeric" autoComplete="off" value={value}
      aria-invalid={invalid} aria-describedby={invalid ? `${id}-error` : undefined}
      onChange={(event) => { setValue(event.currentTarget.value); setInvalid(false); }} />
    <AButton htmlType="submit" variant="outlined">{english ? "Go" : "跳转"}</AButton>
    {invalid && <span id={`${id}-error`} role="alert" className="analysis-text-warn">
      {english ? `Enter a number from 1 to ${max.toLocaleString()}.` : `请输入 1 至 ${max.toLocaleString()} 之间的整数。`}
    </span>}
  </form>;
}

function revealTableRow(container: HTMLDivElement | null, target: number | null) {
  const scroll = container?.querySelector<HTMLElement>(".table-scroll");
  if (!scroll) return;
  const row = target == null ? null : scroll.querySelector(`[data-forensic-row="${target}"]`)?.closest("tr");
  if (!row) {
    scroll.scrollTop = 0;
    return;
  }
  const bounds = scroll.getBoundingClientRect();
  const position = row.getBoundingClientRect();
  const header = scroll.querySelector("thead")?.getBoundingClientRect().height ?? 0;
  if (position.top < bounds.top + header || position.bottom > bounds.bottom) {
    scroll.scrollTop += position.top - bounds.top - header;
  }
}

function focusSection(section: HTMLElement | null) {
  requestAnimationFrame(() => {
    section?.scrollIntoView({ block: "start" });
    section?.focus({ preventScroll: true });
  });
}

export function SqliteForensicPanel({ analysis, shm, shmHeader, english, readWalFrame }: {
  analysis: SqliteForensicAnalysis;
  shm?: SqliteShmInspection | null;
  shmHeader?: Uint8Array;
  english: boolean;
  readWalFrame?: (index: number) => Uint8Array | null;
}) {
  const [pageFilter, setPageFilter] = React.useState<SqlitePageKind | "all">("all");
  const [pageIndex, setPageIndex] = React.useState(0);
  const [frameIndex, setFrameIndex] = React.useState(0);
  const [transactionIndex, setTransactionIndex] = React.useState(0);
  const [recordIndex, setRecordIndex] = React.useState(0);
  const [fragmentIndex, setFragmentIndex] = React.useState(0);
  const [selectedPage, setSelectedPage] = React.useState<number | null>(analysis.pages[0]?.pageNumber ?? null);
  const [selectedFrame, setSelectedFrame] = React.useState<number | null>(null);
  const pageSection = React.useRef<HTMLElement>(null);
  const walSection = React.useRef<HTMLElement>(null);
  const pageTable = React.useRef<HTMLDivElement>(null);
  const walTable = React.useRef<HTMLDivElement>(null);
  const groups = React.useMemo(() => {
    const byKind = new Map<SqlitePageKind, SqlitePageInfo[]>();
    for (const page of analysis.pages) {
      const group = byKind.get(page.kind);
      if (group) group.push(page);
      else byKind.set(page.kind, [page]);
    }
    return byKind;
  }, [analysis.pages]);
  const filteredPages = pageFilter === "all" ? analysis.pages : groups.get(pageFilter) ?? [];
  const frames = analysis.wal?.frames ?? [];
  const transactions = React.useMemo(() => sqliteWalTransactions(analysis.wal?.frames ?? []), [analysis.wal]);
  const frameDetail = selectedFrame === null ? undefined : frames[selectedFrame - 1];
  const payload = frameDetail ? readWalFrame?.(frameDetail.index) : null;
  const selectedPageInfo = selectedPage == null ? undefined : analysis.pages[selectedPage - 1];
  const adjacent = React.useMemo(() => frameDetail?.valid ? sqliteWalAdjacentPageFrames(frames, frameDetail) : null, [frames, frameDetail]);
  const previousPayload = adjacent?.previous ? readWalFrame?.(adjacent.previous.index) : null;
  const comparison = payload && previousPayload ? compareSqliteWalPageBytes(previousPayload, payload) : null;


  React.useEffect(() => {
    setPageFilter("all");
    setPageIndex(0);
    setFrameIndex(0);
    setTransactionIndex(0);
    setRecordIndex(0);
    setFragmentIndex(0);
    setSelectedPage(analysis.pages[0]?.pageNumber ?? null);
    setSelectedFrame(null);
  }, [analysis]);

  React.useLayoutEffect(() => revealTableRow(pageTable.current, selectedPage), [filteredPages, pageIndex, selectedPage]);
  React.useLayoutEffect(() => revealTableRow(walTable.current, selectedFrame), [analysis.wal, frameIndex, selectedFrame]);

  const filterPages = (filter: SqlitePageKind | "all") => {
    const filtered = filter === "all" ? analysis.pages : groups.get(filter) ?? [];
    setPageFilter(filter);
    setPageIndex(0);
    setSelectedPage(filtered[0]?.pageNumber ?? null);
  };
  const jumpToPage = (number: number) => {
    const page = analysis.pages[number - 1];
    if (!page) return;
    let index = number - 1;
    if (pageFilter === page.kind) index = filteredPages.findIndex((candidate) => candidate.pageNumber === number);
    else if (pageFilter !== "all") setPageFilter("all");
    if (number === selectedPage) revealTableRow(pageTable.current, number);
    setPageIndex(Math.floor(index / ROWS_PER_PAGE));
    setSelectedPage(number);
  };
  const jumpToFrame = (number: number) => {
    if (!frames[number - 1]) return;
    if (number === selectedFrame) revealTableRow(walTable.current, number);
    setFrameIndex(Math.floor((number - 1) / ROWS_PER_PAGE));
    setSelectedFrame(number);
  };
  const openPage = (number: number) => {
    jumpToPage(number);
    focusSection(pageSection.current);
  };
  const openFrame = (number: number) => {
    jumpToFrame(number);
    focusSection(walSection.current);
  };
  const sourceCell = (frame: number | null) => frame
    ? <AButton variant="text" onClick={() => openFrame(frame)}>{pageSourceLabel(frame, english)}</AButton>
    : <span className="sqlite-source-badge">{pageSourceLabel(null, english)}</span>;

  const fileOffsetLabel = english ? "File offset" : "文件偏移";
  const replayedWal = Boolean(analysis.wal?.info.committedFrames);
  const pageMapLabel = english ? "Page map" : "页面分布";
  const walFramesLabel = english ? "WAL frames" : "WAL 帧";
  const recoveryLabel = english ? "Recovered SQLite records" : "SQLite 残留记录恢复";
  const fragmentsLabel = english ? "Free-space text fragments" : "空闲区文本片段";
  return <div className="sqlite-forensic-workspace">
    <div className="tool-panel wide-panel sqlite-forensic-summary-panel">
      <div className="panel-heading-row"><PanelTitle title={english ? "Database pages" : "数据库页面"} /><span className="status-pill">{analysis.pages.length} {english ? "pages" : "页"}</span></div>
      <InfoTable rows={[
        [english ? "Page size" : "页大小", formatBytes(analysis.header.pageSize)],
        [replayedWal ? (english ? "Pages after WAL replay" : "WAL 合并后页数") : (english ? "Pages in file" : "文件页数"), String(analysis.header.filePages)],
        [english ? "Pages in header" : "头部记录页数", String(analysis.header.headerPages)],
        [english ? "Freelist pages" : "空闲页数", String(analysis.header.freelistPages)],
        [english ? "Encoding" : "编码", analysis.header.encoding],
        [english ? "Change counter" : "修改计数", String(analysis.header.changeCounter)],
        [english ? "Schema cookie" : "Schema Cookie", String(analysis.header.schemaCookie)],
        [english ? "User version" : "User Version", String(analysis.header.userVersion)],
        [english ? "Application ID" : "Application ID", `0x${analysis.header.applicationId.toString(16).padStart(8, "0").toUpperCase()}`]
      ]} />
    </div>

    {analysis.walError && <div className="tool-panel wide-panel sqlite-forensic-wal-panel">
      <div className="panel-heading-row"><PanelTitle title={english ? "WAL" : "WAL 文件"} /><span className="status-pill danger">{english ? "Unavailable" : "不可用"}</span></div>
      <div className="empty-state error-state">{analysis.walError}</div>
    </div>}

    {shm && <section className="tool-panel wide-panel sqlite-forensic-shm-panel">
      <div className="panel-heading-row">
        <PanelTitle title={english ? "SHM / WAL index" : "SHM／WAL 索引"} />
        <div className="sqlite-visual-actions">
          <AButton variant="outlined" onClick={() => downloadJsonFile("sqlite-shm-inspection.json", shm)}>
            {english ? "Export inspection" : "导出校验报告"}
          </AButton>
          {Boolean(shmHeader?.byteLength) && <AButton variant="outlined" onClick={() => downloadBlob(
            "sqlite-shm-header.bin", new Blob([new Uint8Array(shmHeader!)], { type: "application/octet-stream" }),
          )}>{english ? `Save first ${shmHeader!.length} bytes` : `保存前 ${shmHeader!.length} 字节`}</AButton>}
        </div>
      </div>
      <InfoTable rows={[
        [english ? "Source file" : "来源文件", shm.name],
        [english ? "File size" : "文件大小", formatBytes(shm.size)],
        [english ? "Verification" : "校验", ({
          "invalid-header": english ? "Invalid or incomplete WAL-index header" : "WAL 索引头无效或不完整",
          "header-copies-differ": english ? "Header copies differ or one failed validation" : "两份头部不一致或其中一份未通过校验",
          "header-only": english ? "Header verified; no validated WAL to compare" : "头部校验通过，当前没有可比对的有效 WAL",
          "wal-disagrees": english ? "Header verified; WAL metadata differs" : "头部校验通过，与 WAL 元数据不一致",
          "wal-agrees": english ? "Header and WAL commit metadata agree" : "头部与 WAL 提交元数据一致",
        })[shm.status]],
        ...(shm.headerChecksums ? shm.headerChecksums.map((valid, index): [string, string] => [
          english ? `Header copy ${index + 1}` : `头部副本 ${index + 1}`,
          valid ? (english ? "Checksum verified" : "校验通过") : (english ? "Validation failed" : "未通过校验"),
        ]) : []),
        ...(shm.byteOrder ? [
          [english ? "Byte order" : "字节序", shm.byteOrder === "little" ? (english ? "Little-endian" : "小端") : (english ? "Big-endian" : "大端")],
          [english ? "Page size" : "页大小", shm.pageSize ? formatBytes(shm.pageSize) : "—"],
          [english ? "Change counter" : "修改计数", String(shm.changeCounter ?? "—")],
          [english ? "Last commit frame" : "最后提交帧", String(shm.lastCommitFrame)],
          [english ? "Database pages" : "数据库页数", String(shm.databasePages)],
          [english ? "Backfilled frames" : "已回写帧数", String(shm.checkpointedFrames)],
          [english ? "Attempted backfill" : "尝试回写帧数", String(shm.attemptedCheckpointFrames)],
        ] as Array<[string, string]> : []),
      ]} />
      <p className="forensic-inline-note">{english
        ? "SHM supplies index and checkpoint metadata. Replay is based on validated WAL commits."
        : "SHM 提供索引和检查点信息。数据库重放依据通过校验的 WAL 提交。"}</p>
    </section>}

    <section ref={pageSection} tabIndex={-1} aria-label={pageMapLabel} className="tool-panel wide-panel sqlite-forensic-pages-panel">
      <PanelTitle title={pageMapLabel} />
      <div className="sqlite-forensic-controls">
        <ASelect className="sqlite-forensic-page-filter" aria-label={english ? "Filter page type" : "筛选页面类型"}
          value={pageFilter} onChange={filterPages}
          options={[
            { value: "all", label: english ? "All page types" : "全部页面" },
            ...Array.from(groups.keys(), (kind) => ({ value: kind, label: pageKindLabel(kind, english) }))
          ]} />
        {analysis.pages.length > 0 && <ForensicJump label={english ? "Database page number" : "数据库页号"}
          max={analysis.pages.length} english={english} onJump={jumpToPage} />}
      </div>
      <div className="sqlite-forensic-page-layout">
        <div className="sqlite-forensic-page-scroll" ref={pageTable}>
          <ForensicPagination label={pageMapLabel} count={filteredPages.length} index={pageIndex} onChange={(index) => {
            setPageIndex(index);
            setSelectedPage(filteredPages[index * ROWS_PER_PAGE]?.pageNumber ?? null);
          }} />
          {filteredPages.length ? <ResponsiveDataTable label={pageMapLabel}
            headings={[english ? "Page" : "页号", english ? "Source" : "来源", english ? "Type" : "类型",
              english ? "Cells" : "单元格", english ? "Free" : "空闲空间", fileOffsetLabel]}
            pagination={{ first: pageIndex * ROWS_PER_PAGE, total: filteredPages.length }}
            rows={visibleRows(filteredPages, pageIndex).map((page) => ({
              key: page.pageNumber,
              cells: [
                <AButton variant="text" aria-pressed={selectedPage === page.pageNumber}
                  data-forensic-row={page.pageNumber} onClick={() => setSelectedPage(page.pageNumber)}>{page.pageNumber}</AButton>,
                sourceCell(page.walFrame),
                pageKindLabel(page.kind, english), page.cellCount ?? "--",
                page.freeBytes ? formatBytes(page.freeBytes) : "--", <code>{formatFileOffset(page.fileOffset)}</code>
              ]
            }))} /> : <div className="empty-state">{english ? "No database pages to display." : "没有可显示的数据库页。"}</div>}
        </div>
        {selectedPageInfo && <div className="sqlite-forensic-page-detail">
          <strong>{english ? `Page ${selectedPageInfo.pageNumber}` : `第 ${selectedPageInfo.pageNumber} 页`}</strong>
          <InfoTable rows={[
            [english ? "Type" : "类型", pageKindLabel(selectedPageInfo.kind, english)],
            [english ? "Source" : "来源", pageSourceLabel(selectedPageInfo.walFrame, english)],
            [fileOffsetLabel, formatFileOffset(selectedPageInfo.fileOffset)],
            ...(selectedPageInfo.source === "wal" ? [[english ? "Merged database offset" : "合并库偏移", formatFileOffset(selectedPageInfo.offset)] as [string, string]] : []),
            [english ? "Cells" : "单元格", String(selectedPageInfo.cellCount ?? "--")],
            [english ? "Free space" : "空闲空间", selectedPageInfo.freeBytes ? formatBytes(selectedPageInfo.freeBytes) : "--"],
            [english ? "First freeblock" : "首个 Freeblock", selectedPageInfo.firstFreeblock == null ? "--" : String(selectedPageInfo.firstFreeblock)],
            [english ? "Content offset" : "内容区偏移", selectedPageInfo.contentOffset == null ? "--" : String(selectedPageInfo.contentOffset)]
          ]} />
        </div>}
      </div>
    </section>

    {transactions.length > 0 && <section className="tool-panel wide-panel sqlite-wal-transactions">
      <div className="panel-heading-row"><PanelTitle title={english ? "WAL transactions" : "WAL 提交事务"} />
        <span className="status-pill">{transactions.length.toLocaleString()}</span></div>
      <ForensicPagination label={english ? "WAL transactions" : "WAL 提交事务"} count={transactions.length} index={transactionIndex} onChange={setTransactionIndex} />
      <ResponsiveDataTable headings={[english ? "Transaction" : "事务", english ? "Frame range" : "帧范围",
        english ? "Distinct pages written" : "写入的不同页", english ? "Database pages after commit" : "提交后数据库页数",
        english ? "Commit frame" : "提交帧"]}
        pagination={{ first: transactionIndex * ROWS_PER_PAGE, total: transactions.length }}
        rows={visibleRows(transactions, transactionIndex).map((transaction, index) => ({
          key: transaction.commitFrame,
          cells: [transactionIndex * ROWS_PER_PAGE + index + 1, `${transaction.firstFrame}–${transaction.commitFrame}`,
            transaction.distinctPages, transaction.pages,
            <AButton variant="text" onClick={() => openFrame(transaction.commitFrame)}>{`#${transaction.commitFrame}`}</AButton>],
        }))} />
    </section>}

    {analysis.wal && <section ref={walSection} tabIndex={-1} aria-label={walFramesLabel} className="tool-panel wide-panel sqlite-forensic-wal-panel sqlite-forensic-frames-panel">
      <div className="panel-heading-row"><PanelTitle title={walFramesLabel} /><span className="status-pill">
        {english ? `${analysis.wal.info.committedFrames} committed / ${analysis.wal.info.frames}` : `已提交 ${analysis.wal.info.committedFrames} / ${analysis.wal.info.frames}`}
      </span></div>
      <div className="sqlite-forensic-wal-scroll" ref={walTable}>
        <div className="sqlite-forensic-controls">
          {frames.length > 0 && <ForensicJump label={english ? "WAL frame number" : "WAL 帧号"}
            max={frames.length} english={english} onJump={jumpToFrame} />}
          <ForensicPagination label={walFramesLabel} count={frames.length} index={frameIndex}
            onChange={(index) => { setFrameIndex(index); setSelectedFrame(null); }} />
        </div>
        {frames.length ? <ResponsiveDataTable label={walFramesLabel}
          headings={[english ? "Frame" : "帧", english ? "Page" : "页号", english ? "State" : "状态",
            english ? "Database pages" : "提交页数", english ? "Frame header offset" : "帧头偏移"]}
          pagination={{ first: frameIndex * ROWS_PER_PAGE, total: frames.length }}
          rows={visibleRows(frames, frameIndex).map((frame) => ({
            key: frame.index,
            cells: [
              <button type="button" className="forensic-record-link" data-forensic-row={frame.index}
                aria-current={selectedFrame === frame.index ? "true" : undefined}
                onClick={() => jumpToFrame(frame.index)}>{frame.index}</button>,
              frame.pageNumber > 0 && frame.pageNumber <= analysis.pages.length
                ? <AButton variant="text" aria-label={english ? `Show current database page ${frame.pageNumber}` : `查看当前数据库第 ${frame.pageNumber} 页`}
                    onClick={() => openPage(frame.pageNumber)}>{frame.pageNumber}</AButton> : frame.pageNumber || "--",
              !frame.valid ? (english ? `Invalid: ${frame.reason}` : `无效：${frame.reason}`)
                : frame.latestForPage ? (english ? "Committed · active" : "已提交 · 当前生效")
                  : frame.committed ? (english ? "Committed · historical" : "已提交 · 历史帧") : (english ? "Not committed" : "未提交"),
              frame.commitPages || "--", <code>{formatFileOffset(frame.offset)}</code>
            ]
          }))} /> : <div className="empty-state">{english ? "No complete WAL frames." : "没有完整的 WAL 帧。"}</div>}
      </div>
      {frames.length < analysis.wal.info.frames && <p className="forensic-inline-note">
        {english ? `Frames after #${frames.length} are outside the verified prefix.` : `第 ${frames.length} 帧之后未继续校验。`}
      </p>}
      {analysis.wal.trailingBytes > 0 && <p className="forensic-inline-note">
        {english ? `${analysis.wal.trailingBytes} trailing bytes do not form a complete frame.` : `末尾 ${analysis.wal.trailingBytes} 字节不足一帧。`}
      </p>}
      {frameDetail && <div className="sqlite-wal-frame-detail">
        <div className="panel-heading-row">
          <PanelTitle title={english ? `Original WAL frame #${frameDetail.index}` : `原始 WAL 帧 #${frameDetail.index}`} />
          {payload && <AButton variant="outlined" onClick={() => downloadBlob(
            `wal-frame-${frameDetail.index}-page-${frameDetail.pageNumber}.bin`,
            new Blob([new Uint8Array(payload)], { type: "application/octet-stream" })
          )}>{english ? "Save page bytes" : "保存页原始字节"}</AButton>}
        </div>
        <InfoTable rows={[[english ? "Frame header offset" : "帧头偏移", formatFileOffset(frameDetail.offset)],
          [english ? "Page payload offset" : "页内容偏移", formatFileOffset(frameDetail.offset + 24)],
          [english ? "Page number" : "页号", String(frameDetail.pageNumber)]]} />
        {adjacent && (adjacent.previous || adjacent.next) && <div className="sqlite-wal-page-comparison">
          <div className="sqlite-visual-actions">
            {adjacent.previous && <AButton variant="outlined" onClick={() => openFrame(adjacent.previous!.index)}>
              {english ? `Previous frame for this page #${adjacent.previous.index}` : `同页上一帧 #${adjacent.previous.index}`}
            </AButton>}
            {adjacent.next && <AButton variant="outlined" onClick={() => openFrame(adjacent.next!.index)}>
              {english ? `Next frame for this page #${adjacent.next.index}` : `同页下一帧 #${adjacent.next.index}`}
            </AButton>}
          </div>
          {comparison && adjacent.previous && <details key={frameDetail.index}>
            <summary>{english ? `${comparison.changed} changed bytes since frame #${adjacent.previous.index}`
              : `与第 ${adjacent.previous.index} 帧相比，${comparison.changed} 字节不同`}</summary>
            {comparison.bytes.length > 0 && <>
              {comparison.changed > comparison.bytes.length && <p className="forensic-inline-note">
                {english ? "First 64 changes. Save the original pages for a full comparison." : "显示前 64 个差异。可保存两帧的原始页做完整比对。"}
              </p>}
              <ResponsiveDataTable headings={[english ? "Page offset" : "页内偏移", english ? "Previous" : "上一帧", english ? "Current" : "当前帧"]}
                rows={comparison.bytes.map(({ offset, previous, current }) => ({
                  key: offset, cells: [formatFileOffset(offset), `0x${previous.toString(16).padStart(2, "0")}`, `0x${current.toString(16).padStart(2, "0")}`],
                }))} />
            </>}
          </details>}
        </div>}
        {payload && <details><summary>{english ? "Hex preview (first 256 bytes)" : "十六进制预览（前 256 字节）"}</summary>
          <pre className="result-box">{sqliteHexDump(payload, 256)}</pre>
        </details>}
      </div>}
    </section>}

    <div className="tool-panel wide-panel sqlite-forensic-recovery-panel">
      <div className="panel-heading-row"><PanelTitle title={recoveryLabel} /><span className="status-pill">{analysis.recoveredRecords.length}</span></div>
      <ForensicPagination label={recoveryLabel} count={analysis.recoveredRecords.length} index={recordIndex} onChange={setRecordIndex} />
      {analysis.recoveredRecords.length ? <div key={recordIndex} className="table-scroll sqlite-forensic-recovery-scroll">
        <table className="data-table sqlite-forensic-table">
          <thead><tr><th>{english ? "Confidence" : "可信度"}</th><th>{english ? "Page" : "页号"}</th><th>{english ? "Source" : "来源"}</th><th>{fileOffsetLabel}</th><th>{english ? "Area" : "区域"}</th><th>{english ? "Mode" : "恢复方式"}</th><th>rowid</th><th>{english ? "Candidate table" : "候选表"}</th><th>Overflow</th><th>{english ? "Values" : "字段值"}</th></tr></thead>
          <tbody>{visibleRows(analysis.recoveredRecords, recordIndex).map((record, index) => {
            const values = record.values.map((value, valueIndex) => `${valueIndex + 1}:${value.kind}=${value.value}`).join(" | ");
            const candidates = record.tableCandidates.length ? record.tableCandidates.map((candidate) => `${candidate.table} (${candidate.score}%)`).join(", ") : "--";
            return <tr key={index} title={record.notes.join(" ")}>
              <td><span className={`status-pill ${record.confidence === "high" ? "success" : record.confidence === "low" ? "danger" : ""}`}>{record.confidence}</span></td>
              <td>{record.pageNumber}</td><td>{sourceCell(record.walFrame)}</td><td><code>{formatFileOffset(record.fileOffset)}</code></td>
              <td>{record.area}</td><td>{record.recovery}</td><td>{record.rowid ?? "--"}</td><td>{candidates}</td>
              <td>{record.overflowPages.length ? `${record.overflowPages.join(", ")} · ${formatBytes(record.overflowBytes)}` : "--"}</td>
              <td><button className="sqlite-fragment-copy" type="button" title={values} onClick={() => void copyText(values)}>{values}</button></td>
            </tr>;
          })}</tbody>
        </table>
      </div> : <div className="empty-state">{english ? "No SQLite record-shaped residue passed the conservative recovery checks." : "未发现通过保守校验的 SQLite 记录型残留。"}</div>}
      <div className="forensic-inline-note">{english ? "Recovered rows are candidates, not authoritative live records. Freeblock headers may overwrite deleted-cell prefixes; payload-only recovery therefore cannot restore rowid and table names are ranked from live schema affinity." : "恢复结果属于候选证据，不等同于当前有效记录。Freeblock 头可能覆盖已删除 Cell 的前缀，因此仅 Payload 恢复无法还原 rowid；候选表依据当前 Schema 的列数与类型亲和度排序。"}</div>
    </div>

    <div className="tool-panel wide-panel sqlite-forensic-fragment-panel">
      <div className="panel-heading-row"><PanelTitle title={fragmentsLabel} /><span className="status-pill">{analysis.fragments.length}</span></div>
      <ForensicPagination label={fragmentsLabel} count={analysis.fragments.length} index={fragmentIndex} onChange={setFragmentIndex} />
      {analysis.fragments.length ? <div key={fragmentIndex} className="table-scroll sqlite-forensic-fragment-scroll">
        <table className="data-table sqlite-forensic-table">
          <thead><tr><th>{english ? "Page" : "页号"}</th><th>{fileOffsetLabel}</th><th>{english ? "Source" : "来源"}</th><th>{english ? "Area" : "区域"}</th><th>{english ? "Encoding" : "编码"}</th><th>{english ? "Fragment" : "片段"}</th></tr></thead>
          <tbody>{visibleRows(analysis.fragments, fragmentIndex).map((fragment, index) => <tr key={index}>
            <td>{fragment.pageNumber}</td><td><code>{formatFileOffset(fragment.fileOffset)}</code></td><td>{sourceCell(fragment.walFrame)}</td>
            <td>{fragment.area}</td><td>{fragment.encoding}</td><td><button className="sqlite-fragment-copy" type="button" title={fragment.text} onClick={() => void copyText(fragment.text)}>{fragment.text}</button></td>
          </tr>)}</tbody>
        </table>
      </div> : <div className="empty-state">{english ? "No printable fragments found in the scanned free space." : "扫描的空闲区域中未发现可打印文本片段。"}</div>}
    </div>
  </div>;
}
