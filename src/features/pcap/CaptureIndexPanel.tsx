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
import type { Translation } from "../../i18n";
import { evidenceReaderFromBlob } from "../../core/evidence/reader";
import { AButton, ALinearProgress, InfoTable, ToolPanelHeader } from "../../components/ui";
import { ErrorNotice } from "../../components/AnalysisNotice";
import { PageJump } from "../../components/PageJump";
import { downloadBlob, downloadJsonFile, formatBytes } from "../../utils/files";
import { runWorkerTask } from "../../utils/workerTask";
import type { CaptureIndexOperation, CaptureIndexRequest, CaptureIndexResult } from "../../workers/pcapIndex.worker";
import { PacketInspector } from "./PacketInspector";
import { FrameJumpForm } from "./FrameJumpForm";
import { capturePcapSource, restorePcapSource, revealPcapFrame, revealPcapPage, type PcapSourcePosition } from "./frameNavigation";
import {
  CAPTURE_PAGE_SIZE, captureFramePageCsv, readCaptureFrameRange,
  type CaptureFrameFilter, type CaptureFrameIndex, type CaptureFrameScanProgress, type CaptureFrameSelection, type IndexedFrame,
} from "./frameIndex";

function timestamp(value: number | null) {
  return value == null ? "--" : new Date(value).toISOString();
}

type RunningTask = { kind: "filter" | "csv"; progress: CaptureFrameScanProgress };
type TaskNotice = { kind: "filterCancelled" | "exportCancelled" } | { kind: "exported"; count: number };

function parseFrameBound(value: string, fallback: number) {
  const trimmed = value.normalize("NFKC").trim();
  return !trimmed ? fallback : /^\d+$/.test(trimmed) ? Number(trimmed) : NaN;
}

export function CaptureIndexPanel({ file, index, t, active }: { file: File; index: CaptureFrameIndex; t: Translation; active: boolean }) {
  const reader = React.useMemo(() => evidenceReaderFromBlob(file), [file]);
  const allFrames = React.useMemo<CaptureFrameSelection>(() => ({
    filter: { first: 1, last: index.frameCount },
    count: index.frameCount,
  }), [index.frameCount]);
  const [selection, setSelection] = React.useState<CaptureFrameSelection | null>(null);
  const scope = selection ?? allFrames;
  const [page, setPage] = React.useState(0);
  const pageCount = Math.ceil(scope.count / CAPTURE_PAGE_SIZE);
  const pageStart = page * CAPTURE_PAGE_SIZE;
  const pageLength = Math.max(0, Math.min(CAPTURE_PAGE_SIZE, scope.count - pageStart));
  const [selectedNo, setSelectedNo] = React.useState(1);
  const [focusedNo, setFocusedNo] = React.useState<number | null>(null);
  const [detailSource, setDetailSource] = React.useState<PcapSourcePosition | null>(null);
  const [loaded, setLoaded] = React.useState<{ scope: CaptureFrameSelection; page: number; frames: IndexedFrame[] } | null>(null);
  const [pageError, setPageError] = React.useState("");
  const [filterError, setFilterError] = React.useState("");
  const [taskError, setTaskError] = React.useState("");
  const [running, setRunning] = React.useState<RunningTask | null>(null);
  const [notice, setNotice] = React.useState<TaskNotice | null>(null);
  const taskController = React.useRef<AbortController | null>(null);
  const filterForm = React.useRef<HTMLFormElement>(null);
  const [navigation, setNavigation] = React.useState<{ no: number; kind: "frame" | "page" } | null>(null);
  const lastNavigation = React.useRef<typeof navigation>(null);
  const frameButton = React.useRef<HTMLButtonElement>(null);
  const scroller = React.useRef<HTMLDivElement>(null);
  const pager = React.useRef<HTMLElement>(null);
  const panel = React.useRef<HTMLElement>(null);
  const detail = React.useRef<HTMLElement>(null);
  const keyboardHelpId = React.useId();
  const run = React.useCallback((operation: CaptureIndexOperation, signal: AbortSignal, onProgress?: (progress: CaptureFrameScanProgress) => void) =>
    runWorkerTask<CaptureIndexRequest, CaptureIndexResult, CaptureFrameScanProgress>({
      createWorker: () => new Worker(new URL("../../workers/pcapIndex.worker.ts", import.meta.url), { type: "module" }),
      request: { ...operation, file, index },
      signal, onProgress,
    }), [file, index]);

  React.useLayoutEffect(() => () => taskController.current?.abort(), [active, file, index]);
  React.useEffect(() => {
    if (!active || !pageLength) return;
    const controller = new AbortController();
    const first = scope.filter.first + pageStart;
    const bounds = scope.pages?.[page] ?? { first, last: first + pageLength - 1 };
    setPageError("");
    const read = scope.pages
      ? run({ kind: "page", bounds, filter: scope.filter }, controller.signal).then((result) => {
        if (result.kind !== "page") throw new Error("Unexpected frame page response.");
        return result.frames;
      })
      : readCaptureFrameRange(reader, index, bounds, scope.filter, controller.signal);
    void read.then((frames) => {
      if (!controller.signal.aborted) setLoaded({ scope, page, frames });
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setPageError(error instanceof Error ? error.message : String(error));
    });
    return () => controller.abort();
  }, [active, reader, index, scope, page, pageStart, pageLength, run]);

  React.useLayoutEffect(() => {
    if (!navigation || navigation === lastNavigation.current || !frameButton.current || !scroller.current) return;
    lastNavigation.current = navigation;
    if (navigation.kind === "frame") revealPcapFrame(scroller.current, frameButton.current);
    else revealPcapPage(pager.current, scroller.current, frameButton.current);
  }, [navigation, loaded]);

  React.useLayoutEffect(() => {
    if (!detailSource) return;
    detail.current?.scrollIntoView({ block: "start", inline: "nearest" });
    detail.current?.focus({ preventScroll: true });
  }, [detailSource]);

  const frames = loaded?.scope === scope && loaded.page === page ? loaded.frames : [];
  const selected = frames.find((item) => item.no === selectedNo);
  const tabStopNo = frames.some((frame) => frame.no === focusedNo) ? focusedNo : selected?.no ?? frames[0]?.no;
  const resetSelection = () => {
    filterForm.current?.reset();
    setSelection(null);
    setPage(0);
    setSelectedNo(1);
    setFocusedNo(null);
    setDetailSource(null);
    setNavigation(null);
    setFilterError("");
    setPageError("");
    setTaskError("");
    setNotice(null);
  };
  const jump = (no: number) => {
    if (no > index.frameCount) return false;
    if (selection || running?.kind === "filter") {
      taskController.current?.abort();
      resetSelection();
    }
    setSelectedNo(no);
    setFocusedNo(null);
    setDetailSource(null);
    setPage(Math.floor((no - 1) / CAPTURE_PAGE_SIZE));
    setNavigation({ no, kind: "frame" });
    return true;
  };
  const goToPage = (nextPage: number) => {
    if (nextPage < 0 || nextPage >= pageCount || nextPage === page) return;
    const no = scope.pages?.[nextPage]?.first ?? scope.filter.first + nextPage * CAPTURE_PAGE_SIZE;
    setSelectedNo(no);
    setFocusedNo(null);
    setDetailSource(null);
    setPage(nextPage);
    setNavigation({ no, kind: "page" });
  };

  const frameKeys = (event: React.KeyboardEvent<HTMLTableElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const target = event.target;
    if (!(target instanceof HTMLButtonElement) || target.dataset.frameIndex === undefined) return;
    if (event.key === "PageUp" || event.key === "PageDown") {
      event.preventDefault();
      goToPage(page + (event.key === "PageDown" ? 1 : -1));
      return;
    }
    const rowIndex = Number(target.dataset.frameIndex);
    let next: number;
    switch (event.key) {
      case "ArrowUp": next = Math.max(0, rowIndex - 1); break;
      case "ArrowDown": next = Math.min(frames.length - 1, rowIndex + 1); break;
      case "Home": next = 0; break;
      case "End": next = frames.length - 1; break;
      default: return;
    }
    event.preventDefault();
    if (next !== rowIndex) event.currentTarget.querySelector<HTMLButtonElement>(`[data-frame-index="${next}"]`)?.focus();
  };

  const inspectFrame = (no: number, button: HTMLButtonElement) => {
    setSelectedNo(no);
    if (panel.current) setDetailSource(capturePcapSource(panel.current, button));
  };
  const returnToFrame = () => {
    if (panel.current && detailSource) restorePcapSource(panel.current, detailSource);
    setDetailSource(null);
  };

  const startTask = async (kind: RunningTask["kind"], filter: CaptureFrameFilter) => {
    if (taskController.current) return;
    const controller = new AbortController();
    taskController.current = controller;
    setTaskError("");
    setNotice(null);
    setRunning({ kind, progress: { scanned: 0, total: filter.last - filter.first + 1, matched: 0 } });
    try {
      const result = await run({ kind, filter }, controller.signal, (progress) => setRunning({ kind, progress }));
      if (controller.signal.aborted) return;
      if (result.kind === "filter") {
        setSelection(result.selection);
        setPage(0);
        setSelectedNo(result.selection.pages?.[0]?.first ?? filter.first);
        setFocusedNo(null);
        setDetailSource(null);
        setNavigation(null);
      } else if (result.kind === "csv") {
        if (result.count !== scope.count) throw new Error(t.pcapIndexExportChanged);
        downloadBlob(`${file.name}.frames.csv`, result.blob);
        setNotice({ kind: "exported", count: result.count });
      }
    } catch (error) {
      if (!controller.signal.aborted) setTaskError(error instanceof Error ? error.message : String(error));
    } finally {
      if (taskController.current === controller) {
        taskController.current = null;
        setRunning(null);
      }
    }
  };
  const applyFilter = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFilterError("");
    const fields = new FormData(event.currentTarget);
    const firstText = String(fields.get("first") ?? "");
    const lastText = String(fields.get("last") ?? "");
    const from = String(fields.get("from") ?? "");
    const through = String(fields.get("through") ?? "");
    const first = parseFrameBound(firstText, 1);
    const last = parseFrameBound(lastText, index.frameCount);
    if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || first < 1 || first > last || last > index.frameCount) {
      setFilterError(t.pcapIndexInvalidFrameRange);
      return;
    }
    const fromUtcMs = from ? Date.parse(`${from}Z`) : undefined;
    const throughUtcMs = through ? Date.parse(`${through}Z`) : undefined;
    if (Number.isNaN(fromUtcMs) || Number.isNaN(throughUtcMs) || (fromUtcMs ?? -Infinity) > (throughUtcMs ?? Infinity)) {
      setFilterError(t.pcapIndexInvalidTimeRange);
      return;
    }
    if (!firstText.trim() && !lastText.trim() && !from && !through) {
      resetSelection();
      return;
    }
    void startTask("filter", { first, last, fromUtcMs, throughUtcMs });
  };
  const cancelTask = () => {
    taskController.current?.abort();
    if (running) setNotice({ kind: running.kind === "filter" ? "filterCancelled" : "exportCancelled" });
  };
  const hasInterfaces = index.format.name === "PCAPNG";
  const columns = ["#", "UTC", t.stringOffset, t.captured, t.pcapIndexOriginalLength, ...(hasInterfaces ? [t.pcapIndexInterface] : [])];
  const downloadSummary = () => {
    const { checkpoints: _checkpoints, format, ...fields } = index;
    downloadJsonFile("pcap-frame-index-summary.json", { source: file.name, format: format.name, ...fields });
  };

  const detailTitle = selected ? `${t.selected_packet} #${selected.no.toLocaleString()}` : "";
  return <section ref={panel} className="tool-panel wide-panel pcap-frame-index">
    <ToolPanelHeader title={t.pcapIndexTitle} subtitle={`${file.name} · ${index.format.name}`}
      actions={<AButton variant="outlined" onClick={downloadSummary}>{t.exportJson}</AButton>} />
    <p className="tool-storage-note">{t.pcapIndexScope}</p>
    {index.stopReason && <ErrorNotice message={`${t.pcapIncompleteRecord} (0x${index.scannedBytes.toString(16).toUpperCase()})`} />}
    <div className="pcap-simple-summary">
      <span><small>{t.packets}</small><strong className="pcap-index-frame-count">{index.frameCount.toLocaleString()}</strong></span>
      <span><small>{t.scanned}</small><strong>{formatBytes(index.scannedBytes)} / {formatBytes(index.fileSize)}</strong></span>
      <span><small>{t.captured}</small><strong>{formatBytes(index.capturedBytes)}</strong></span>
      <span><small>{t.pcapIndexCutFrames}</small><strong>{index.truncatedFrames.toLocaleString()}</strong></span>
    </div>
    <InfoTable rows={[[t.first, timestamp(index.firstTimestampMs)], [t.last, timestamp(index.lastTimestampMs)]]} />
    {index.frameCount > 0 && <>
      <FrameJumpForm t={t} onJump={jump} />
      <details className="pcap-index-filter">
        <summary>{t.pcapIndexFilter}</summary>
        <form ref={filterForm} className="pcap-index-filter-form" onSubmit={applyFilter}>
          {([
            ["first", t.pcapIndexFirstFrame], ["last", t.pcapIndexLastFrame],
            ["from", t.pcapIndexFromUtc], ["through", t.pcapIndexThroughUtc],
          ] as const).map(([field, label]) => {
            const time = field === "from" || field === "through";
            return <label key={field} className="stack-label">{label}
              <input className="text-input" name={field} type={time ? "datetime-local" : "text"}
                step={time ? "0.001" : undefined} inputMode={time ? undefined : "numeric"}
                disabled={Boolean(running)} onInput={() => setFilterError("")} />
            </label>;
          })}
          <div className="pcap-index-actions">
            <AButton variant="filled" htmlType="submit" disabled={Boolean(running)}>{t.pcapIndexApplyFilter}</AButton>
            <AButton variant="text" disabled={Boolean(running)} onClick={resetSelection}>{t.pcapIndexClearFilter}</AButton>
          </div>
          {filterError && <p className="analysis-text-warn" role="alert">{filterError}</p>}
        </form>
      </details>
      {selection && <p className="tool-storage-note pcap-index-filter-scope" role="status">
        {t.pcapIndexFilterCount.replace("{count}", scope.count.toLocaleString()).replace("{total}", index.frameCount.toLocaleString())}
        {" · "}{t.pcapIndexJumpClearsFilter}
      </p>}
      <div className="pcap-index-actions">
        <AButton variant="outlined" disabled={Boolean(running) || !scope.count}
          onClick={() => void startTask("csv", scope.filter)}>{selection ? t.pcapIndexExportMatches : t.pcapIndexExportAll}</AButton>
        {running && <AButton variant="text" onClick={cancelTask}>{t.pcapIndexCancelTask}</AButton>}
      </div>
      {running && <div className="pcap-index-task">
        <progress max={running.progress.total} value={running.progress.scanned} aria-label={running.kind === "filter" ? t.pcapIndexFiltering : t.pcapIndexExporting} />
        <p className="tool-storage-note" role="status">
          {running.kind === "filter" ? t.pcapIndexFiltering : t.pcapIndexExporting} · {running.progress.scanned.toLocaleString()} / {running.progress.total.toLocaleString()} {t.packets_2}
        </p>
      </div>}
      {notice && <p className="tool-storage-note" role="status">
        {notice.kind === "exported" ? t.pcapIndexExported.replace("{count}", notice.count.toLocaleString())
          : notice.kind === "filterCancelled" ? t.pcapIndexFilterCancelled : t.pcapIndexExportCancelled}
      </p>}
      {taskError && <ErrorNotice message={taskError} />}
      {scope.count > 0 ? <>
        <nav ref={pager} className="pcap-simple-pagination pcap-packet-pagination pcap-index-pagination" aria-label={t.page}>
          <AButton variant="text" disabled={!frames.length || Boolean(running)} onClick={() => {
            downloadBlob(`pcap-frames-${frames[0].no}.csv`, captureFramePageCsv(frames));
          }}>{t.pcapExportFramePage}</AButton>
          <div className="pcap-index-page-controls">
            <AButton variant="outlined" disabled={!page} onClick={() => goToPage(page - 1)}>{t.previous}</AButton>
            <span role="status">{(pageStart + 1).toLocaleString()}–{(pageStart + pageLength).toLocaleString()} / {scope.count.toLocaleString()}</span>
            <AButton variant="outlined" disabled={pageStart + pageLength >= scope.count} onClick={() => goToPage(page + 1)}>{t.next}</AButton>
          </div>
          <PageJump t={t} page={page} pageCount={pageCount} scope={scope} onPageChange={goToPage} />
        </nav>
        <p id={keyboardHelpId} className="tool-storage-note pcap-index-keys">{t.pcapIndexKeyboardHelp}</p>
        {pageError ? <ErrorNotice message={pageError} /> : frames.length === 0 ? <ALinearProgress /> :
          <div ref={scroller} className="table-scroll pcap-packet-scroll pcap-frame-index-table">
            <table className="data-table responsive-data-table" role="table" aria-label={t.packetList}
              aria-describedby={keyboardHelpId} onKeyDown={frameKeys}>
              <thead role="rowgroup"><tr role="row">{columns.map((column) => <th key={column} scope="col" role="columnheader">{column}</th>)}</tr></thead>
              <tbody role="rowgroup">{frames.map((frame, rowIndex) => {
                const isSelected = frame.no === selectedNo;
                const fields = [
                  <button type="button" className="pcap-packet-toggle" ref={navigation?.no === frame.no ? frameButton : undefined}
                    aria-label={`${t.packet_2} #${frame.no}`} aria-current={isSelected || undefined}
                    data-frame-index={rowIndex} tabIndex={frame.no === tabStopNo ? 0 : -1}
                    onFocus={() => setFocusedNo(frame.no)}
                    onClick={(event) => inspectFrame(frame.no, event.currentTarget)}>{frame.no.toLocaleString()}</button>,
                  timestamp(frame.timestampMs),
                  <code>0x{frame.frameOffset.toString(16).toUpperCase()}</code>,
                  frame.captured.toLocaleString(),
                  frame.original.toLocaleString(),
                  ...(hasInterfaces ? [`${frame.section + 1} / ${frame.interfaceId}`] : []),
                ];
                return <tr key={frame.no} role="row" className={isSelected ? "selected-row" : undefined}>{fields.map((value, column) =>
                  <td key={columns[column]} role="cell">
                    <span className="responsive-data-label" aria-hidden="true">{columns[column]}</span>
                    <div>{value}</div>
                  </td>)}</tr>;
              })}</tbody>
            </table>
          </div>}
      </> : <p className="tool-storage-note" role="status">{t.pcapIndexNoMatches}</p>}
      {selected && <section ref={detail} className="pcap-packet-detail" aria-label={detailTitle} tabIndex={-1}>
        <ToolPanelHeader title={detailTitle} subtitle={timestamp(selected.timestampMs)}
          actions={<>
            {detailSource && <AButton variant="text" onClick={returnToFrame}>{t.pcapIndexBackToFrames}</AButton>}
            <AButton variant="outlined" disabled={!selected.captured} onClick={() => downloadBlob(
              `frame-${selected.no}.bin`, file.slice(selected.frameOffset, selected.frameOffset + selected.captured, "application/octet-stream"),
            )}>{t.save_raw_bytes}</AButton>
          </>} />
        <PacketInspector key={selected.no} packet={selected} sourceFile={file} english={t.waiting === "Waiting"} />
      </section>}
    </>}
  </section>;
}
