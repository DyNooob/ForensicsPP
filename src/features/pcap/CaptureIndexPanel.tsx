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
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes } from "../../utils/files";
import { PacketInspector } from "./PacketInspector";
import { FrameJumpForm } from "./FrameJumpForm";
import { revealPcapFrame, revealPcapPage } from "./frameNavigation";
import { CAPTURE_PAGE_SIZE, readCaptureFramePage, type CaptureFrameIndex, type IndexedFrame } from "./frameIndex";

function timestamp(value: number | null) {
  return value == null ? "--" : new Date(value).toISOString();
}

export function CaptureIndexPanel({ file, index, t }: { file: File; index: CaptureFrameIndex; t: Translation }) {
  const reader = React.useMemo(() => evidenceReaderFromBlob(file), [file]);
  const [startNo, setStartNo] = React.useState(1);
  const [selectedNo, setSelectedNo] = React.useState(1);
  const [loaded, setLoaded] = React.useState<{ startNo: number; frames: IndexedFrame[] } | null>(null);
  const [error, setError] = React.useState("");
  const [navigation, setNavigation] = React.useState<{ no: number; kind: "frame" | "page" } | null>(null);
  const lastNavigation = React.useRef<typeof navigation>(null);
  const frameButton = React.useRef<HTMLButtonElement>(null);
  const scroller = React.useRef<HTMLDivElement>(null);
  const pager = React.useRef<HTMLElement>(null);
  React.useEffect(() => {
    if (!index.frameCount) return;
    const controller = new AbortController();
    setError("");
    void readCaptureFramePage(reader, index, startNo, controller.signal).then((frames) => {
      if (!controller.signal.aborted) setLoaded({ startNo, frames });
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setError(error instanceof Error ? error.message : String(error));
    });
    return () => controller.abort();
  }, [reader, index, startNo]);

  React.useLayoutEffect(() => {
    if (!navigation || navigation === lastNavigation.current || !frameButton.current || !scroller.current) return;
    lastNavigation.current = navigation;
    if (navigation.kind === "frame") revealPcapFrame(scroller.current, frameButton.current);
    else revealPcapPage(pager.current, scroller.current, frameButton.current);
  }, [navigation, loaded]);

  const frames = loaded?.startNo === startNo ? loaded.frames : [];
  const selected = React.useMemo(() => {
    const frame = frames.find((item) => item.no === selectedNo);
    return frame ?? null;
  }, [frames, selectedNo]);
  const navigate = (no: number, kind: "frame" | "page") => {
    setSelectedNo(no);
    setStartNo(Math.floor((no - 1) / CAPTURE_PAGE_SIZE) * CAPTURE_PAGE_SIZE + 1);
    setNavigation({ no, kind });
  };
  const hasInterfaces = index.format.name === "PCAPNG";
  const columns = ["#", "UTC", t.stringOffset, t.captured, t.pcapIndexOriginalLength, ...(hasInterfaces ? [t.pcapIndexInterface] : [])];
  const downloadSummary = () => {
    const { checkpoints: _checkpoints, format, ...fields } = index;
    downloadJsonFile("pcap-frame-index-summary.json", { source: file.name, format: format.name, ...fields });
  };

  return <section className="tool-panel wide-panel pcap-frame-index">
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
      <FrameJumpForm t={t} onJump={(no) => {
        if (no > index.frameCount) return false;
        navigate(no, "frame");
        return true;
      }} />
      <nav ref={pager} className="pcap-simple-pagination pcap-packet-pagination pcap-index-pagination" aria-label={t.page}>
        <AButton variant="text" disabled={!frames.length} onClick={() => {
          const header = "frame,utc,byte_offset,captured_bytes,original_bytes,link_type,section,interface";
          const rows = frames.map((frame) => [
            frame.no, frame.timestampMs == null ? "" : timestamp(frame.timestampMs), frame.frameOffset, frame.captured, frame.original, frame.linkType, frame.section + 1, frame.interfaceId,
          ].join(","));
          downloadTextFile(`pcap-frames-${startNo}.csv`, [header, ...rows].join("\n"), "text/csv;charset=utf-8");
        }}>{t.pcapExportFramePage}</AButton>
        <div className="pcap-index-page-controls">
          <AButton variant="outlined" disabled={startNo === 1} onClick={() => navigate(startNo - CAPTURE_PAGE_SIZE, "page")}>{t.previous}</AButton>
          <span role="status">{startNo.toLocaleString()}–{Math.min(startNo + CAPTURE_PAGE_SIZE - 1, index.frameCount).toLocaleString()} / {index.frameCount.toLocaleString()}</span>
          <AButton variant="outlined" disabled={startNo + CAPTURE_PAGE_SIZE > index.frameCount} onClick={() => navigate(startNo + CAPTURE_PAGE_SIZE, "page")}>{t.next}</AButton>
        </div>
      </nav>
      {error ? <ErrorNotice message={error} /> : frames.length === 0 ? <ALinearProgress /> :
        <div ref={scroller} className="table-scroll pcap-packet-scroll pcap-frame-index-table">
          <table className="data-table responsive-data-table" role="table" aria-label={t.packetList}>
            <thead role="rowgroup"><tr role="row">{columns.map((column) => <th key={column} scope="col" role="columnheader">{column}</th>)}</tr></thead>
            <tbody role="rowgroup">{frames.map((frame) => {
              const isSelected = frame.no === selectedNo;
              const fields = [
                <button type="button" className="pcap-packet-toggle" ref={navigation?.no === frame.no ? frameButton : undefined}
                  aria-label={`${t.packet_2} #${frame.no}`} aria-current={isSelected || undefined}
                  onClick={() => setSelectedNo(frame.no)}>{frame.no.toLocaleString()}</button>,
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
      {selected && <section className="pcap-packet-detail">
        <ToolPanelHeader title={`${t.selected_packet} #${selected.no.toLocaleString()}`} subtitle={timestamp(selected.timestampMs)}
          actions={<AButton variant="outlined" disabled={!selected.captured} onClick={() => downloadBlob(
            `frame-${selected.no}.bin`, file.slice(selected.frameOffset, selected.frameOffset + selected.captured, "application/octet-stream"),
          )}>{t.save_raw_bytes}</AButton>} />
        <PacketInspector key={selected.no} packet={selected} sourceFile={file} english={t.waiting === "Waiting"} />
      </section>}
    </>}
  </section>;
}
