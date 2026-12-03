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
import { AutoTextarea } from "../../components/AutoTextarea";
import type { PcapPacket } from "../../models";
import { decodePacketFrame, MAX_PACKET_INSPECT_BYTES } from "./packetDetail";

const INITIAL_HEX_BYTES = 512;
const BYTES_PER_ROW = 16;
const BYTE_COLUMNS = Array.from({ length: BYTES_PER_ROW }, (_, offset) => hexOffset(offset, 2));

type ByteRange = { offset: number; length: number };
type FrameRead = { file: File; offset: number; captured: number; bytes: Uint8Array | null };

function hexOffset(offset: number, width = 4) {
  return offset.toString(16).toUpperCase().padStart(width, "0");
}

function keepInsideScroll(container: HTMLElement | null, target: Element | null) {
  if (!container || !target) return;
  const outer = container.getBoundingClientRect();
  const inner = target.getBoundingClientRect();
  const top = outer.top + container.clientTop;
  const left = outer.left + container.clientLeft;
  const bottom = top + container.clientHeight;
  const right = left + container.clientWidth;
  if (inner.top < top) container.scrollTop += inner.top - top;
  else if (inner.bottom > bottom) container.scrollTop += inner.bottom - bottom;
  if (inner.left < left) container.scrollLeft += inner.left - left;
  else if (inner.right > right) container.scrollLeft += inner.right - right;
}

function hexByteTarget(target: EventTarget) {
  return target instanceof HTMLButtonElement && target.dataset.byteOffset != null ? Number(target.dataset.byteOffset) : null;
}

function nextByteOffset(event: React.KeyboardEvent, offset: number, length: number) {
  if (event.altKey || event.shiftKey) return null;
  const rowStart = offset - offset % BYTES_PER_ROW;
  const rowEnd = Math.min(rowStart + BYTES_PER_ROW, length) - 1;
  const wholeGrid = event.ctrlKey || event.metaKey;
  if (event.key === "Home") return wholeGrid ? 0 : rowStart;
  if (event.key === "End") return wholeGrid ? length - 1 : rowEnd;
  if (wholeGrid) return null;
  switch (event.key) {
    case "ArrowLeft": return Math.max(rowStart, offset - 1);
    case "ArrowRight": return Math.min(rowEnd, offset + 1);
    case "ArrowUp": return rowStart > 0 ? offset - BYTES_PER_ROW : offset;
    case "ArrowDown": return offset + BYTES_PER_ROW < length ? offset + BYTES_PER_ROW : offset;
    default: return null;
  }
}

const FrameHexRow = React.memo(function FrameHexRow({ frame, offset, active, selected, byteLabel }: {
  frame: Uint8Array; offset: number; active: number | null; selected: ByteRange | null; byteLabel: string;
}) {
  const row = frame.subarray(offset, offset + BYTES_PER_ROW);
  return <div className="pcap-hex-row" role="row">
    <span className="pcap-hex-offset" aria-hidden="true">{hexOffset(offset)}</span>
    <span className="pcap-hex-values" role="presentation">
      {Array.from(row, (value, column) => {
        const byteOffset = offset + column;
        const inRange = Boolean(selected && byteOffset >= selected.offset && byteOffset < selected.offset + selected.length);
        const label = hexOffset(value, 2);
        return <button type="button" key={column} role="gridcell" aria-colindex={column + 1}
          tabIndex={active === byteOffset ? 0 : -1} data-byte-offset={byteOffset}
          className={inRange ? "is-selected" : ""} aria-selected={inRange}
          aria-label={`${byteLabel} 0x${hexOffset(byteOffset)}: ${label}`}>{label}</button>;
      })}
    </span>
    <span className="pcap-hex-ascii" aria-hidden="true">{Array.from(row, (value) => value >= 32 && value <= 126 ? String.fromCharCode(value) : ".").join("")}</span>
  </div>;
});

function FrameBytesInspector({ frame, linkType, english }: { frame: Uint8Array; linkType: number | null; english: boolean }) {
  const [showAll, setShowAll] = React.useState(false);
  const [activeByte, setActiveByte] = React.useState(0);
  const [selectedRange, setSelectedRange] = React.useState<ByteRange | null>(null);
  const fieldTreeRef = React.useRef<HTMLDivElement | null>(null);
  const frameHexRef = React.useRef<HTMLDivElement | null>(null);
  const gridId = React.useId();
  const visibleLength = showAll ? frame.length : Math.min(frame.length, INITIAL_HEX_BYTES);
  const rovingOffset = Math.min(activeByte, visibleLength - 1);
  const layers = React.useMemo(() => decodePacketFrame(frame, linkType), [frame, linkType]);

  const chooseRange = (offset: number, length: number, anchor = offset) => {
    if (offset + length > visibleLength) setShowAll(true);
    setActiveByte(anchor);
    setSelectedRange({ offset, length });
  };

  React.useLayoutEffect(() => {
    if (!selectedRange) return;
    const tree = fieldTreeRef.current;
    keepInsideScroll(tree, tree?.querySelector(`[data-range="${selectedRange.offset}:${selectedRange.length}"]`) ?? null);
  }, [selectedRange]);

  React.useLayoutEffect(() => {
    const hex = frameHexRef.current;
    keepInsideScroll(hex, hex?.querySelector(`[data-byte-offset="${rovingOffset}"]`) ?? null);
  }, [rovingOffset, selectedRange, visibleLength]);

  const selectByte = (offset: number) => {
    for (let layerIndex = layers.length - 1; layerIndex >= 0; layerIndex -= 1) {
      const layer = layers[layerIndex];
      const match = layer.fields.find((field) => offset >= field.offset && offset < field.offset + field.length);
      if (match) { chooseRange(match.offset, match.length, offset); return; }
      if (offset >= layer.offset && offset < layer.offset + layer.length) {
        chooseRange(layer.offset, layer.length, offset);
        return;
      }
    }
    chooseRange(offset, 1);
  };
  const moveByteFocus = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const offset = hexByteTarget(event.target);
    if (offset === null) return;
    const next = nextByteOffset(event, offset, visibleLength);
    if (next === null) return;
    event.preventDefault();
    if (next !== offset) event.currentTarget.querySelector<HTMLButtonElement>(`[data-byte-offset="${next}"]`)?.focus({ preventScroll: true });
  };
  const selectionLabel = selectedRange && `0x${hexOffset(selectedRange.offset)}–0x${hexOffset(selectedRange.offset + selectedRange.length - 1)} · ${selectedRange.length} ${english ? "B" : "字节"}`;

  return <>
    <p className="pcap-inspector-note" id={`${gridId}-help`}>{english
      ? "Arrow keys move between bytes. Enter or Space locates the field."
      : "方向键移动到字节，按 Enter 或空格定位对应字段。"}</p>
    <div className="pcap-inspector-grid">
      <div className="pcap-field-tree" ref={fieldTreeRef} role="group" aria-label={english ? "Protocol field tree" : "协议字段树"}>
        {layers.length ? layers.map((layer, index) => <div className="pcap-field-layer" key={`${layer.en}-${index}`}>
          <button type="button" data-range={`${layer.offset}:${layer.length}`} className={`pcap-layer-button ${selectedRange?.offset === layer.offset && selectedRange.length === layer.length ? "is-selected" : ""}`} aria-pressed={selectedRange?.offset === layer.offset && selectedRange.length === layer.length} onClick={() => chooseRange(layer.offset, layer.length)} title={`${layer.offset}–${layer.offset + layer.length - 1}`}><strong>{english ? layer.en : layer.zh}</strong><span>{layer.summary}</span></button>
          {layer.fields.map((field, fieldIndex) => <button key={`${field.en}-${fieldIndex}`} type="button" data-range={`${field.offset}:${field.length}`} className={`pcap-field-row ${selectedRange?.offset === field.offset && selectedRange.length === field.length ? "is-selected" : ""}`} aria-pressed={selectedRange?.offset === field.offset && selectedRange.length === field.length} onClick={() => chooseRange(field.offset, field.length)} title={`${field.offset}–${field.offset + field.length - 1}`}>
            <span>{english ? field.en : field.zh}</span><code>{field.value}</code>
          </button>)}
        </div>) : <div className="pcap-inspector-empty">{english ? "No supported protocol fields in this frame." : "此帧没有可识别的协议字段。"}</div>}
      </div>
      <div className="pcap-hex-panel">
        <div className="pcap-frame-hex" ref={frameHexRef} tabIndex={-1}>
          <div className="pcap-hex-head" aria-hidden="true"><span>{english ? "Offset" : "偏移"}</span>
            <span className="pcap-hex-values">{BYTE_COLUMNS.map((column) => <span key={column}>{column}</span>)}</span><span>ASCII</span>
          </div>
          <div id={gridId} role="grid" aria-label={english ? "Original frame bytes" : "原始帧字节"}
            aria-describedby={`${gridId}-help`} aria-colcount={BYTES_PER_ROW} aria-multiselectable="true"
            onKeyDown={moveByteFocus} onFocus={(event) => {
              const offset = hexByteTarget(event.target);
              if (offset !== null) setActiveByte(offset);
            }} onClick={(event) => {
              const offset = hexByteTarget(event.target);
              if (offset !== null) selectByte(offset);
            }}>
            {Array.from({ length: Math.ceil(visibleLength / BYTES_PER_ROW) }, (_, rowIndex) => {
              const offset = rowIndex * BYTES_PER_ROW;
              return <FrameHexRow key={offset} frame={frame} offset={offset} byteLabel={english ? "Byte" : "字节"}
                active={rovingOffset >= offset && rovingOffset < offset + BYTES_PER_ROW ? rovingOffset : null} selected={selectedRange} />;
            })}
          </div>
        </div>
        <div className="pcap-hex-controls">
          {frame.length > INITIAL_HEX_BYTES && <button type="button" className="pcap-hex-more" aria-controls={gridId} aria-expanded={showAll}
            onClick={() => {
              if (showAll) setActiveByte((offset) => Math.min(offset, INITIAL_HEX_BYTES - 1));
              setShowAll(!showAll);
            }}>{showAll ? (english ? "Show first 512 bytes" : "显示前 512 字节") : (english ? `Show all ${frame.length} inspected bytes` : `显示全部 ${frame.length} 个已读取字节`)}</button>}
          <span className="pcap-inspector-note" role="status">{selectionLabel}</span>
        </div>
      </div>
    </div>
  </>;
}

export function PacketInspector({ packet, sourceFile, english }: { packet: Pick<PcapPacket, "frameOffset" | "linkType" | "captured"> & { payloadPreview?: string }; sourceFile: File | null; english: boolean }) {
  const { captured, frameOffset, linkType } = packet;
  const [read, setRead] = React.useState<FrameRead | null>(null);
  const canRead = sourceFile !== null && frameOffset != null && Number.isSafeInteger(frameOffset) && frameOffset >= 0 &&
    Number.isSafeInteger(captured) && captured >= 0 && captured <= sourceFile.size - frameOffset;
  const current = read?.file === sourceFile && read.offset === frameOffset && read.captured === captured ? read : null;

  React.useEffect(() => {
    if (!canRead || !sourceFile || frameOffset == null || captured === 0) return;
    let cancelled = false;
    const length = Math.min(captured, MAX_PACKET_INSPECT_BYTES);
    const complete = (bytes: Uint8Array | null) => {
      if (!cancelled) setRead({ file: sourceFile, offset: frameOffset, captured, bytes });
    };
    void sourceFile.slice(frameOffset, frameOffset + length).arrayBuffer().then(
      (buffer) => complete(buffer.byteLength === length ? new Uint8Array(buffer) : null), () => complete(null),
    );
    return () => { cancelled = true; };
  }, [canRead, sourceFile, frameOffset, captured]);

  let status = "";
  if (!sourceFile || frameOffset == null) status = english ? "Reopen this capture to inspect original frame bytes." : "重新打开流量包后可检查原始帧字节。";
  else if (!canRead) status = english ? "The frame range is outside the source file." : "帧范围超出源文件。";
  else if (captured === 0) status = english ? "This frame has no captured bytes." : "此帧的捕获长度为 0 字节。";
  else if (!current) status = english ? "Reading original frame bytes…" : "正在读取原始帧字节…";
  else if (!current.bytes) status = english ? "Could not read this frame from the source file." : "无法从源文件读取该帧。";

  return <div className="pcap-inspector">
    <div className="pcap-inspector-heading"><strong>{english ? "Protocol fields and frame bytes" : "协议字段与帧字节"}</strong></div>
    {current?.bytes ? <>
      <FrameBytesInspector frame={current.bytes} linkType={linkType ?? null} english={english} />
      {captured > current.bytes.length && <p className="pcap-inspector-note">{english ? `Showing the first ${current.bytes.length} of ${captured} captured bytes.` : `显示已捕获 ${captured} 字节中的前 ${current.bytes.length} 字节。`}</p>}
    </> : <div className="pcap-stream-notice" role="status">{status}</div>}
    {packet.payloadPreview != null && <div className="pcap-simple-payload"><label>{english ? "Payload preview" : "载荷预览"}<AutoTextarea className="single-textarea compact-textarea" value={packet.payloadPreview || "--"} readOnly /></label></div>}
  </div>;
}
