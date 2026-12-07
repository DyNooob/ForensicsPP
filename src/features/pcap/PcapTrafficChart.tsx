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

import { useId, useRef, type KeyboardEvent, type MouseEvent } from "react";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { PcapTimelineBucket } from "../../models";
import { formatBytes } from "../../utils/files";
import { pcapShortTime } from "./analyzer";
import { pcapTimelineRange, type PcapTimeRange } from "./packetDirectory";

export function formatPcapTimeRange(range: PcapTimeRange) {
  const from = new Date(range.from).toISOString().replace("T", " ").slice(0, -1);
  const through = new Date(range.through).toISOString().replace("T", " ").slice(0, -1);
  if (from === through) return `${from} UTC`;
  return `${from} – ${from.slice(0, 10) === through.slice(0, 10) ? through.slice(11) : through} UTC`;
}

export function PcapTrafficChart({ timeline, selected, onSelect, onOpen, t }: {
  timeline: PcapTimelineBucket[];
  selected: number | null;
  onSelect: (index: number) => void;
  onOpen: (range: PcapTimeRange, trigger: HTMLButtonElement) => void;
  t: Translation;
}) {
  const id = useId();
  const columns = useRef<HTMLDivElement>(null);
  const populated = timeline.flatMap((bucket, index) => bucket.packets ? [{ bucket, index, range: pcapTimelineRange(bucket, timeline[index + 1]) }] : []);
  if (!populated.length) return null;
  const current = Math.max(0, populated.findIndex(({ index }) => index === selected));
  const chosen = populated[current];
  const maxBytes = Math.max(...populated.map(({ bucket }) => bucket.bytes), 1);
  const totalBytes = populated.reduce((sum, { bucket }) => sum + bucket.bytes, 0);
  const totalPackets = populated.reduce((sum, { bucket }) => sum + bucket.packets, 0);
  const axis = maxBytes > 1 ? [maxBytes, Math.round(maxBytes / 2), 0] : [maxBytes, 0];
  const first = timeline[0].startTimestamp;
  const last = timeline[timeline.length - 1].endTimestamp;
  const multiDay = first.slice(0, 10) !== last.slice(0, 10);
  const axisTime = (timestamp: string) => multiDay ? timestamp.replace("T", " ").slice(0, -1) : pcapShortTime(timestamp);
  const width = 1000;
  const height = 100;
  const slot = width / timeline.length;
  const barWidth = Math.min(100, slot * 0.88);
  const description = ({ bucket, range }: typeof chosen) => `${formatPcapTimeRange(range)} · ${t.packets}: ${bucket.packets.toLocaleString()} · ${formatBytes(bucket.bytes)}`;
  const select = (position: number, focus = false) => {
    const entry = populated[position];
    if (!entry) return;
    onSelect(entry.index);
    if (focus) columns.current?.querySelector<HTMLButtonElement>(`[data-bucket-index="${entry.index}"]`)?.focus();
  };
  const moveFocus = (event: KeyboardEvent<HTMLButtonElement>, position: number) => {
    const next = event.key === "ArrowLeft" ? position - 1 : event.key === "ArrowRight" ? position + 1
      : event.key === "Home" ? 0 : event.key === "End" ? populated.length - 1 : null;
    if (next === null) return;
    event.preventDefault();
    select(next, true);
  };
  const open = (event: MouseEvent<HTMLButtonElement>) => onOpen(chosen.range, event.currentTarget);

  return <section className="pcap-traffic-chart" aria-labelledby={id}>
    <div className="pcap-chart-head">
      <strong id={id}>{t.traffic_over_time}</strong>
      <span>{t.packets}: {totalPackets.toLocaleString()} · {formatBytes(totalBytes)} · UTC</span>
    </div>
    <div className="pcap-chart-plot">
      <div className="pcap-chart-scale" aria-hidden="true">{axis.map(value => <span key={value}>{formatBytes(value)}</span>)}</div>
      <div className="pcap-chart-track">
        <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true">
          {axis.map(value => {
            const y = Math.min(height - 0.25, Math.max(0.25, height - value / maxBytes * height));
            return <line key={value} className="pcap-chart-gridline" x1={0} y1={y} x2={width} y2={y} vectorEffect="non-scaling-stroke" />;
          })}
          {populated.map(({ bucket, index }) => {
            const barHeight = Math.max(1, bucket.bytes / maxBytes * height);
            return <rect key={index} className="pcap-chart-bar" x={index * slot + (slot - barWidth) / 2} y={height - barHeight}
              width={barWidth} height={barHeight} data-selected={index === chosen.index} />;
          })}
        </svg>
        <div ref={columns} className="pcap-chart-intervals" role="group" aria-label={t.pcapTrafficInterval}
          style={{ gridTemplateColumns: `repeat(${timeline.length}, minmax(0, 1fr))` }}>
          {populated.map((entry, position) => <button type="button" key={entry.index} data-bucket-index={entry.index}
            style={{ gridColumn: entry.index + 1 }} tabIndex={position === current ? 0 : -1} aria-pressed={position === current}
            title={description(entry)} aria-label={description(entry)} onClick={() => select(position)} onKeyDown={event => moveFocus(event, position)} />)}
        </div>
      </div>
      <div className="pcap-chart-times" aria-hidden="true">
        <time dateTime={first}>{axisTime(first)}</time>
        {last !== first && <time dateTime={last}>{axisTime(last)}</time>}
      </div>
    </div>
    <div className="pcap-chart-selection">
      <span className="pcap-chart-selected-time" role="status">{description(chosen)}</span>
      <div className="button-row compact-buttons">
        {populated.length > 1 && <>
          <AButton variant="text" aria-disabled={current === 0} onClick={() => select(current - 1)}>{t.previous}</AButton>
          <AButton variant="text" aria-disabled={current + 1 === populated.length} onClick={() => select(current + 1)}>{t.next}</AButton>
        </>}
        <AButton variant="outlined" onClick={open}>{t.pcapOpenTimeRange}</AButton>
      </div>
    </div>
  </section>;
}
