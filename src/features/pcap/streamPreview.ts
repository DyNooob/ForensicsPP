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

import type { copy } from "../../i18n";
import type { PcapTcpStream, PcapTcpStreamSegment } from "../../models";
import { formatBytes } from "../../utils/files";
import { contiguousTcpRuns } from "./tcpSegments";

type Direction = PcapTcpStreamSegment["direction"];
export type StreamDirection = "both" | Direction;
export type StreamFormat = "text" | "hex";

type Labels = Pick<(typeof copy)["zh"], "capture_gaps" | "tcp_gap_before_fin" | "tcp_stream_preview_limit" | "bytes">;
type Range = { start: number; end: number };
type Preview = { text: string; ranges: Range[] };

const MAX_PREVIEW_BYTES = 1024 * 1024;
const directions: Direction[] = ["a-to-b", "b-to-a"];
const hexByte = Array.from({ length: 256 }, (_, value) => value.toString(16).padStart(2, "0").toUpperCase());

export function streamSegments(stream: PcapTcpStream, direction: StreamDirection) {
  if (direction === "both") return stream.segments;
  return stream.segments.filter((segment) => segment.direction === direction)
    .sort((left, right) => left.streamOffset - right.streamOffset || left.packetNo - right.packetNo);
}

function hexRows(bytes: Uint8Array, offset: number) {
  const rows: string[] = [];
  for (let start = 0; start < bytes.length; start += 16) {
    const end = Math.min(start + 16, bytes.length);
    let hex = hexByte[bytes[start]];
    let ascii = "";
    for (let index = start; index < end; index += 1) {
      const value = bytes[index];
      if (index > start) hex += " " + hexByte[value];
      ascii += value >= 32 && value <= 126 ? String.fromCharCode(value) : ".";
    }
    const address = (offset + start).toString(16).padStart(8, "0").toUpperCase();
    rows.push(address + "  " + hex.padEnd(47) + "  " + ascii);
  }
  return rows.join("\n");
}

function decodeRun(run: PcapTcpStreamSegment[], limit: number) {
  const decoder = new TextDecoder();
  let decoded = "";
  let consumed = 0;
  let last = run[0];
  let complete = true;
  for (const segment of run) {
    const length = Math.min(segment.bytes.length, limit - consumed);
    if (!length) {
      complete = false;
      break;
    }
    last = segment;
    decoded += decoder.decode(segment.bytes.subarray(0, length), { stream: true });
    consumed += length;
    if (length < segment.bytes.length) {
      complete = false;
      break;
    }
  }
  // Keep genuinely invalid captured text visible. A character cut off by the preview limit is simply omitted.
  if (complete) decoded += decoder.decode();
  return {
    text: decoded.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "."),
    last,
    consumed,
  };
}

export function buildStreamPreview(stream: PcapTcpStream, direction: StreamDirection, format: StreamFormat, labels: Labels, limit = MAX_PREVIEW_BYTES): Preview {
  const endpoints = { "a-to-b": stream.endpointA + " -> " + stream.endpointB, "b-to-a": stream.endpointB + " -> " + stream.endpointA };
  const selected = direction === "both" ? directions : [direction];
  const available = { "a-to-b": 0, "b-to-a": 0 };
  for (const segment of stream.segments) available[segment.direction] += segment.bytes.length;
  const total = selected.reduce((sum, side) => sum + available[side], 0);
  const output: string[] = [];
  const ranges: Range[] = [];
  let length = 0;
  let remaining = limit;

  const append = (value: string, payload = false) => {
    if (output.length) length += 1;
    if (payload && value.length) ranges.push({ start: length, end: length + value.length });
    output.push(value);
    length += value.length;
  };
  const gap = (bytes: number) => "[" + labels.capture_gaps + " · " + bytes + " " + labels.bytes + "]";

  if (format === "text") {
    // Leave room for a reply even when one direction alone exceeds the preview budget.
    const firstLimit = direction === "both" ? Math.max(Math.floor(limit / 2), limit - available["b-to-a"]) : limit;
    for (const side of selected) {
      let sideLimit = side === "a-to-b" ? Math.min(firstLimit, remaining) : remaining;
      for (const run of contiguousTcpRuns(stream.segments, side)) {
        if (!sideLimit) break;
        const first = run[0];
        const { text, last, consumed } = decodeRun(run, sideLimit);
        const frames = first === last ? "#" + first.packetNo : "#" + first.packetNo + " → #" + last.packetNo;
        append("[" + endpoints[side] + " | " + frames + " | " + first.timestamp + "]");
        if (first.gapBefore) append(gap(first.gapBefore));
        append(text, true);
        remaining -= consumed;
        sideLimit -= consumed;
      }
    }
  } else {
    for (const segment of streamSegments(stream, direction)) {
      if (!remaining) break;
      if (!segment.bytes.length) continue;
      append("[" + endpoints[segment.direction] + " | #" + segment.packetNo + " | " + segment.timestamp + "]");
      if (segment.gapBefore) append(gap(segment.gapBefore));
      const bytes = segment.bytes.subarray(0, remaining);
      append(hexRows(bytes, segment.streamOffset), true);
      remaining -= bytes.length;
    }
  }

  if (total > limit) {
    append("[" + labels.tcp_stream_preview_limit + " · " + formatBytes(limit) + "]");
  }
  for (const side of selected) {
    const bytes = side === "a-to-b" ? stream.tailGapBytesAtoB : stream.tailGapBytesBtoA;
    if (bytes) append("[" + endpoints[side] + " | " + labels.tcp_gap_before_fin + " · " + bytes + " " + labels.bytes + "]");
  }
  return { text: output.join("\n"), ranges };
}

export function findStreamMatches(preview: Preview, value: string): Range[] {
  const query = value.trim();
  if (!query) return [];
  // Match the original text so Unicode case mapping never shifts textarea selection offsets.
  const literal = new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "giu");
  const matches: Range[] = [];
  for (const { start, end } of preview.ranges) {
    for (const match of preview.text.slice(start, end).matchAll(literal)) {
      const offset = start + match.index;
      matches.push({ start: offset, end: offset + match[0].length });
    }
  }
  return matches;
}
