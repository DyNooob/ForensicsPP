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

import type { PcapTcpStreamSegment } from "../../models";

type StreamDirection = PcapTcpStreamSegment["direction"];

export type TcpPayload = {
  packetNo: number;
  timestamp: string;
  sequence: number;
  bytes: Uint8Array;
};

export type TcpDirectionCapture = {
  packets: TcpPayload[];
  startSequence?: number;
  finSequence?: number;
};

function signedSequenceDistance(sequence: number, reference: number) {
  return (sequence - reference) | 0;
}

export function reassembleTcpDirection(capture: TcpDirectionCapture, direction: StreamDirection) {
  const { packets, startSequence, finSequence } = capture;
  const reference = startSequence ?? packets[0]?.sequence;
  const positions = reference === undefined ? [] : packets.map((packet) => ({
    packet, position: signedSequenceDistance(packet.sequence, reference),
  }));
  positions.sort((left, right) => left.position - right.position || left.packet.packetNo - right.packet.packetNo);
  const minimum = startSequence === undefined ? positions[0]?.position ?? 0 : 0;
  const segments: PcapTcpStreamSegment[] = [];
  let cursor = 0;
  let gapBytes = 0;
  let retransmittedBytes = 0;
  let bytes = 0;

  for (const { packet, position } of positions) {
    const offset = position - minimum;
    const end = offset + packet.bytes.length;
    const overlap = Math.max(0, Math.min(end, cursor) - Math.max(0, offset));
    retransmittedBytes += overlap;
    if (end <= cursor) continue;
    const gapBefore = Math.max(0, offset - cursor);
    const skip = Math.max(0, cursor - offset);
    const unique = packet.bytes.slice(skip);
    gapBytes += gapBefore;
    segments.push({
      packetNo: packet.packetNo,
      timestamp: packet.timestamp,
      direction,
      sequence: (packet.sequence + skip) >>> 0,
      streamOffset: offset + skip,
      gapBefore,
      bytes: unique,
    });
    bytes += unique.length;
    cursor = end;
  }

  const end = reference === undefined || finSequence === undefined
    ? cursor : signedSequenceDistance(finSequence, reference) - minimum;
  const tailGapBytes = Math.max(0, end - cursor);
  return { segments, bytes, gapBytes: gapBytes + tailGapBytes, tailGapBytes, retransmittedBytes };
}

export function* contiguousTcpRuns(segments: readonly PcapTcpStreamSegment[], direction: PcapTcpStreamSegment["direction"]) {
  const sorted = segments.filter((segment) => segment.direction === direction && segment.bytes.length > 0)
    .sort((left, right) => left.streamOffset - right.streamOffset || left.packetNo - right.packetNo);
  let start = 0;
  for (let end = 1; end <= sorted.length; end += 1) {
    const previous = sorted[end - 1];
    const next = sorted[end];
    if (next && !next.gapBefore && next.streamOffset === previous.streamOffset + previous.bytes.length) continue;
    yield sorted.slice(start, end);
    start = end;
  }
}

export function joinCapturedBytes(parts: readonly { bytes: Uint8Array }[]) {
  if (parts.length === 1) return parts[0].bytes;
  const size = parts.reduce((sum, part) => sum + part.bytes.length, 0);
  const bytes = new Uint8Array(size);
  let cursor = 0;
  for (const part of parts) {
    bytes.set(part.bytes, cursor);
    cursor += part.bytes.length;
  }
  return bytes;
}

function segmentIndexAtOffset(segments: readonly PcapTcpStreamSegment[], offset: number) {
  let low = 0;
  let high = segments.length - 1;
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (segments[middle].streamOffset <= offset) low = middle;
    else high = middle - 1;
  }
  return low;
}

export function segmentAtOffset(segments: readonly PcapTcpStreamSegment[], offset: number) {
  return segments[segmentIndexAtOffset(segments, offset)];
}

export function frameNumbersForRange(segments: readonly PcapTcpStreamSegment[], start: number, end: number) {
  const first = segmentIndexAtOffset(segments, start);
  const last = segmentIndexAtOffset(segments, end - 1);
  if (first === last) return undefined;
  const frames = new Set<number>();
  for (let index = first; index <= last; index++) frames.add(segments[index].packetNo);
  return frames.size > 1 ? [...frames] : undefined;
}
