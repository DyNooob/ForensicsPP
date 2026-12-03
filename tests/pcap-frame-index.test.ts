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

import { describe, expect, it } from "vitest";
import { BlobEvidenceReader } from "../src/core/evidence/reader";
import { MAX_PCAP_PACKETS, parsePcap, pcapPacketsToCsv } from "../src/features/pcap/analyzer";
import { buildCaptureFrameIndex, readCaptureFramePage, CAPTURE_PAGE_SIZE } from "../src/features/pcap/frameIndex";

function classicCapture(count: number, captured: number, little = true, nano = false) {
  const stride = 16 + captured;
  const bytes = new Uint8Array(24 + count * stride);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, little);
  view.setUint16(4, 2, little);
  view.setUint16(6, 4, little);
  view.setUint32(16, captured, little);
  view.setUint32(20, 1, little);
  for (let index = 0; index < count; index += 1) {
    const offset = 24 + stride * index;
    view.setUint32(offset, index, little);
    view.setUint32(offset + 4, nano ? 2_000_000 : 2_000, little);
    view.setUint32(offset + 8, captured, little);
    view.setUint32(offset + 12, captured + Number(index === count - 1), little);
    if (captured) bytes[offset + 16] = index & 0xff;
  }
  return bytes;
}

function block(type: number, little: boolean, bodyLength: number, fill: (view: DataView) => void) {
  const bytes = new Uint8Array(12 + bodyLength);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, type, little);
  view.setUint32(4, bytes.length, little);
  view.setUint32(bytes.length - 4, bytes.length, little);
  fill(view);
  return bytes;
}

function section(little: boolean, linkType: number, resolution: number, offsetSeconds: bigint, snaplen = 4) {
  return [
    block(0x0a0d0d0a, little, 16, (view) => {
      view.setUint32(8, 0x1a2b3c4d, little);
      view.setUint16(12, 1, little);
      view.setBigInt64(16, -1n, little);
    }),
    block(1, little, 32, (view) => {
      view.setUint16(8, linkType, little);
      view.setUint32(12, snaplen, little);
      view.setUint16(16, 9, little);
      view.setUint16(18, 1, little);
      view.setUint8(20, resolution);
      view.setUint16(24, 14, little);
      view.setUint16(26, 8, little);
      view.setBigInt64(28, offsetSeconds, little);
    }),
  ];
}

function timedFrame(type: 2 | 6, little: boolean, ticks: number) {
  return block(type, little, 20, (view) => {
    view.setUint32(16, ticks, little);
    view.setUint32(20, 0, little);
    view.setUint32(24, 0, little);
  });
}

const udp = Uint8Array.of(
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 8, 0,
  0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
  0xc0, 0, 0x30, 0x39, 0, 8, 0, 0,
);

function udpFrame(type: 2 | 3, little: boolean, ticks = 0) {
  return block(type, little, (type === 3 ? 4 : 20) + 44, (view) => {
    if (type === 3) {
      view.setUint32(8, 60, little);
    } else {
      view.setUint16(10, 7, little);
      view.setUint32(16, ticks, little);
      view.setUint32(20, udp.length, little);
      view.setUint32(24, udp.length, little);
    }
    new Uint8Array(view.buffer).set(udp, type === 3 ? 12 : 28);
  });
}

describe("full capture frame index", () => {
  it("indexes past 20,000 frames with bounded reads and jumps near the end", async () => {
    const count = 22_047;
    const captured = 117;
    const bytes = classicCapture(count, captured);
    const reader = new BlobEvidenceReader(new Blob([bytes]));
    const reads: Array<[number, number]> = [];
    const read = reader.read.bind(reader);
    reader.read = (offset, length, options) => {
      reads.push([offset, length]);
      return read(offset, length, options);
    };
    const index = await buildCaptureFrameIndex(reader);
    expect(index).toMatchObject({
      frameCount: count, capturedBytes: count * captured, truncatedFrames: 1,
      firstTimestampMs: 2, lastTimestampMs: (count - 1) * 1000 + 2, stopReason: null,
      scannedBytes: bytes.length,
    });
    expect(index.checkpoints.length).toBeLessThan(50);
    expect(reads.every(([, length]) => length <= 2 * 1024 * 1024)).toBe(true);
    expect(reads.length).toBeGreaterThan(1);
    reads.length = 0;
    const page = await readCaptureFramePage(reader, index, count - 10);
    expect(page).toHaveLength(11);
    expect(page.at(-1)).toMatchObject({
      no: count, frameOffset: 24 + (16 + captured) * (count - 1) + 16,
      captured, original: captured + 1, linkType: 1,
    });
    expect(reads.every(([offset, length]) => offset > 2 * 1024 * 1024 && length <= 256 * 1024)).toBe(true);
    expect(await readCaptureFramePage(reader, index, count + 1)).toEqual([]);
  });

  it("reads big-endian nanosecond headers, zero-data frames and incomplete tails", async () => {
    const bytes = classicCapture(3, 0, false, true);
    const reader = new BlobEvidenceReader(new Blob([bytes, new Uint8Array(7)]));
    const index = await buildCaptureFrameIndex(reader);
    expect(index).toMatchObject({ frameCount: 3, truncatedFrames: 1, scannedBytes: bytes.length, stopReason: "invalid-record" });
    const page = await readCaptureFramePage(reader, index, 1);
    expect(page.map(({ timestampMs }) => timestampMs)).toEqual([2, 1002, 2002]);
    expect(page.every(({ linkType }) => linkType === 1)).toBe(true);
  });

  it("tracks PCAPNG section byte order, interface clocks and timestamp-free simple blocks", async () => {
    const simple = block(3, true, 8, (view) => {
      view.setUint32(8, 12, true);
      view.setUint32(12, 0x01020304, true);
    });
    const first = timedFrame(6, true, 2_000_000_000);
    const legacy = timedFrame(2, true, 3_000_000_000);
    const second = timedFrame(6, false, 2_048);
    const blob = new Blob([
      ...section(true, 1, 9, -1n), ...Array.from({ length: 514 }, () => first), simple, legacy,
      ...section(false, 101, 0x8a, 2n), second,
    ]);
    const reader = new BlobEvidenceReader(blob);
    const index = await buildCaptureFrameIndex(reader);
    expect(index).toMatchObject({
      format: { name: "PCAPNG" }, frameCount: 517, truncatedFrames: 1, legacyFrames: 2,
      firstTimestampMs: 1000, lastTimestampMs: 4000, stopReason: null,
    });
    const rows = await readCaptureFramePage(reader, index, 514);
    expect(rows.map(({ no, timestampMs, captured, linkType, section }) => [no, timestampMs, captured, linkType, section])).toEqual([
      [514, 1000, 0, 1, 0], [515, null, 4, 1, 0], [516, 2000, 0, 1, 0], [517, 4000, 0, 101, 1],
    ]);
    expect(await readCaptureFramePage(reader, index, 1)).toHaveLength(CAPTURE_PAGE_SIZE);
  });

  it("stops before a block with an inconsistent length trailer", async () => {
    const invalid = timedFrame(6, true, 2_000);
    new DataView(invalid.buffer).setUint32(invalid.length - 4, 99, true);
    const prefix = new Blob([...section(true, 1, 6, 0n), timedFrame(6, true, 1_000)]);
    const reader = new BlobEvidenceReader(new Blob([prefix, invalid, timedFrame(6, true, 3_000)]));
    expect(await buildCaptureFrameIndex(reader)).toMatchObject({
      frameCount: 1, scannedBytes: prefix.size, stopReason: "invalid-record",
    });
  });

  it("decodes simple and obsolete packet blocks without inventing timestamps or shifting frame numbers", async () => {
    const blob = new Blob([
      ...section(false, 1, 6, 1_700_000_000n, udp.length),
      udpFrame(3, false), udpFrame(2, false, 2_000_000), timedFrame(6, false, 1_000_000), udpFrame(3, false),
    ]);
    const reader = new BlobEvidenceReader(blob);
    const index = await buildCaptureFrameIndex(reader);
    const frames = await readCaptureFramePage(reader, index, 1);
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const result = parsePcap(bytes, "mixed-blocks.pcapng", blob.size, "");
    expect(result).toMatchObject({ captureBytesParsed: blob.size, summary: {
      packetCount: 4, totalCaptured: 126, firstTimestamp: "2023-11-14T22:13:21.000Z", lastTimestamp: "2023-11-14T22:13:22.000Z",
    } });
    expect(index).toMatchObject({ firstTimestampMs: 1_700_000_001_000, lastTimestampMs: 1_700_000_002_000 });
    expect(result.captureStopReason).toBeUndefined();
    expect(result.packets.map(({ no, timestamp, deltaMs, captured, original, protocol }) => [no, timestamp, deltaMs, captured, original, protocol])).toEqual([
      [1, "--", null, 42, 60, "UDP"], [2, "2023-11-14T22:13:22.000Z", 0, 42, 42, "UDP"],
      [3, "2023-11-14T22:13:21.000Z", -1000, 0, 0, "Frame"], [4, "--", null, 42, 60, "UDP"],
    ]);
    for (const [i, packet] of result.packets.entries()) {
      expect(packet).toMatchObject({ no: frames[i].no, frameOffset: frames[i].frameOffset, linkType: frames[i].linkType });
      if (packet.captured) expect(bytes.slice(packet.frameOffset!, packet.frameOffset! + packet.captured)).toEqual(udp);
    }
    expect(result.timeline.reduce((count, bucket) => count + bucket.packets, 0)).toBe(2);
    expect(result.conversations).toMatchObject([{ packets: 3, firstTimestamp: "2023-11-14T22:13:22.000Z", lastTimestamp: "2023-11-14T22:13:22.000Z" }]);
    expect(result.endpoints).toMatchObject(Array.from({ length: 2 }, () => ({ firstTimestamp: "2023-11-14T22:13:22.000Z", lastTimestamp: "2023-11-14T22:13:22.000Z" })));
    expect(pcapPacketsToCsv(result.packets).split("\n")[1]).toMatch(/^1,,,42,60,UDP,/);
  });

  it("rejects a simple packet with data past its interface snapshot length in both modes", async () => {
    const sections = section(true, 1, 6, 0n);
    const prefix = new Blob([...sections, timedFrame(6, true, 1_000)]);
    const blob = new Blob([prefix, udpFrame(3, true), timedFrame(6, true, 2_000)]);
    const index = await buildCaptureFrameIndex(new BlobEvidenceReader(blob));
    const result = parsePcap(new Uint8Array(await blob.arrayBuffer()), "bad-simple.pcapng", blob.size, "");
    expect(index).toMatchObject({ frameCount: 1, scannedBytes: prefix.size, stopReason: "invalid-record" });
    expect(result).toMatchObject({ packets: [{ no: 1 }], captureBytesParsed: prefix.size, captureStopReason: "invalid-record" });
  });

  it("counts all packet block types at the protocol limit and reads trailing metadata", async () => {
    const little = true;
    const simple = block(3, little, 4, () => {});
    const metadata = block(0x00000bad, little, 4, () => {});
    const prefix = new Blob([...section(little, 1, 6, 0n), ...Array.from({ length: MAX_PCAP_PACKETS }, () => simple), metadata]);
    const complete = parsePcap(new Uint8Array(await prefix.arrayBuffer()), "limit.pcapng", prefix.size, "");
    expect(complete).toMatchObject({ packetLimitReached: false, captureBytesParsed: prefix.size, summary: { packetCount: MAX_PCAP_PACKETS } });
    const input = new Blob([prefix, timedFrame(2, little, 1)]);
    const limited = parsePcap(new Uint8Array(await input.arrayBuffer()), "limit-plus-one.pcapng", input.size, "");
    expect(limited).toMatchObject({ packetLimitReached: true, captureBytesParsed: prefix.size, captureStopReason: "packet-limit", summary: { packetCount: MAX_PCAP_PACKETS } });
  });

  it("agrees with protocol analysis on PCAPNG clocks and stops at an undeclared interface", async () => {
    const unknown = timedFrame(6, false, 4096);
    new DataView(unknown.buffer).setUint32(8, 5, false);
    const prefix = new Blob([
      ...section(true, 1, 6, 1_700_000_000n), timedFrame(6, true, 0),
      ...section(false, 101, 0x8a, 1_699_999_999n), timedFrame(6, false, 2048),
    ]);
    const blob = new Blob([prefix, unknown, timedFrame(6, false, 4096)]);
    const reader = new BlobEvidenceReader(blob);
    const index = await buildCaptureFrameIndex(reader);
    const result = parsePcap(new Uint8Array(await blob.arrayBuffer()), "clock.pcapng", blob.size, "");
    const frames = await readCaptureFramePage(reader, index, 1);
    expect(result.packets.map((packet) => [packet.timestamp, packet.linkType, packet.frameOffset, packet.deltaMs])).toEqual([
      ["2023-11-14T22:13:20.000Z", 1, frames[0].frameOffset, 0],
      ["2023-11-14T22:13:21.000Z", 101, frames[1].frameOffset, 1000],
    ]);
    expect(result.packets.map(({ timestamp }) => Date.parse(timestamp))).toEqual(frames.map(({ timestampMs }) => timestampMs));
    expect(result).toMatchObject({ captureBytesParsed: prefix.size, captureStopReason: "invalid-record" });
    expect(index).toMatchObject({ scannedBytes: prefix.size, stopReason: "invalid-record" });
  });

  it("keeps record numbers, the epoch baseline and the classic link type in both modes", async () => {
    const bytes = classicCapture(2, 0, false);
    const view = new DataView(bytes.buffer);
    view.setUint32(20, 0x24000001, false);
    view.setUint32(28, 0, false);
    const result = parsePcap(bytes, "epoch.pcap", bytes.length, "");
    const reader = new BlobEvidenceReader(new Blob([bytes]));
    const index = await buildCaptureFrameIndex(reader);
    expect(result.packets.map(({ no, linkType, deltaMs }) => [no, linkType, deltaMs])).toEqual([[1, 1, 0], [2, 1, 1002]]);
    expect(result.packets[0]).toMatchObject({ captured: 0, protocol: "Frame" });
    expect(result).toMatchObject({ linkType: 1, captureBytesParsed: bytes.length });
    expect(index).toMatchObject({ frameCount: 2, stopReason: null, truncatedFrames: 1 });
  });

  it("respects an aborted file walk", async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(buildCaptureFrameIndex(new BlobEvidenceReader(new Blob([classicCapture(1, 1)])), { signal: controller.signal })).rejects.toMatchObject({ name: "AbortError" });
  });
});
