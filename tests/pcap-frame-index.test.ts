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
import { analyzeFileBytes } from "../src/features/file/analyzer";
import { scanCarvableObjects } from "../src/features/file/carver";
import { MAX_PCAP_PACKETS, parsePcap, pcapPacketsToCsv } from "../src/features/pcap/analyzer";
import { inspectCapture } from "../src/features/pcap/carving";
import {
  buildCaptureFrameIndex, captureFramePageCsv, exportCaptureFramesCsv, readCaptureFramePage, readCaptureFrameRange,
  selectCaptureFrames, CAPTURE_PAGE_SIZE,
} from "../src/features/pcap/frameIndex";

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

describe("capture carving and file analysis", () => {
  it.each([[true, false], [false, false], [true, true], [false, true]])(
    "recognizes classic capture framing with little endian %s and nanosecond timestamps %s",
    (little, nano) => {
      const bytes = classicCapture(2, 8, little, nano);
      const embedded = Buffer.concat([Buffer.alloc(31, 0x61), bytes]);
      expect(scanCarvableObjects(embedded)).toContainEqual(expect.objectContaining({
        label: "PCAP", offset: 31, size: bytes.length, extent: "structural", confidence: "medium",
      }));
      const report = analyzeFileBytes(bytes, "capture.pcap", bytes.length);
      expect(report.binaryRows).toContainEqual(["Complete capture records", "2"]);
      expect(report.binaryRows).toContainEqual(["Verified capture bytes", String(bytes.length)]);
      expect(report.findings).not.toContainEqual(expect.objectContaining({ title: "Extension mismatch" }));
    },
  );

  it("preserves the current packet's bytes beyond the last complete packet", async () => {
    const previousEnd = 24 + (16 + 64) * 3;
    const bytes = classicCapture(4, 64).slice(0, -3);
    // An incidental marker inside the partial packet must not cut off the capture.
    bytes.set([0x25, 0x50, 0x44, 0x46], previousEnd + 16);
    const embedded = Buffer.concat([Buffer.alloc(31, 0x61), bytes]);
    expect(scanCarvableObjects(embedded)).toContainEqual(expect.objectContaining({
      label: "PCAP", offset: 31, size: bytes.length, extent: "unknown", confidence: "low",
      detail: "A capture packet is truncated.",
    }));
    const file = analyzeFileBytes(bytes, "short.pcap", bytes.length);
    expect(file.binaryRows).toContainEqual(["Verified capture bytes", String(previousEnd)]);
    expect(file.binaryRows).toContainEqual(["Available capture bytes", String(bytes.length)]);
    expect(file.trailerBytes).toHaveLength(0);
    expect(file.findings).toContainEqual(expect.objectContaining({ title: "Capture boundary unresolved" }));
    expect(parsePcap(bytes, "short.pcap", bytes.length, "")).toMatchObject({
      packets: expect.arrayContaining([expect.objectContaining({ no: 3 })]),
      captureBytesParsed: previousEnd, captureStopReason: "invalid-record",
    });
    const index = await buildCaptureFrameIndex(new BlobEvidenceReader(new Blob([bytes])));
    expect(index).toMatchObject({ frameCount: 3, scannedBytes: previousEnd, stopReason: "invalid-record" });
  });

  it("finds adjacent captures at record boundaries with no parent relation", () => {
    const classic = classicCapture(2, 8);
    const pcapng = Buffer.concat([...section(false, 101, 6, 0n), timedFrame(6, false, 1_000)]);
    const hits = scanCarvableObjects(Buffer.concat([classic, pcapng])).filter(({ extension }) => extension.startsWith("pcap"));
    expect(hits.map(({ size, extent, depth }) => [size, extent, depth])).toEqual([
      [classic.length, "structural", 0], [pcapng.length, "structural", 0],
    ]);
  });

  it("keeps PCAPNG sections together and preserves all bytes of a partial final block", async () => {
    const first = Buffer.concat([...section(true, 1, 6, 0n), timedFrame(6, true, 1_000)]);
    const second = Buffer.concat([...section(false, 101, 6, 0n), timedFrame(6, false, 2_000)]);
    const whole = Buffer.concat([first, second]);
    const bytes = whole.subarray(0, -3);
    expect(inspectCapture(whole)).toMatchObject({ packets: 2, verifiedBytes: whole.length, sections: [0, first.length] });
    const prefix = Buffer.alloc(31, 0x61);
    const hits = scanCarvableObjects(Buffer.concat([prefix, bytes])).filter(({ extension }) => extension === "pcapng");
    expect(hits).toMatchObject([{ offset: prefix.length, size: bytes.length, extent: "unknown", confidence: "low" }]);
    const index = await buildCaptureFrameIndex(new BlobEvidenceReader(new Blob([new Uint8Array(bytes)])));
    expect(inspectCapture(bytes)).toMatchObject({ packets: index.frameCount, verifiedBytes: index.scannedBytes });
    expect(index).toMatchObject({ frameCount: 1, stopReason: "invalid-record" });
  });

  it("respects a declared PCAPNG section boundary and rejects blocks crossing it", () => {
    const bytes = Buffer.concat([...section(true, 1, 6, 0n), timedFrame(6, true, 1_000)]);
    bytes.writeBigInt64LE(BigInt(bytes.length - 28), 16);
    const view = Buffer.concat([bytes, Buffer.from("extra bytes")]);
    expect(inspectCapture(view)).toMatchObject({ size: bytes.length, extent: "structural", packets: 1 });
    view.writeBigInt64LE(BigInt(bytes.length - 32), 16);
    expect(inspectCapture(view)).toMatchObject({
      size: view.length, extent: "unknown", packets: 0, detail: "A PCAPNG block exceeds the declared section length.",
    });
    view.writeBigInt64LE(BigInt(bytes.length - 24), 16);
    expect(inspectCapture(view.subarray(0, bytes.length))).toMatchObject({
      size: bytes.length, extent: "unknown", packets: 1, detail: "A PCAPNG section ends before its declared length.",
    });
  });
});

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
  it("applies inclusive UTC and frame bounds across checkpoints and exports every matching frame in capture order", async () => {
    const bytes = classicCapture(700, 16, true, true);
    const view = new DataView(bytes.buffer);
    for (let no = 1; no <= 700; no += 1) {
      const offset = 24 + (no - 1) * 32;
      view.setUint32(offset, no % 2 === 0 ? 100 : 200, true);
      view.setUint32(offset + 4, 2_000_999, true);
    }
    const reader = new BlobEvidenceReader(new Blob([bytes]));
    const index = await buildCaptureFrameIndex(reader);
    const filter = { first: 450, last: 680, fromUtcMs: 100_002, throughUtcMs: 100_002 };
    const selected = await selectCaptureFrames(reader, index, filter);
    expect(selected).toEqual({
      filter, count: 116, pages: [{ first: 450, last: 648 }, { first: 650, last: 680 }],
    });
    const page = await readCaptureFrameRange(reader, index, selected.pages![1], filter);
    expect(page.map(({ no }) => no)).toEqual(Array.from({ length: 16 }, (_, position) => 650 + position * 2));
    const exported = await exportCaptureFramesCsv(reader, index, filter);
    expect(exported.count).toBe(116);
    const csv = (await exported.blob.text()).trimEnd().split("\n");
    expect(csv).toHaveLength(117);
    expect(csv[1]).toBe("450,1970-01-01T00:01:40.002Z,14408,16,16,1,1,0");
    expect(csv.slice(101).join("\n")).toBe((await captureFramePageCsv(page).text()).trimEnd().split("\n").slice(1).join("\n"));
    const empty = await selectCaptureFrames(reader, index, { first: 450, last: 680, fromUtcMs: 250_000 });
    expect(empty).toMatchObject({ count: 0, pages: [] });
  });

  it("exports untimed PCAPNG frames with blank timestamps and keeps timestamps optional for frame-only ranges", async () => {
    const bytes = new Blob([
      ...section(true, 1, 6, 0n, 44), udpFrame(3, true), timedFrame(6, true, 1_000),
    ]);
    const reader = new BlobEvidenceReader(bytes);
    const index = await buildCaptureFrameIndex(reader);
    const range = { first: 1, last: 2 };
    expect(await selectCaptureFrames(reader, index, range)).toEqual({ filter: range, count: 2 });
    const csv = await exportCaptureFramesCsv(reader, index, range);
    expect((await csv.blob.text()).split("\n").slice(1, 3).map((line) => line.split(",").slice(0, 2))).toEqual([
      ["1", ""], ["2", "1970-01-01T00:00:00.001Z"],
    ]);
    const timed = await selectCaptureFrames(reader, index, { ...range, throughUtcMs: 1 });
    expect(timed).toMatchObject({ count: 1, pages: [{ first: 2, last: 2 }] });
  });

  it("reads in bounded windows and cancels an export before emitting a CSV", async () => {
    const reader = new BlobEvidenceReader(new Blob([classicCapture(18_400, 320)]));
    const index = await buildCaptureFrameIndex(reader);
    const read = reader.read.bind(reader);
    const reads: number[] = [];
    reader.read = (offset, length, options) => { reads.push(length); return read(offset, length, options); };
    const controller = new AbortController();
    const progress: number[] = [];
    await expect(exportCaptureFramesCsv(reader, index, { first: 501, last: 17_000 }, {
      signal: controller.signal,
      onProgress(update) {
        progress.push(update.scanned);
        controller.abort();
      },
    })).rejects.toMatchObject({ name: "AbortError" });
    expect(progress).toEqual([8192]);
    expect(reads.length).toBeGreaterThan(1);
    expect(Math.max(...reads)).toBeLessThanOrEqual(2 * 1024 * 1024);
  });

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
