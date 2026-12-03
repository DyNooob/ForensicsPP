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

import type { PcapDnsItem, PcapTcpStream, PcapTcpStreamSegment } from "../../models";
import { readIpv6Address } from "../../utils/forensics";
import { contiguousTcpRuns, frameNumbersForRange, segmentAtOffset } from "./tcpSegments";

const HEADER_BYTES = 12;
const MAX_RETAINED_ANSWERS = 32;
const typeNames: Record<number, string> = {
  1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
  33: "SRV", 41: "OPT", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
};
const responseCodes: Record<number, string> = {
  0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
  6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADVERS",
};

export function dnsTypeName(value: number) {
  return typeNames[value] ?? String(value);
}

function escapedText(bytes: Uint8Array, nameLabel = false) {
  let text = "";
  for (const byte of bytes) {
    text += byte >= 0x20 && byte < 0x7f && byte !== 0x5c && (!nameLabel || byte !== 0x2e)
      ? String.fromCharCode(byte) : "\\" + String(byte).padStart(3, "0");
  }
  return text;
}

function readName(bytes: Uint8Array, offset: number, limit = bytes.length) {
  const labels: string[] = [];
  let cursor = offset;
  let next: number | undefined;
  let nameLength = 1;
  let pointerCount = 0;
  let pointerLimit = offset;
  while (cursor < limit) {
    const length = bytes[cursor];
    if (!length) return { name: labels.join(".") || ".", next: next ?? cursor + 1 };
    if ((length & 0xc0) === 0xc0) {
      if (cursor + 1 >= limit || ++pointerCount > 128) break;
      const target = ((length & 0x3f) << 8) | bytes[cursor + 1];
      if (target < HEADER_BYTES || target >= pointerLimit) break;
      next ??= cursor + 2;
      pointerLimit = target;
      limit = cursor;
      cursor = target;
      continue;
    }
    const start = cursor + 1;
    const end = start + length;
    nameLength += length + 1;
    if (length > 63 || end > limit || nameLength > 255) break;
    labels.push(escapedText(bytes.subarray(start, end), true));
    cursor = end;
  }
  return null;
}

export function parseDnsNameFromPayload(payload: Uint8Array, offset: number) {
  return readName(payload, offset) ?? { name: "", next: offset };
}

function answerValue(bytes: Uint8Array, view: DataView, type: number, from: number, end: number) {
  if (type === 1 && end - from === 4) return Array.from(bytes.subarray(from, end)).join(".");
  if (type === 28 && end - from === 16) return readIpv6Address(view, from);
  if (type === 2 || type === 5 || type === 12 || type === 15 || type === 33) {
    const prefix = type === 15 ? 2 : type === 33 ? 6 : 0;
    const value = readName(bytes, from + prefix, end);
    if (!value || value.next !== end) return undefined;
    if (type === 15) return view.getUint16(from) + " " + value.name;
    if (type === 33) return [view.getUint16(from), view.getUint16(from + 2), view.getUint16(from + 4), value.name].join(" ");
    return value.name;
  }
  if (type === 16) {
    const parts: string[] = [];
    for (let cursor = from; cursor < end;) {
      const start = cursor + 1;
      cursor = start + bytes[cursor];
      if (cursor > end) return undefined;
      parts.push(escapedText(bytes.subarray(start, cursor)));
    }
    return parts.join(" ");
  }
  return undefined;
}

export function parseDnsMessage(bytes: Uint8Array) {
  if (bytes.length < HEADER_BYTES) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flags = view.getUint16(2);
  const questions = view.getUint16(4);
  const answerCount = view.getUint16(6);
  const authority = view.getUint16(8);
  const additional = view.getUint16(10);
  const total = answerCount + authority + additional;
  const isResponse = Boolean(flags & 0x8000);
  if ((flags & 0x0040) || HEADER_BYTES + questions * 5 + total * 11 > bytes.length || (!isResponse && !questions)) return null;
  let cursor = HEADER_BYTES;
  let firstQuestion: { name: string; type: string } | undefined;
  let answerCode = flags & 0x0f;

  for (let index = 0; index < questions; index += 1) {
    const question = readName(bytes, cursor);
    if (!question || question.next + 4 > bytes.length) return null;
    firstQuestion ??= { name: question.name, type: dnsTypeName(view.getUint16(question.next)) };
    cursor = question.next + 4;
  }

  const answers: NonNullable<PcapDnsItem["answers"]> = [];
  for (let index = 0; index < total; index += 1) {
    const name = readName(bytes, cursor);
    if (!name || name.next + 10 > bytes.length) return null;
    const type = view.getUint16(name.next);
    const ttl = view.getUint32(name.next + 4);
    const start = name.next + 10;
    cursor = start + view.getUint16(name.next + 8);
    if (cursor > bytes.length) return null;
    if (index >= answerCount + authority && type === 41 && name.name === ".") answerCode |= (ttl >>> 24) << 4;
    if (index < Math.min(answerCount, MAX_RETAINED_ANSWERS)) {
      const recordClass = view.getUint16(name.next + 2);
      const value = (type === 1 || type === 28) && recordClass !== 1 ? undefined : answerValue(bytes, view, type, start, cursor);
      answers.push({ name: name.name, type: dnsTypeName(type), ttl, value });
    }
  }
  if (cursor !== bytes.length) return null;

  return {
    name: firstQuestion?.name ?? answers[0]?.name ?? "--",
    type: firstQuestion?.type ?? answers[0]?.type ?? "--",
    role: isResponse ? "response" as const : "query" as const,
    transactionId: view.getUint16(0),
    responseCode: isResponse ? responseCodes[answerCode] ?? String(answerCode) : undefined,
    truncated: Boolean(flags & 0x0200),
    answerCount,
    answers,
  };
}

// Frames have already been sorted and deduplicated. Copy only a message that crosses segment boundaries.
function capturedRunReader(segments: readonly PcapTcpStreamSegment[]) {
  let segment = 0;
  let offset = 0;
  return (size: number) => {
    const first = segments[segment].bytes;
    if (size <= first.length - offset) {
      const slice = first.subarray(offset, offset + size);
      offset += size;
      if (offset === first.length) {
        segment += 1;
        offset = 0;
      }
      return slice;
    }
    const result = new Uint8Array(size);
    let written = 0;
    while (written < size) {
      const bytes = segments[segment].bytes;
      const take = Math.min(size - written, bytes.length - offset);
      result.set(bytes.subarray(offset, offset + take), written);
      written += take;
      offset += take;
      if (offset === bytes.length) {
        segment += 1;
        offset = 0;
      }
    }
    return result;
  };
}

export function parseTcpDns(streams: readonly PcapTcpStream[]) {
  const items: PcapDnsItem[] = [];
  for (const stream of streams) {
    if (!stream.endpointA.endsWith(":53") && !stream.endpointB.endsWith(":53")) continue;
    for (const direction of ["a-to-b", "b-to-a"] as const) {
      const firstRun = contiguousTcpRuns(stream.segments, direction).next();
      if (firstRun.done || firstRun.value[0].gapBefore) continue;
      const run = firstRun.value;
      const source = direction === "a-to-b" ? stream.endpointA : stream.endpointB;
      const destination = direction === "a-to-b" ? stream.endpointB : stream.endpointA;
      const last = run[run.length - 1];
      const end = last.streamOffset + last.bytes.length;
      const read = capturedRunReader(run);
      // A length prefix gives no reliable way to find the next boundary after missing bytes.
      for (let offset = run[0].streamOffset; offset + 2 <= end;) {
        const prefix = read(2);
        const size = (prefix[0] << 8) | prefix[1];
        const next = offset + 2 + size;
        if (size < HEADER_BYTES || next > end) break;
        const message = parseDnsMessage(read(size));
        if (!message) break;
        const firstPacket = segmentAtOffset(run, offset);
        const lastPacket = segmentAtOffset(run, next - 1);
        items.push({
          ...message, source, destination, transport: "TCP",
          packetNo: firstPacket.packetNo, timestamp: firstPacket.timestamp,
          endPacketNo: lastPacket.packetNo === firstPacket.packetNo ? undefined : lastPacket.packetNo,
          frameNumbers: frameNumbersForRange(run, offset, next),
        });
        offset = next;
      }
    }
  }
  return items;
}
