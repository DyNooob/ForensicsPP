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

import {
  PCAPNG_SECTION_HEADER, isPcapngFrameBlock, readClassicCaptureMagic, readClassicPacketHeader,
  readPcapngBlockHeader, readPcapngFrameHeader, readPcapngInterface, type PcapngInterface,
} from "./captureFormat";

const MAX_CAPTURE_RECORDS = 1_000_000;

function classicHeader(view: DataView, offset: number) {
  if (offset + 24 > view.byteLength) return null;
  const magic = readClassicCaptureMagic(view, offset);
  if (!magic || view.getUint16(offset + 4, magic.little) !== 2 || view.getUint16(offset + 6, magic.little) !== 4) return null;
  const snaplen = view.getUint32(offset + 16, magic.little);
  return snaplen ? { ...magic, snaplen } : null;
}

function isSectionStart(view: DataView, offset: number) {
  return offset + 4 <= view.byteLength && view.getUint32(offset) === PCAPNG_SECTION_HEADER;
}

function sectionBoundary(view: DataView, offset: number, length: number, little: boolean) {
  const major = view.getUint16(offset + 12, little);
  const minor = view.getUint16(offset + 14, little);
  if (major !== 1 || (minor !== 0 && minor !== 2)) return null;
  const afterHeader = view.getBigInt64(offset + 16, little);
  if (afterHeader === -1n) return Infinity;
  if (afterHeader < 0n || afterHeader % 4n !== 0n) return null;
  return offset + length + Number(afterHeader);
}

function startsCapture(view: DataView, offset: number) {
  if (classicHeader(view, offset)) return true;
  if (!isSectionStart(view, offset)) return false;
  const block = readPcapngBlockHeader(view, offset);
  if (!block) return false;
  const end = offset + block.length;
  return end <= view.byteLength && view.getUint32(end - 4, block.little) === block.length &&
    sectionBoundary(view, offset, block.length, block.little) !== null;
}

/** Verifies capture framing. An unresolved candidate retains the remaining source bytes. */
export function inspectCapture(bytes: Uint8Array, offset = 0) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const isPcapng = isSectionStart(view, offset);
  if (!isPcapng && !readClassicCaptureMagic(view, offset)) return null;

  const format = isPcapng ? "PCAPNG" : "PCAP";
  const sections: number[] = [];
  let cursor = offset;
  let packets = 0;
  function result(detail?: string) {
    return {
      format, packets, sections,
      verifiedBytes: cursor - offset,
      size: (detail ? bytes.length : cursor) - offset,
      extent: detail ? "unknown" as const : "structural" as const,
      confidence: detail ? "low" as const : "medium" as const,
      detail: detail ?? "Complete capture records up to the candidate boundary.",
    };
  }

  if (!isPcapng) {
    if (offset + 24 > bytes.length) return result("The capture header is truncated.");
    const header = classicHeader(view, offset);
    if (!header) return result("The capture header is invalid or uses an unsupported version.");
    cursor += 24;
    const fractionsPerSecond = header.nano ? 1_000_000_000 : 1_000_000;
    while (cursor < bytes.length) {
      if (startsCapture(view, cursor)) break;
      if (packets >= MAX_CAPTURE_RECORDS) return result("The capture scan limit was reached.");
      if (cursor + 16 > bytes.length) return result("A capture record header is truncated.");
      const { fraction, captured, original } = readClassicPacketHeader(view, cursor, header.little);
      if (fraction >= fractionsPerSecond || captured > header.snaplen || captured > original) {
        return result("A capture record has inconsistent metadata.");
      }
      const end = cursor + 16 + captured;
      if (end > bytes.length) return result("A capture packet is truncated.");
      packets += 1;
      cursor = end;
    }
    return result();
  }

  const interfaces: PcapngInterface[] = [];
  let little: boolean | undefined;
  let sectionEnd = Infinity;
  for (let count = 0; cursor < bytes.length; count += 1) {
    const startsSection = isSectionStart(view, cursor);
    if (!startsSection && (cursor === sectionEnd || (sectionEnd === Infinity && count > 0 && classicHeader(view, cursor)))) break;
    if (count >= MAX_CAPTURE_RECORDS) return result("The capture scan limit was reached.");
    if (cursor + 12 > bytes.length) return result("A PCAPNG block header is truncated.");
    const block = readPcapngBlockHeader(view, cursor, little);
    if (!block) return result("A PCAPNG block header is invalid.");
    const { type, length, little: blockLittle } = block;
    const end = cursor + length;
    if (!startsSection && end > sectionEnd) return result("A PCAPNG block exceeds the declared section length.");
    if (end > bytes.length) return result("A PCAPNG block is truncated.");
    if (view.getUint32(end - 4, blockLittle) !== length) return result("The PCAPNG block lengths do not match.");
    if (startsSection) {
      if (sectionEnd !== Infinity && cursor !== sectionEnd) return result("A PCAPNG section ends before its declared length.");
      const boundary = sectionBoundary(view, cursor, length, blockLittle);
      if (boundary === null) return result("The PCAPNG section header is invalid or uses an unsupported version.");
      sectionEnd = boundary;
      little = blockLittle;
      sections.push(cursor);
      interfaces.length = 0;
    } else if (type === 1) {
      const info = readPcapngInterface(view, cursor, end - 4, blockLittle);
      if (!info) return result("A PCAPNG interface block is invalid.");
      interfaces.push(info);
    } else if (isPcapngFrameBlock(type)) {
      if (!readPcapngFrameHeader(view, cursor, length, type, blockLittle, interfaces)) {
        return result("A PCAPNG packet block has inconsistent metadata.");
      }
      packets += 1;
    }
    cursor = end;
  }

  if (sectionEnd !== Infinity && cursor < sectionEnd) return result("A PCAPNG section ends before its declared length.");
  return result();
}
