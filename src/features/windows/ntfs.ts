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

import type { WindowsArtifactFinding, WindowsArtifactRecord, WindowsArtifactTimelineEvent } from "../../models";
import { hexPreview, readAscii } from "../../utils/binary";
import { decodeUtf16Le, makeArtifactEvent, readUint16Le, readUint32Le, windowsFiletimeToIso } from "./binary";

const MFT_RECORD_LIMIT = 20_000;
const MFT_TIMELINE_LIMIT = 3_000;
const USN_RECORD_LIMIT = 50_000;
const USN_TIMELINE_LIMIT = 10_000;
const MFT_SIZES = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

type NtfsResult = {
  records: WindowsArtifactRecord[];
  timeline: WindowsArtifactTimelineEvent[];
  rows: Array<[string, string]>;
  findings: WindowsArtifactFinding[];
  partial: boolean;
  bytesProcessed: number;
};

type MftName = {
  name: string;
  parent: string;
  parentSequence: string;
  created: string;
  modified: string;
  mftModified: string;
  accessed: string;
  namespace: number;
};

const dataView = (bytes: Uint8Array) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const offsetLabel = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const recordNumber = (reference: bigint) => (reference & 0x0000ffffffffffffn).toString();
const referenceSequence = (reference: bigint) => (reference >> 48n).toString();
const nameDecoder = new TextDecoder("utf-16le", { ignoreBOM: true });

function applyMftFixup(record: Uint8Array) {
  if (record.length < 48 || readAscii(record, 0, 4) !== "FILE") return null;
  const usaOffset = readUint16Le(record, 4) ?? 0;
  const usaCount = readUint16Le(record, 6) ?? 0;
  if (usaOffset < 0x2a || usaCount < 2 || usaOffset + usaCount * 2 > record.length) return null;
  const sectors = usaCount - 1;
  const sectorSize = record.length / sectors;
  if (![512, 1024, 2048, 4096].includes(sectorSize) || usaOffset + usaCount * 2 > sectorSize - 2) return null;
  const sequence = readUint16Le(record, usaOffset);
  for (let sector = 1; sector <= sectors; sector++) {
    if (readUint16Le(record, sector * sectorSize - 2) !== sequence) return null;
  }
  const fixed = Uint8Array.from(record);
  for (let sector = 1; sector <= sectors; sector++) {
    const saved = usaOffset + sector * 2;
    fixed.set(record.subarray(saved, saved + 2), sector * sectorSize - 2);
  }
  return fixed;
}

function detectMftRecordSize(bytes: Uint8Array) {
  const declared = readUint32Le(bytes, 0x1c);
  if (declared && MFT_SIZES.includes(declared)) return declared;
  if (readAscii(bytes, 1024, 4) === "FILE" || applyMftFixup(bytes.subarray(0, 1024))) return 1024;
  for (const size of MFT_SIZES) {
    if (readAscii(bytes, size, 4) === "FILE" || applyMftFixup(bytes.subarray(0, size)) && bytes.length >= size) return size;
  }
  return 1024;
}

function parseMftAttributes(record: Uint8Array) {
  const view = dataView(record);
  const names: MftName[] = [];
  const streams: string[] = [];
  let namedStreams = 0;
  let residentData = "";
  let cursor = view.getUint16(0x14, true);
  const declaredUsed = view.getUint32(0x18, true);
  const end = declaredUsed ? Math.min(declaredUsed, record.length) : record.length;
  let terminated = false;
  let damaged = end < declaredUsed;
  const firstPossibleAttribute = view.getUint16(4, true) + view.getUint16(6, true) * 2;
  if (cursor < Math.max(48, firstPossibleAttribute)) return { names, streams, namedStreams, residentData, damaged: true };
  for (let count = 0; count < 256 && cursor + 4 <= end; count++) {
    const type = view.getUint32(cursor, true);
    if (type === 0xffffffff) {
      terminated = true;
      break;
    }
    if (cursor + 16 > end) break;
    const length = view.getUint32(cursor + 4, true);
    const nonResident = record[cursor + 8];
    const minimum = nonResident === 1 ? 64 : 24;
    if (!type || nonResident > 1 || length < minimum || cursor + length > end) break;
    const nameLength = record[cursor + 9] * 2;
    const nameOffset = view.getUint16(cursor + 10, true);
    const attributeNameValid = !nameLength || nameOffset >= minimum && nameOffset + nameLength <= length;
    const attrName = nameLength && attributeNameValid
      ? nameDecoder.decode(record.subarray(cursor + nameOffset, cursor + nameOffset + nameLength)) : "";
    const valueLength = nonResident ? 0 : view.getUint32(cursor + 16, true);
    const valueOffset = nonResident ? 0 : view.getUint16(cursor + 20, true);
    if (!attributeNameValid || !nonResident && (valueOffset < minimum || valueOffset + valueLength > length)) {
      damaged = true;
      cursor += length;
      continue;
    }
    const valueStart = cursor + valueOffset;
    if (!nonResident && type === 0x30) {
      const fileNameBytes = valueLength >= 66 ? record[valueStart + 64] * 2 : 0;
      if (fileNameBytes && 66 + fileNameBytes <= valueLength) {
        const parent = view.getBigUint64(valueStart, true);
        names.push({
          name: nameDecoder.decode(record.subarray(valueStart + 66, valueStart + 66 + fileNameBytes)),
          parent: recordNumber(parent),
          parentSequence: referenceSequence(parent),
          created: windowsFiletimeToIso(record, valueStart + 8),
          modified: windowsFiletimeToIso(record, valueStart + 16),
          mftModified: windowsFiletimeToIso(record, valueStart + 24),
          accessed: windowsFiletimeToIso(record, valueStart + 32),
          namespace: record[valueStart + 65],
        });
      } else damaged = true;
    } else if (type === 0x80) {
      streams.push(attrName || (nonResident ? "$DATA (non-resident)" : "$DATA"));
      if (attrName) namedStreams++;
      if (!nonResident && !attrName && valueLength <= 4096) {
        residentData = hexPreview(record.subarray(valueStart, valueStart + valueLength), 64);
      }
    }
    cursor += length;
  }
  return { names, streams, namedStreams, residentData, damaged: damaged || !terminated };
}

export function parseMftArtifact(bytes: Uint8Array, source: string): NtfsResult {
  const recordSize = detectMftRecordSize(bytes);
  const records: WindowsArtifactRecord[] = [];
  const timeline: WindowsArtifactTimelineEvent[] = [];
  const findings: WindowsArtifactFinding[] = [];
  let deleted = 0, directories = 0, ads = 0, unusable = 0, damaged = 0, timelineOmitted = 0;
  const totalSlots = Math.floor(bytes.length / recordSize);
  const slots = Math.min(totalSlots, MFT_RECORD_LIMIT);

  for (let index = 0; index < slots; index++) {
    const offset = index * recordSize;
    const raw = bytes.subarray(offset, offset + recordSize);
    if (readAscii(raw, 0, 4) !== "FILE") {
      if (raw.some((byte) => byte !== 0)) unusable++;
      continue;
    }
    const record = applyMftFixup(raw);
    if (!record) {
      unusable++;
      continue;
    }
    const view = dataView(record);
    const flags = view.getUint16(0x16, true);
    const inUse = Boolean(flags & 1), directory = Boolean(flags & 2);
    if (!inUse) deleted++;
    if (directory) directories++;
    const number = view.getUint16(4, true) >= 0x30 ? view.getUint32(0x2c, true) : index;
    const sequence = view.getUint16(0x10, true);
    const parsed = parseMftAttributes(record);
    ads += parsed.namedStreams;
    if (parsed.damaged) damaged++;
    const preferred = parsed.names.find((name) => name.namespace === 1 || name.namespace === 3) ?? parsed.names[0];
    const fields: Record<string, string> = {
      Offset: offsetLabel(offset),
      Record: String(number), Sequence: String(sequence), State: inUse ? "in-use" : "deleted",
      Directory: directory ? "yes" : "no", Filename: preferred?.name ?? "--",
      "Parent record": preferred?.parent ?? "--", "Parent sequence": preferred?.parentSequence ?? "--",
      "Data streams": parsed.streams.join(", ") || "--",
    };
    if (parsed.residentData) fields["Resident data preview"] = parsed.residentData;
    const id = `mft-${offset}`;
    records.push({ id, kind: "MFT", fields, sourceRange: { offset, length: recordSize } });
    if (!preferred) continue;
    for (const [suffix, iso, label] of [
      ["created", preferred.created, "Created"], ["modified", preferred.modified, "Modified"],
      ["mft", preferred.mftModified, "MFT modified"], ["accessed", preferred.accessed, "Accessed"],
    ] as const) {
      if (iso === "--") continue;
      if (timeline.length >= MFT_TIMELINE_LIMIT) {
        timelineOmitted++;
        continue;
      }
      const event = makeArtifactEvent(`${id}-${suffix}`, iso, "NTFS FILETIME", "Windows FILETIME", source, `${preferred.name} · ${label} · MFT #${number}`);
      if (event) timeline.push({ ...event, recordId: id });
    }
  }

  const remaining = bytes.length % recordSize;
  if (unusable) findings.push({ level: "warn", title: "Unreadable MFT slots", detail: `${unusable} MFT slots had an invalid record header or update sequence.` });
  if (damaged) findings.push({ level: "warn", title: "Partial MFT attributes", detail: `${damaged} MFT records contain truncated or invalid attributes.` });
  if (remaining) findings.push({ level: "warn", title: "Truncated MFT record", detail: `${remaining} trailing bytes are shorter than one MFT record.` });
  if (slots < totalSlots) findings.push({ level: "warn", title: "MFT record limit", detail: `The MFT scan stopped after ${slots} of ${totalSlots} complete slots.` });
  if (timelineOmitted) findings.push({ level: "warn", title: "Windows timeline limit", detail: `${timelineOmitted} timestamp entries were omitted from the preview timeline.` });
  return {
    records, timeline, findings,
    partial: findings.length > 0,
    bytesProcessed: slots * recordSize,
    rows: [
      ["MFT record size", `${recordSize} B`], ["MFT slots examined", String(slots)],
      ["Valid FILE records", String(records.length)], ["Deleted records", String(deleted)], ["Directories", String(directories)],
      ["Named data streams (ADS)", String(ads)], ["Unreadable MFT slots", String(unusable)], ["Displayed records", String(records.length)],
    ],
  };
}

const USN_REASONS = [
  [0x1, "DATA_OVERWRITE"], [0x2, "DATA_EXTEND"], [0x4, "DATA_TRUNCATION"],
  [0x10, "NAMED_DATA_OVERWRITE"], [0x20, "NAMED_DATA_EXTEND"], [0x40, "NAMED_DATA_TRUNCATION"],
  [0x100, "FILE_CREATE"], [0x200, "FILE_DELETE"], [0x400, "EA_CHANGE"], [0x800, "SECURITY_CHANGE"],
  [0x1000, "RENAME_OLD_NAME"], [0x2000, "RENAME_NEW_NAME"], [0x4000, "INDEXABLE_CHANGE"], [0x8000, "BASIC_INFO_CHANGE"],
  [0x10000, "HARD_LINK_CHANGE"], [0x20000, "COMPRESSION_CHANGE"], [0x40000, "ENCRYPTION_CHANGE"],
  [0x80000, "OBJECT_ID_CHANGE"], [0x100000, "REPARSE_POINT_CHANGE"], [0x200000, "STREAM_CHANGE"],
  [0x400000, "TRANSACTED_CHANGE"], [0x800000, "INTEGRITY_CHANGE"], [0x1000000, "DESIRED_STORAGE_CLASS_CHANGE"],
  [0x80000000, "CLOSE"],
] as const;
const KNOWN_USN_REASONS = USN_REASONS.reduce((mask, [flag]) => mask | flag, 0);

function usnReasons(value: number) {
  const reasons: string[] = [];
  for (const [flag, name] of USN_REASONS) if (value & flag) reasons.push(name);
  const unseen = (value & ~KNOWN_USN_REASONS) >>> 0;
  if (unseen || !reasons.length) reasons.push(offsetLabel(unseen));
  return reasons.join(", ");
}

const USN_LAYOUTS = {
  2: { minimum: 60, parent: 16, usn: 24, time: 32, reason: 40, attributes: 52, name: 56 },
  3: { minimum: 76, parent: 24, usn: 40, time: 48, reason: 56, attributes: 68, name: 72 },
} as const;

function usnLayout(major: number) {
  return major === 2 || major === 3 ? USN_LAYOUTS[major] : undefined;
}

function plausibleName(view: DataView, cursor: number, length: number, layout: (typeof USN_LAYOUTS)[2 | 3]) {
  if (length < layout.minimum || cursor + layout.minimum > view.byteLength) return false;
  const nameLength = view.getUint16(cursor + layout.name, true);
  const nameOffset = view.getUint16(cursor + layout.name + 2, true);
  return nameOffset >= layout.minimum && (nameOffset & 1) === 0 && (nameLength & 1) === 0 && nameOffset + nameLength <= length;
}

export function isUsnFile(bytes: Uint8Array, name: string) {
  if (/(?:^|[\/:])\$?UsnJrnl(?:[:.]|$)|(?:^|[\/:])\$J$|\.j$/i.test(name)) return true;
  if (bytes.length < 8) return false;
  const view = dataView(bytes);
  const length = view.getUint32(0, true);
  const layout = usnLayout(view.getUint16(4, true));
  return Boolean(layout && length <= bytes.length && plausibleName(view, 0, length, layout));
}

function fileId128(bytes: Uint8Array, start: number) {
  return "0x" + Array.from(bytes.subarray(start, start + 16), (value) => value.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function parseUsnArtifact(bytes: Uint8Array, source: string): NtfsResult {
  const view = dataView(bytes);
  const records: WindowsArtifactRecord[] = [];
  const timeline: WindowsArtifactTimelineEvent[] = [];
  const findings: WindowsArtifactFinding[] = [];
  let cursor = 0, skippedBytes = 0, unsupported = 0, timelineOmitted = 0;

  while (cursor + 8 <= bytes.length && records.length < USN_RECORD_LIMIT) {
    const length = view.getUint32(cursor, true);
    const major = view.getUint16(cursor + 4, true);
    if (length === 0 && view.getUint32(cursor + 4, true) === 0) {
      cursor += 8;
      continue;
    }
    const layout = usnLayout(major);
    if (major === 4 && length >= 64 && length % 8 === 0 && cursor + length <= bytes.length) {
      unsupported++;
      cursor += length;
      continue;
    }
    if (!layout || cursor + length > bytes.length || !plausibleName(view, cursor, length, layout)) {
      skippedBytes += 8;
      cursor += 8;
      continue;
    }

    const rawName = cursor + view.getUint16(cursor + layout.name + 2, true);
    const nameLength = view.getUint16(cursor + layout.name, true);
    const name = nameDecoder.decode(bytes.subarray(rawName, rawName + nameLength));
    const reference = view.getBigUint64(cursor + 8, true);
    const parent = view.getBigUint64(cursor + layout.parent, true);
    const iso = windowsFiletimeToIso(bytes, cursor + layout.time);
    const reason = usnReasons(view.getUint32(cursor + layout.reason, true));
    const fields: Record<string, string> = {
      Offset: offsetLabel(cursor), Name: name || "--",
      "File reference": major === 2 ? recordNumber(reference) : fileId128(bytes, cursor + 8),
      "Parent reference": major === 2 ? recordNumber(parent) : fileId128(bytes, cursor + layout.parent),
      USN: view.getBigInt64(cursor + layout.usn, true).toString(),
      Timestamp: iso, Reason: reason, Attributes: offsetLabel(view.getUint32(cursor + layout.attributes, true)),
    };
    if (major === 2) {
      fields["File sequence"] = referenceSequence(reference);
      fields["Parent sequence"] = referenceSequence(parent);
    }
    const id = `usn-${cursor}`;
    records.push({ id, kind: `USN v${major}`, fields, sourceRange: { offset: cursor, length } });
    if (iso !== "--") {
      if (timeline.length < USN_TIMELINE_LIMIT) {
        const event = makeArtifactEvent(id, iso, "NTFS USN FILETIME", "Windows FILETIME", source, `${name || "USN record"} · ${reason}`);
        if (event) timeline.push({ ...event, recordId: id });
      } else timelineOmitted++;
    }
    cursor += length;
  }
  const capped = records.length === USN_RECORD_LIMIT && cursor < bytes.length;
  if (!capped && cursor < bytes.length) {
    if (bytes.subarray(cursor).some((byte) => byte !== 0)) skippedBytes += bytes.length - cursor;
    cursor = bytes.length;
  }
  if (skippedBytes) findings.push({ level: "warn", title: "Invalid USN data", detail: `${skippedBytes} bytes could not be assigned to a complete USN record.` });
  if (unsupported) findings.push({ level: "warn", title: "Unsupported USN records", detail: `${unsupported} USN v4 range records were skipped.` });
  if (capped) findings.push({ level: "warn", title: "USN record limit", detail: `The USN scan stopped after ${USN_RECORD_LIMIT} records.` });
  if (timelineOmitted) findings.push({ level: "warn", title: "Windows timeline limit", detail: `${timelineOmitted} timestamp entries were omitted from the preview timeline.` });
  return {
    records, timeline, findings,
    partial: findings.length > 0, bytesProcessed: cursor,
    rows: [["USN records", String(records.length)], ["Unparsed USN bytes", String(skippedBytes)], ["Unsupported USN records", String(unsupported)]],
  };
}
