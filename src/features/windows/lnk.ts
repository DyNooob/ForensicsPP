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

import type { ExtractedStringRow, TimelineEvent, WindowsArtifactFinding } from "../../models";
import { hexPreview } from "../../utils/binary";
import { formatBytes } from "../../utils/files";
import { makeArtifactEvent, readUint16Le, readUint32Le, windowsFiletimeToIso } from "./binary";

export const SHELL_LINK_CLSID = "01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46";
const ansi = new TextDecoder("windows-1252");
const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });

type LinkString = {
  label: string;
  offset: number;
  width: 1 | 2;
  value: string;
};
type OffsetField = Omit<LinkString, "value">;

function describeLnkShowCommand(value: number | undefined) {
  if (value === 1) return "SW_SHOWNORMAL";
  if (value === 3) return "SW_SHOWMAXIMIZED";
  if (value === 7) return "SW_SHOWMINNOACTIVE";
  return value == null ? "--" : String(value);
}

function describeLnkFileAttributes(value: number) {
  const labels = [
    [0x00000001, "READONLY"],
    [0x00000002, "HIDDEN"],
    [0x00000004, "SYSTEM"],
    [0x00000010, "DIRECTORY"],
    [0x00000020, "ARCHIVE"],
    [0x00000040, "DEVICE"],
    [0x00000080, "NORMAL"],
    [0x00000100, "TEMPORARY"],
    [0x00000400, "REPARSE_POINT"],
    [0x00000800, "COMPRESSED"],
    [0x00001000, "OFFLINE"],
    [0x00004000, "ENCRYPTED"]
  ].filter(([flag]) => value & Number(flag)).map(([, label]) => label);
  return labels.length ? `${labels.join(", ")} (0x${value.toString(16).toUpperCase()})` : `0x${value.toString(16).toUpperCase()}`;
}

function describeLnkHotkey(value: number | undefined) {
  if (!value) return "--";
  const keyCode = value & 0xff;
  const modifierValue = (value >> 8) & 0xff;
  const modifiers = [
    modifierValue & 0x01 ? "SHIFT" : "",
    modifierValue & 0x02 ? "CTRL" : "",
    modifierValue & 0x04 ? "ALT" : ""
  ].filter(Boolean);
  const key = keyCode >= 32 && keyCode <= 126 ? String.fromCharCode(keyCode) : `VK_${keyCode}`;
  return [...modifiers, key].join("+");
}

function readBoundedString(bytes: Uint8Array, start: number, end: number, width: 1 | 2) {
  for (let offset = start; offset + width <= end; offset += width) {
    if (bytes[offset] === 0 && (width === 1 || bytes[offset + 1] === 0)) {
      return (width === 1 ? ansi : utf16).decode(bytes.subarray(start, offset));
    }
  }
  return undefined;
}

function readOffsetStrings(bytes: Uint8Array, start: number, end: number, headerSize: number,
  fields: OffsetField[], boundaries: number[], findings: WindowsArtifactFinding[]) {
  const values: LinkString[] = [];
  let invalid = 0;
  for (const field of fields) {
    if (field.offset === 0) continue;
    if (field.offset < headerSize || start + field.offset + field.width > end) {
      invalid++;
      continue;
    }
    const position = start + field.offset;
    const stop = boundaries.reduce((nearest, boundary) =>
      boundary > field.offset ? Math.min(nearest, start + boundary) : nearest, end);
    const value = readBoundedString(bytes, position, Math.min(position + 8192, stop), field.width);
    if (value === undefined) invalid++;
    else values.push({ ...field, offset: position, value });
  }
  if (invalid) findings.push({
    level: "warn", title: "Invalid LNK path boundaries", detail: `${invalid} LNK path fields have invalid offsets or lack an in-bounds terminator.`,
  });
  return values;
}

function readNetworkStrings(info: Uint8Array, start: number, end: number, absoluteOffset: number, findings: WindowsArtifactFinding[]) {
  const size = readUint32Le(info, start) ?? 0;
  const share = readUint32Le(info, start + 8) ?? 0;
  const device = readUint32Le(info, start + 12) ?? 0;
  const hasUnicode = share > 0x14;
  const header = hasUnicode ? 0x1c : 0x14;
  if (size < header || start + size > end) {
    findings.push({ level: "warn", title: "Invalid LNK network section", detail: "The network path section exceeds its declared LinkInfo bounds." });
    return [];
  }
  const validDevice = Boolean((readUint32Le(info, start + 4) ?? 0) & 1);
  const fields: OffsetField[] = [{ label: "Network share", offset: share, width: 1 }];
  if (validDevice) fields.push({ label: "Network device", offset: device, width: 1 });
  if (hasUnicode) {
    fields.push({ label: "Network share Unicode", offset: readUint32Le(info, start + 20) ?? 0, width: 2 });
    if (validDevice) fields.push({ label: "Network device Unicode", offset: readUint32Le(info, start + 24) ?? 0, width: 2 });
  }
  const positions = fields.map(({ offset }) => offset);
  return readOffsetStrings(info, start, start + size, header, fields, positions, findings)
    .map((field) => ({ ...field, offset: field.offset + absoluteOffset }));
}

function parseLnkLinkInfo(bytes: Uint8Array, cursor: number, rows: Array<[string, string]>, findings: WindowsArtifactFinding[]) {
  const size = readUint32Le(bytes, cursor) ?? 0;
  if (size < 0x1c || cursor + size > bytes.length) {
    findings.push({ level: "warn", title: "Invalid LNK LinkInfo", detail: "The LinkInfo section is missing or outside the file bounds." });
    return { paths: [], nextCursor: null };
  }
  const info = bytes.subarray(cursor, cursor + size);
  const header = readUint32Le(info, 4) ?? 0;
  const flags = readUint32Le(info, 8) ?? 0;
  rows.push(["LinkInfo size", formatBytes(size)], ["LinkInfo header size", `0x${header.toString(16).toUpperCase()}`]);
  if (header !== 0x1c && (header < 0x24 || header > size)) {
    findings.push({ level: "warn", title: "Invalid LNK LinkInfo", detail: "The LinkInfo header size is outside its declared section." });
    return { paths: [], nextCursor: cursor + size };
  }
  const local = Boolean(flags & 1), network = Boolean(flags & 2);
  rows.push(["LinkInfo flags", [
    local ? "VolumeIDAndLocalBasePath" : "",
    network ? "CommonNetworkRelativeLinkAndPathSuffix" : "",
  ].filter(Boolean).join(", ") || "--"]);

  const suffix = readUint32Le(info, 24) ?? 0;
  const fields: OffsetField[] = [{ label: "Common path suffix", offset: suffix, width: 1 }];
  if (local) fields.push({ label: "Local base path", offset: readUint32Le(info, 16) ?? 0, width: 1 });
  if (header >= 0x24) {
    fields.push({ label: "Common path suffix Unicode", offset: readUint32Le(info, 32) ?? 0, width: 2 });
    if (local) fields.push({ label: "Local base path Unicode", offset: readUint32Le(info, 28) ?? 0, width: 2 });
  }
  const volume = local ? readUint32Le(info, 12) ?? 0 : 0;
  const networkStart = network ? readUint32Le(info, 20) ?? 0 : 0;
  const boundaries = [...fields.map(({ offset }) => offset), volume, networkStart].filter((offset) => offset >= header && offset < size);
  const paths = readOffsetStrings(info, 0, size, header, fields, boundaries, findings)
    .map((field) => ({ ...field, offset: field.offset + cursor }));
  if (network) {
    const end = boundaries.reduce((nearest, offset) => offset > networkStart ? Math.min(nearest, offset) : nearest, size);
    if (networkStart < header || networkStart + 0x14 > end) {
      findings.push({ level: "warn", title: "Invalid LNK network section", detail: "The network path section exceeds its declared LinkInfo bounds." });
    } else {
      paths.push(...readNetworkStrings(info, networkStart, end, cursor, findings));
    }
  }
  for (const { label, value } of paths) if (value) rows.push([label, value]);
  return { paths, nextCursor: cursor + size };
}

export function parseLnkArtifact(bytes: Uint8Array, source: string) {
  const rows: Array<[string, string]> = [];
  const timeline: TimelineEvent[] = [];
  const findings: WindowsArtifactFinding[] = [];
  const strings: LinkString[] = [];
  const flags = readUint32Le(bytes, 20) ?? 0;
  const attrs = readUint32Le(bytes, 24) ?? 0;
  const flagLabels = [
    [0, "HasLinkTargetIDList"], [1, "HasLinkInfo"], [2, "HasName"], [3, "HasRelativePath"], [4, "HasWorkingDir"],
    [5, "HasArguments"], [6, "HasIconLocation"], [7, "IsUnicode"], [9, "HasExpString"], [13, "RunAsUser"],
  ].filter(([bit]) => flags & (1 << Number(bit))).map(([, label]) => label);
  rows.push(["Header size", "0x4C"], ["Shell Link CLSID", hexPreview(bytes.subarray(4, 20), 16)],
    ["Link flags", flagLabels.join(", ") || "--"], ["File attributes", describeLnkFileAttributes(attrs)]);
  if (bytes.length < 76) findings.push({ level: "warn", title: "Truncated Shell Link", detail: "The Shell Link header is shorter than 76 bytes." });
  const times = [["created", 28], ["accessed", 36], ["modified", 44]] as const;
  for (const [kind, offset] of times) {
    const iso = windowsFiletimeToIso(bytes, offset);
    rows.push([`Target ${kind}`, iso]);
    const event = makeArtifactEvent(`lnk-${kind}`, iso, `LNK target ${kind} FILETIME`, "Windows FILETIME", source, `Shell Link target ${kind} time`);
    if (event) timeline.push(event);
  }
  const targetSize = readUint32Le(bytes, 52);
  rows.push(
    ["Target file size", targetSize == null ? "--" : formatBytes(targetSize)],
    ["Show command", describeLnkShowCommand(readUint32Le(bytes, 60) ?? undefined)],
    ["Hotkey", describeLnkHotkey(readUint16Le(bytes, 64) ?? undefined)],
  );

  let cursor: number | null = bytes.length >= 76 ? 76 : null;
  if (cursor !== null && flags & 1) {
    const size = readUint16Le(bytes, cursor);
    if (size == null || cursor + size + 2 > bytes.length) {
      findings.push({ level: "warn", title: "Truncated Shell Link", detail: "The LinkTargetIDList exceeds the available file bytes." });
      cursor = null;
    } else {
      rows.push(["LinkTargetIDList size", formatBytes(size)]);
      cursor += size + 2;
    }
  }
  if (cursor !== null && flags & 2) {
    const parsed = parseLnkLinkInfo(bytes, cursor, rows, findings);
    strings.push(...parsed.paths);
    cursor = parsed.nextCursor;
  }
  const width = flags & 0x80 ? 2 : 1;
  const fields = [[2, "Link description"], [3, "Relative path"], [4, "Working dir"], [5, "Arguments"], [6, "Icon location"]] as const;
  for (const [bit, label] of fields) {
    if (cursor === null) break;
    if (!(flags & (1 << bit))) continue;
    const count = readUint16Le(bytes, cursor);
    if (count == null || cursor + 2 + count * width > bytes.length) {
      findings.push({ level: "warn", title: "Truncated Shell Link", detail: `The LNK ${label} string extends beyond the available file bytes.` });
      break;
    }
    cursor += 2;
    const length = count * width;
    const value = (width === 2 ? utf16 : ansi).decode(bytes.subarray(cursor, cursor + length)).replace(/\u0000+$/g, "");
    rows.push([label, value || "--"]);
    if (value) strings.push({ label, value, width, offset: cursor });
    cursor += length;
  }
  const partial = findings.length > 0;
  if (flags & (1 << 13)) findings.push({ level: "info", title: "RunAsUser flag", detail: "The shortcut requests execution under a different user." });
  const pathRows: ExtractedStringRow[] = strings.filter(({ value }) => /^(?:[A-Za-z]:\\|\\\\)/.test(value)).map(({ offset, width, value }) => ({
    id: `lnk-path-${offset}`, offset, value, encoding: width === 2 ? "UTF-16LE" : "ASCII",
    detectedType: "Path", length: value.length, risk: [],
  }));
  return { rows, timeline, findings, partial, paths: pathRows };
}
