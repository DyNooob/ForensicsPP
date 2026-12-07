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

import type { TimelineEvent, WindowsArtifactFinding, WindowsArtifactRecord } from "../../models";
import { crc32, readAscii } from "../../utils/binary";
import { formatBytes } from "../../utils/files";
import { decodeUtf16Le, makeArtifactEvent, readUint32Le, windowsFiletimeToIso } from "./binary";
import { expandXpressHuffman } from "./xpressHuffman";

const HEADER_SIZE = 84;
const MAX_MAM_BYTES = 32 * 1024 * 1024;
const MAX_PREFETCH_FILES = 4096;
const MAPPED_NAME_BUDGET = 4 * 1024 * 1024;
const LAYOUTS: Readonly<Record<number, { runTimes: number; timeOffset: number; countOffset: number }>> = {
  17: { runTimes: 1, timeOffset: 120, countOffset: 144 },
  23: { runTimes: 1, timeOffset: 128, countOffset: 152 },
  26: { runTimes: 8, timeOffset: 128, countOffset: 208 },
  31: { runTimes: 8, timeOffset: 128, countOffset: 200 },
};

function expandMam(bytes: Uint8Array) {
  const size = readUint32Le(bytes, 4);
  if (size == null || size < HEADER_SIZE || size > MAX_MAM_BYTES) {
    throw new Error("The MAM expansion size is invalid or exceeds the 32 MiB limit.");
  }
  const checksum = bytes[3] === 0x84;
  if (checksum) {
    const expected = readUint32Le(bytes, 8);
    if (expected == null) throw new Error("The MAM checksum field is truncated.");
    const copy = Uint8Array.from(bytes);
    copy.fill(0, 8, 12);
    if (crc32(copy) !== expected) throw new Error("The MAM CRC-32 does not match the stored checksum.");
  }
  return expandXpressHuffman(bytes.subarray(checksum ? 12 : 8), size);
}

function readMappedFiles(file: Uint8Array, version: number, compressed: boolean) {
  const records: WindowsArtifactRecord[] = [];
  const metricsOffset = readUint32Le(file, HEADER_SIZE) ?? 0;
  const declaredCount = readUint32Le(file, HEADER_SIZE + 4) ?? 0;
  if (!declaredCount) return { records, declaredCount, incomplete: false };
  const traceOffset = readUint32Le(file, HEADER_SIZE + 8) ?? 0;
  const namesOffset = readUint32Le(file, HEADER_SIZE + 16) ?? 0;
  const namesSize = readUint32Le(file, HEADER_SIZE + 20) ?? 0;
  if (metricsOffset < HEADER_SIZE + 36 || namesOffset <= metricsOffset || namesOffset >= file.length) {
    return { records, declaredCount, incomplete: true };
  }
  const metricsEnd = traceOffset > metricsOffset ? Math.min(traceOffset, namesOffset) : namesOffset;
  const namesEnd = Math.min(file.length, namesOffset + namesSize);
  const size = version === 17 ? 20 : 32;
  const nameField = version === 17 ? 8 : 12;
  const count = Math.min(MAX_PREFETCH_FILES, declaredCount, Math.floor((metricsEnd - metricsOffset) / size));
  let nameBytes = 0;
  for (let index = 0; index < count; index++) {
    const offset = metricsOffset + index * size + nameField;
    const start = readUint32Le(file, offset);
    const length = readUint32Le(file, offset + 4);
    if (start == null || !length || length > 32767 || start % 2 || namesOffset + start + length * 2 > namesEnd) continue;
    nameBytes += length * 2;
    if (nameBytes > MAPPED_NAME_BUDGET) break;
    const position = namesOffset + start;
    const name = decodeUtf16Le(file.subarray(position, position + length * 2));
    if (!name) continue;
    records.push({
      id: `prefetch-file-${index}`,
      kind: "Prefetch file",
      fields: {
        Name: name,
        "Metric index": String(index),
        [compressed ? "Expanded offset" : "Offset"]: `0x${position.toString(16).toUpperCase()}`,
      },
      ...(!compressed && { sourceRange: { offset: position, length: length * 2 } }),
    });
  }
  const incomplete = records.length !== declaredCount || namesOffset + namesSize > file.length;
  return { records, declaredCount, incomplete };
}

export function parsePrefetchArtifact(sourceBytes: Uint8Array, source: string) {
  const rows: Array<[string, string]> = [];
  const timeline: TimelineEvent[] = [];
  const findings: WindowsArtifactFinding[] = [];
  const compressed = readAscii(sourceBytes, 0, 3) === "MAM";
  let bytes = sourceBytes;
  if (compressed) {
    const declaredSize = readUint32Le(sourceBytes, 4);
    rows.push(["Compression", "MAM / XPRESS Huffman"], ["Declared expanded size", declaredSize ? formatBytes(declaredSize) : "--"]);
    try {
      bytes = expandMam(sourceBytes);
    } catch (error) {
      findings.push({
        level: "warn", title: "Prefetch decompression failed",
        detail: error instanceof Error ? error.message : "The MAM container could not be expanded.",
      });
      return { rows, timeline, findings, partial: true, records: [], isPrefetch: true };
    }
    if (readAscii(bytes, 4, 4) !== "SCCA") {
      findings.push({ level: "info", title: "MAM payload format", detail: "The expanded MAM data lacks the SCCA signature." });
      return { rows, timeline, findings, partial: false, records: [], isPrefetch: false };
    }
  }

  const version = readUint32Le(bytes, 0) ?? 0;
  const declaredSize = readUint32Le(bytes, 12) ?? 0;
  const file = declaredSize ? bytes.subarray(0, declaredSize) : bytes;
  const executable = decodeUtf16Le(file.subarray(16, 76)).split("\u0000", 1)[0];
  const hash = readUint32Le(file, 76);
  rows.push(
    ["Prefetch version", String(version)],
    ["Signature", "SCCA"],
    ["Declared size", declaredSize ? formatBytes(declaredSize) : "--"],
    ["Executable", executable || "--"],
    ["Prefetch hash", hash == null ? "--" : `0x${hash.toString(16).toUpperCase().padStart(8, "0")}`],
  );
  let partial = file.length < HEADER_SIZE;
  if (declaredSize && declaredSize !== bytes.length) {
    findings.push({ level: "warn", title: "Prefetch size mismatch", detail: `Header declares ${formatBytes(declaredSize)}, file has ${formatBytes(bytes.length)}.` });
    partial = true;
  }

  const metricsOffset = readUint32Le(file, HEADER_SIZE);
  const layout = version === 30
    ? metricsOffset === 296 ? LAYOUTS[31] : metricsOffset === 304 ? LAYOUTS[26] : undefined
    : LAYOUTS[version];
  if (!layout) {
    findings.push({
      level: "warn", title: "Unsupported Prefetch layout",
      detail: `Run history is unavailable for Prefetch version ${version} with metrics offset ${metricsOffset ?? "--"}.`,
    });
    return { rows, timeline, findings, partial: true, records: [], isPrefetch: true };
  }

  const info = metricsOffset && metricsOffset >= HEADER_SIZE ? file.subarray(0, metricsOffset) : file;
  const runCount = readUint32Le(info, layout.countOffset);
  rows.push(["Run count", String(runCount ?? "--")]);
  for (let index = 0; index < layout.runTimes; index++) {
    const iso = windowsFiletimeToIso(info, layout.timeOffset + index * 8);
    if (iso === "--") continue;
    rows.push([index ? `Last run ${index + 1}` : "Last run", iso]);
    const event = makeArtifactEvent(`pf-last-run-${index}`, iso, "Prefetch last run FILETIME", "Windows FILETIME", source,
      `${executable || "Executable"} last run ${index + 1}`);
    if (event) timeline.push(event);
  }
  if (runCount == null || layout.timeOffset + layout.runTimes * 8 > info.length) {
    findings.push({ level: "warn", title: "Truncated Prefetch run history", detail: "Some run-history fields extend beyond the available Prefetch file information." });
    partial = true;
  }
  if (executable && /\.(scr|ps1|vbs|js|hta|bat|cmd)$/i.test(executable)) {
    findings.push({ level: "warn", title: "Script-like executable in Prefetch", detail: executable });
  }
  if (/^(?:POWERSHELL|PWSH|CMD|MSHTA|RUNDLL32|REGSVR32|WSCRIPT|CSCRIPT|CERTUTIL|BITSADMIN|WMIC|SCHTASKS|REG|NET|CURL|MSBUILD)\.EXE$/i.test(executable)) {
    findings.push({ level: "info", title: "Windows utility in Prefetch", detail: `${executable} appears in the Prefetch record.` });
  }
  const mapped = readMappedFiles(file, version, compressed);
  if (mapped.declaredCount) rows.push(
    ["Declared file metrics", String(mapped.declaredCount)],
    ["Mapped files read", String(mapped.records.length)],
  );
  if (mapped.incomplete) {
    findings.push({
      level: "warn", title: "Partial Prefetch file list",
      detail: `Read ${mapped.records.length} of ${mapped.declaredCount} Prefetch file metrics within the file and preview bounds.`,
    });
    partial = true;
  }
  return { rows, timeline, findings, partial, records: mapped.records, isPrefetch: true };
}
