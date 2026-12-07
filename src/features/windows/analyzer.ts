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

import type { ExtractedStringRow, WindowsArtifactAnalysis, WindowsArtifactFinding, WindowsArtifactRecord } from "../../models";
import { hexPreview, previewText, readAscii } from "../../utils/binary";
import { formatBytes } from "../../utils/files";
import { isPrivateHost } from "../../utils/forensics";
import { decodeTextWithBom } from "../../utils/textEncoding";
import { extractPrintableStrings } from "../strings/analyzer";
import { readUint32Le } from "./binary";
import { parseLnkArtifact, SHELL_LINK_CLSID } from "./lnk";
import { parsePrefetchArtifact } from "./prefetch";
import { isUsnFile, parseMftArtifact, parseUsnArtifact } from "./ntfs";

function parseZoneIdentifier(text: string) {
  const rows: Array<[string, string]> = [];
  const findings: WindowsArtifactFinding[] = [];
  const zoneMap: Record<string, string> = { "0": "My Computer", "1": "Local Intranet", "2": "Trusted Sites", "3": "Internet", "4": "Restricted Sites" };
  const values = new Map<string, string>();
  let inZoneTransfer = !/^\s*\[ZoneTransfer\]\s*$/im.test(text);
  for (const line of text.split(/\r?\n/)) {
    const section = /^\s*\[([^\]]+)\]\s*$/.exec(line)?.[1];
    if (section) inZoneTransfer = section.toLowerCase() === "zonetransfer";
    if (!inZoneTransfer) continue;
    const item = line.match(/^([^=;\[][^=]*)=(.*)$/);
    if (item) {
      const key = item[1].trim();
      const value = item[2].trim();
      rows.push([key, value]);
      values.set(key.toLowerCase(), value);
    }
  }
  const zoneId = values.get("zoneid");
  if (zoneId) rows.push(["Zone", zoneMap[zoneId] ?? zoneId]);
  if (zoneId === "3" || zoneId === "4") findings.push({ level: "warn", title: "Internet or restricted zone recorded", detail: `ZoneId=${zoneId} (${zoneMap[zoneId]})` });
  const hostUrl = values.get("hosturl") ?? "";
  const referrerUrl = values.get("referrerurl") ?? "";
  const hostIp = values.get("hostipaddress") ?? "";
  if (hostUrl) findings.push({ level: "info", title: "HostUrl present", detail: hostUrl });
  if (hostUrl && /^http:\/\//i.test(hostUrl)) findings.push({ level: "warn", title: "Downloaded over HTTP", detail: hostUrl });
  if (hostUrl && /\.(exe|dll|scr|js|jse|vbs|vbe|ps1|hta|bat|cmd|msi|iso|img|lnk|url|zip|rar|7z)(?:$|[?#])/i.test(hostUrl)) findings.push({ level: "warn", title: "Downloaded file type worth review", detail: hostUrl });
  if (referrerUrl) findings.push({ level: "info", title: "ReferrerUrl present", detail: referrerUrl });
  if (hostUrl && referrerUrl) {
    try {
      const host = new URL(hostUrl).hostname.replace(/^www\./i, "");
      const referrer = new URL(referrerUrl).hostname.replace(/^www\./i, "");
      if (host && referrer && host !== referrer) findings.push({ level: "warn", title: "HostUrl/referrer domain mismatch", detail: `${hostUrl}\nReferrer: ${referrerUrl}` });
    } catch {
      // Keep raw values in the rows even if URL parsing fails.
    }
  }
  if (hostIp) findings.push({ level: isPrivateHost(hostIp) ? "warn" : "info", title: "Host IP recorded", detail: hostIp });
  return { rows, findings };
}

function parseRegistryExportArtifact(text: string) {
  const rows: Array<[string, string]> = [];
  const findings: WindowsArtifactFinding[] = [];
  const keys = Array.from(text.matchAll(/^\[([^\]]+)\]/gim)).map((match) => match[1]);
  const valueLines = text.split(/\r?\n/).filter((line) => /^\s*(?:@|"(?:[^"\\]|\\.)+")\s*=/.test(line));
  rows.push(["Registry keys", String(keys.length)]);
  rows.push(["Registry values", String(valueLines.length)]);
  const persistenceKeys = keys.filter((key) => /\\(?:run|runonce|runservices|winlogon|image file execution options|appinit_dlls|services|shellserviceobjectdelayload|explorer\\browser helper objects|schedule\\taskcache)(?:\\|$)/i.test(key));
  if (persistenceKeys.length) findings.push({ level: "warn", title: "Persistence-related registry key", detail: persistenceKeys.slice(0, 12).join("\n") });
  const commandLines = valueLines.filter((line) => /(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|http|\\\\|appdata|temp)/i.test(line));
  if (commandLines.length) findings.push({ level: "warn", title: "Command or path text in registry values", detail: commandLines.slice(0, 12).join("\n") });
  const deletedKeys = keys.filter((key) => key.startsWith("-"));
  if (deletedKeys.length) findings.push({ level: "info", title: "Registry deletion entries", detail: deletedKeys.slice(0, 12).join("\n") });
  rows.push(["Persistence-like keys", String(persistenceKeys.length)]);
  rows.push(["Value lines to review", String(commandLines.length)]);
  return { rows, findings };
}


export function analyzeWindowsArtifact(bytes: Uint8Array, name: string): WindowsArtifactAnalysis {
  const rows: Array<[string, string]> = [["Name", name], ["Size", formatBytes(bytes.length)], ["Header", hexPreview(bytes, 16)]];
  const findings: WindowsArtifactFinding[] = [];
  let artifactType = "Generic Windows-related File";
  let timeline: WindowsArtifactAnalysis["timeline"] = [];
  let records: WindowsArtifactRecord[] = [];
  let structuredPaths: ExtractedStringRow[] | undefined;
  let textPreviewValue = "";
  let coverage: WindowsArtifactAnalysis["coverage"] = { status: "structural" };

  const isLnk = readUint32Le(bytes, 0) === 0x4c && hexPreview(bytes.subarray(4, 20), 16) === SHELL_LINK_CLSID;
  const compressedPrefetch = readAscii(bytes, 0, 3) === "MAM" && (bytes[3] & 0x7f) === 4;
  const isPrefetch = readAscii(bytes, 4, 4) === "SCCA" || compressedPrefetch;
  const isMft = readAscii(bytes, 0, 4) === "FILE" && (
    /(?:\$MFT|\.mft)$/i.test(name) || readAscii(bytes, 1024, 4) === "FILE" || readAscii(bytes, 4096, 4) === "FILE"
  );
  if (isMft || !isLnk && !isPrefetch && isUsnFile(bytes, name)) {
    artifactType = isMft ? "NTFS $MFT" : "NTFS $UsnJrnl:$J";
    const parsed = isMft ? parseMftArtifact(bytes, name) : parseUsnArtifact(bytes, name);
    rows.push(...parsed.rows);
    findings.push(...parsed.findings);
    timeline = parsed.timeline;
    records = parsed.records;
    coverage = { status: parsed.partial ? "partial" : "structural", bytesProcessed: parsed.bytesProcessed };
  } else if (isLnk || isPrefetch) {
    const link = isLnk ? parseLnkArtifact(bytes, name) : undefined;
    const prefetch = isLnk ? undefined : parsePrefetchArtifact(bytes, name);
    const parsed = link ?? prefetch!;
    artifactType = isLnk ? "Windows Shell Link (.lnk)" : prefetch?.isPrefetch ? "Windows Prefetch (.pf)" : "MAM compressed container";
    rows.push(...parsed.rows);
    findings.push(...parsed.findings);
    timeline = parsed.timeline;
    records = prefetch?.records ?? [];
    structuredPaths = compressedPrefetch ? [] : link?.paths;
    if (parsed.partial) coverage.status = "partial";
  } else {
    const textHead = decodeTextWithBom(bytes.subarray(0, 10_000));
    const isZone = /^\s*\[ZoneTransfer\]\s*$/im.test(textHead) || /Zone\.Identifier$/i.test(name);
    const isRegistry = /^\s*(?:Windows Registry Editor Version [\d.]+|REGEDIT4)\s*$/im.test(textHead);
    if (isZone || isRegistry) {
      const limit = 2 * 1024 * 1024;
      const clipped = bytes.length > limit;
      const decoded = decodeTextWithBom(bytes.subarray(0, limit));
      const endOfLine = decoded.lastIndexOf("\n");
      const text = clipped ? decoded.slice(0, Math.max(0, endOfLine + 1)) : decoded;
      textPreviewValue = text.slice(0, 10_000);
      artifactType = isZone ? "Zone.Identifier ADS" : "Registry Export (.reg)";
      const parsed = isZone ? parseZoneIdentifier(text) : parseRegistryExportArtifact(text);
      rows.push(...parsed.rows);
      findings.push(...parsed.findings);
      if (clipped) {
        coverage = { status: "partial", bytesProcessed: limit };
        findings.push({ level: "warn", title: "Windows text analysis limit", detail: "Text analysis stops at the first 2 MiB." });
      }
    } else {
      textPreviewValue = previewText(bytes, 10_000);
    }
  }

  rows.splice(3, 0, ["Artifact type", artifactType]);
  const windowsPaths = structuredPaths ?? extractPrintableStrings(bytes.subarray(0, 8 * 1024 * 1024), 5)
    .items.filter((item) => /(?:[A-Za-z]:\\|\\\\[A-Za-z0-9_.-]+\\)/.test(item.value));
  const executablePaths = windowsPaths.filter((item) => /\.(exe|dll|scr|ps1|vbs|js|hta|bat|cmd|msi|lnk)(?:\s|$|")/i.test(item.value));
  rows.push(["Windows paths", String(windowsPaths.length)], ["Executable/script paths", String(executablePaths.length)]);
  return {
    name, size: bytes.length, artifactType, rows, timeline,
    strings: windowsPaths.slice(0, 100), textPreview: textPreviewValue, records, findings, coverage,
  };
}
