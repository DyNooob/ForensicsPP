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

import type { ToolId } from "../config/app";
import { parseZipCentralDirectory, readZipDirectory, type ZipDirectory } from "../features/archive/zipDirectory";
import { inspectHeif } from "../features/image/heif";
import { sqliteSidecarKind } from "../features/sqlite/inputFiles";
import { fileSignatureForBytes, readAscii } from "../utils/binary";

export type ArtifactRoutingInput = {
  label: string;
  extension?: string;
  mime?: string;
  bytes?: Uint8Array;
};

function bytesContainAscii(bytes: Uint8Array | undefined, text: string) {
  if (!bytes?.length || !text) return false;
  const pattern = Array.from(text, (char) => char.charCodeAt(0));
  outer: for (let offset = 0; offset + pattern.length <= bytes.length; offset += 1) {
    for (let index = 0; index < pattern.length; index += 1) {
      if (bytes[offset + index] !== pattern[index]) continue outer;
    }
    return true;
  }
  return false;
}

export function analyzerForArtifact(input: ArtifactRoutingInput): ToolId {
  const descriptor = `${input.label} ${input.extension ?? ""} ${input.mime ?? ""}`.toLowerCase();
  if (/\bevtx\b|windows event log/.test(descriptor)) return "evtx";
  if (/\.plist\b|\bbplist\b|property list/.test(descriptor)) return "plist";
  if (/\.eml\b|\.msg\b|message\/rfc822|ms-outlook/.test(descriptor)) return "email";
  if (/\bntuser\.dat\b|\b(?:software|system|sam|security)\.hiv\b|registry hive|\.hiv\b/.test(descriptor)) return "registry";
  if (/\b(?:history|cookies|login data|web data|places\.sqlite|cookies\.sqlite|bookmarks|preferences|logins\.json)\b/.test(descriptor)) return "browserartifacts";
  if (/\.dmp\b|\.mdmp\b|\.mem\b|memory dump|minidump/.test(descriptor)) return "memory";
  if (/sqlite|\.db\b/.test(descriptor)) return "sqlite";
  if (/png|jpeg|jpg|gif|webp|bmp|image\//.test(descriptor)) return "image";
  if (/pdf|ole|officedocument|msword|document/.test(descriptor)) return "documentforensics";
  if (/pcap|pcapng/.test(descriptor)) return "pcap";
  if (/\bapk\b|android/.test(descriptor)) return "android";
  if (/zip|jar|archive|7z|rar|tar|cpio|gzip|bzip|xz|zstandard|zlib/.test(descriptor)) {
    if (bytesContainAscii(input.bytes, "AndroidManifest.xml") && bytesContainAscii(input.bytes, "classes.dex")) return "android";
    return "archive";
  }
  if (/fat|exfat|ntfs|ext\b|iso9660|filesystem|disk image/.test(descriptor)) return "disk";
  if (/\$mft|usnjrnl|prefetch|lnk|zone\.identifier|windows artifact/.test(descriptor)) return "windows";
  return "binary";
}

const FILE_PROBE_BYTES = 64 * 1024;
const browserArtifactNames = new Set(["history", "cookies", "login data", "web data", "places.sqlite", "cookies.sqlite", "bookmarks", "preferences", "logins.json"]);

const filenameTargets: ReadonlyArray<readonly [RegExp, ToolId]> = [
  [/\.evtx$/, "evtx"],
  [/\.plist$/, "plist"],
  [/\.(?:eml|msg)$/, "email"],
  [/\.(?:hiv|hive)$|^ntuser\.dat$|^usrclass\.dat$|^(?:software|system|sam|security|default)$/, "registry"],
  [/\.(?:mdmp|dmp|mem)$/, "memory"],
  [/\.(?:sqlite3?|db)$/, "sqlite"],
  [/\.(?:png|jpe?g|gif|webp|bmp|tiff?|heic|heif|avif)$/, "image"],
  [/\.(?:pdf|doc[xm]?|xls[xm]?|ppt[xm]?)$/, "documentforensics"],
  [/\.(?:pcap(?:ng)?|cap)$/, "pcap"],
  [/\.(?:apk|apks|xapk)$|^androidmanifest\.xml$/, "android"],
  [/\.(?:zip|jar|tar|tgz|gz|cpio)$/, "archive"],
  [/\.(?:dd|img|iso)$/, "disk"],
  [/\.(?:lnk|pf|reg|mft)$|^\$mft$|^\$usnjrnl(?::\$j)?$|:zone\.identifier$/, "windows"],
  [/\.(?:fw|rom|trx|ubi|ubifs|squashfs)$/, "firmware"]
];

function fileHint(name: string, mime: string): ToolId | undefined {
  if (browserArtifactNames.has(name)) return "browserartifacts";
  if (sqliteSidecarKind(name)) return "sqlite";
  return filenameTargets.find(([pattern]) => pattern.test(name))?.[1]
    ?? (/^image\//.test(mime) ? "image" : undefined)
    ?? (/^(?:application\/pdf|application\/msword|application\/vnd\.(?:openxmlformats-officedocument\.|ms-(?:word|excel|powerpoint)))/.test(mime) ? "documentforensics" : undefined)
    ?? (/^message\/rfc822$|^application\/vnd\.ms-outlook$/.test(mime) ? "email" : undefined)
    ?? (/^application\/(?:vnd\.tcpdump\.pcap|x-pcapng)$/.test(mime) ? "pcap" : undefined)
    ?? (/^application\/vnd\.android\.package-archive$/.test(mime) ? "android" : undefined)
    ?? (/^application\/(?:zip|gzip|x-tar|x-cpio)$/.test(mime) ? "archive" : undefined);
}

export function analyzerForZipDirectory(directory: ZipDirectory | null, name = "", mime = ""): ToolId {
  const names = directory?.entries.map(entry => entry.name);
  if (names?.includes("AndroidManifest.xml")) return "android";
  if (names?.includes("[Content_Types].xml") && names.some((name) => /^(?:word|xl|ppt)\//.test(name))) return "documentforensics";
  if (directory && !directory.issue) {
    if (/\.(?:apk|apks|xapk)$/.test(name) && names?.some(entry => /\.apk$/i.test(entry))) return "android";
    return "archive";
  }
  if (/\.(?:apk|apks|xapk)$/.test(name) || mime === "application/vnd.android.package-archive") return "android";
  if (/\.(?:doc|xls|ppt)[xm]$/.test(name) || mime.startsWith("application/vnd.openxmlformats-officedocument.")) return "documentforensics";
  return "archive";
}

async function fileContentTarget(bytes: Uint8Array, file: File, hint: ToolId | undefined): Promise<ToolId | undefined> {
  const ascii = (offset: number, length: number) => readAscii(bytes, offset, length);
  const signature = fileSignatureForBytes(bytes)?.extensions[0];
  switch (signature) {
    case "png": case "jpg": case "bmp": case "tif": return "image";
    case "gif": if (/^GIF8[79]a$/.test(ascii(0, 6))) return "image"; break;
    case "webp": return ascii(8, 4) === "WEBP" ? "image" : "binary";
    case "mp4": return inspectHeif(bytes).isHeif ? "image" : "binary";
    case "pdf": if (ascii(0, 5) === "%PDF-") return "documentforensics"; break;
    case "doc": return hint === "email" ? "email" : "documentforensics";
    case "zip": {
      const directory = bytes.length === file.size
        ? parseZipCentralDirectory(bytes)
        : await readZipDirectory(file, { maxDirectoryBytes: 1024 * 1024 }).catch(() => null);
      return analyzerForZipDirectory(directory, file.name.toLowerCase(), file.type.toLowerCase());
    }
    case "gz": if (bytes[2] === 8) return "archive"; break;
    case "sqlite":
      if (ascii(0, 16) === "SQLite format 3\0") return hint === "browserartifacts" ? hint : "sqlite";
      break;
    case "pcapng": case "pcap": return "pcap";
    case "elf": case "exe": case "macho": case "class":
    case "rar": case "7z": case "xz": case "bz2":
    case "mp3": case "ogg": case "flac": case "rtf": case "ps":
      return "binary";
  }
  const head = ascii(0, 8);
  if (head === "ElfFile\0") return "evtx";
  if (head === "bplist00") return "plist";
  if (head.startsWith("regf")) return "registry";
  if (head.startsWith("MDMP")) return "memory";
  if (head.startsWith("070701") || head.startsWith("070702") || ascii(257, 5) === "ustar") return "archive";
  if (ascii(0x8001, 5) === "CD001" || ascii(512, 8) === "EFI PART" || ascii(4096, 8) === "EFI PART") return "disk";
  if (bytes.length >= 4 && [0xa1b23c4d, 0x4d3cb2a1].includes(new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0))) return "pcap";
  return undefined;
}

/** Probe the header, and for ZIP-based formats read a bounded directory range. */
export async function analyzerForFile(file: File): Promise<{ target: ToolId; fromContent: boolean }> {
  const hint = fileHint(file.name.toLowerCase(), file.type.toLowerCase());
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await file.slice(0, FILE_PROBE_BYTES).arrayBuffer());
  } catch {
    return { target: hint ?? "binary", fromContent: false };
  }
  const detected = await fileContentTarget(bytes, file, hint);
  return { target: detected ?? hint ?? "binary", fromContent: Boolean(detected) };
}

export function analyzerTargetLabel(tool: ToolId, english: boolean) {
  const labels: Partial<Record<ToolId, [string, string]>> = {
    sqlite: ["SQLite", "SQLite"],
    image: ["图片", "Image"],
    documentforensics: ["文档取证", "Document"],
    android: ["Android APK", "Android APK"],
    archive: ["压缩包", "Archive"],
    disk: ["磁盘镜像", "Disk Image"],
    windows: ["Windows", "Windows"],
    pcap: ["流量包", "PCAP"],
    binary: ["二进制", "Binary"]
  };
  return labels[tool]?.[english ? 1 : 0] ?? tool;
}
