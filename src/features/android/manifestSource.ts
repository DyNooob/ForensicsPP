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

import type { AndroidApkEntry, AndroidManifestInfo, AndroidManifestSource, AndroidSigningInfo } from "../../models";

export type AndroidManifestSourceInfo = {
  manifestSource: AndroidManifestSource;
  rows: Array<[string, string]>;
  findings: AndroidManifestInfo["findings"];
  entries?: AndroidApkEntry[];
  signing?: AndroidSigningInfo;
  axmlRows: Array<[string, string]>;
  axmlFindings: AndroidManifestInfo["findings"];
};

export type AndroidManifestWorkerRequest = { bytes: Uint8Array; manifestValidation: MessagePort };

export type AndroidManifestWorkerResult = { xml: string; sourceInfo: AndroidManifestSourceInfo };

export function isAndroidBinaryXml(bytes: Uint8Array) {
  return bytes.length >= 2 && bytes[0] === 0x03 && bytes[1] === 0x00;
}

export function decodeAndroidTextManifest(bytes: Uint8Array) {
  const [first, second] = bytes;
  // Without a BOM, UTF-16 XML starts with an ASCII markup character and a zero byte.
  const isUtf16Le = (first === 0xff && second === 0xfe) || (first === 0x3c && second === 0);
  const isUtf16Be = (first === 0xfe && second === 0xff) || (first === 0 && second === 0x3c);
  return new TextDecoder(isUtf16Le ? "utf-16le" : isUtf16Be ? "utf-16be" : "utf-8").decode(bytes);
}

export function androidManifestXmlForUtf8Download(xml: string) {
  return xml.replace(/^(\uFEFF?<\?xml\s+[^?]*?\bencoding\s*=\s*)(["'])[^"']*\2/, "$1$2UTF-8$2");
}

export function resolveAndroidManifestSource(info: AndroidManifestInfo): AndroidManifestSource {
  if (info.manifestSource) return info.manifestSource;

  const axmlRows = info.axmlRows ?? [];
  const isText = axmlRows.some(([label, detail]) => label === "AXML format" && detail.startsWith("plain XML"));
  const isBinary = axmlRows.some(([label]) => label === "AXML declared size");
  const nestedApkPath = info.apkRows?.find(([label]) => label === "Selected nested APK")?.[1];
  const isArchive = Boolean(info.signing || info.apkEntries?.length || info.apkRows?.length ||
    info.sourceFormat === "apk" || info.sourceFormat === "APK archive / binary manifest");

  const manifestEncoding = isText || info.sourceFormat === "XML / decoded AXML" ? "xml" : isBinary ? "axml" : "unknown";
  if (nestedApkPath) return { kind: "apk-container", manifestEncoding, nestedApkPath };
  if (isArchive) return { kind: "apk", manifestEncoding };
  return { kind: manifestEncoding === "unknown" && !axmlRows.length ? "unknown" : "manifest", manifestEncoding };
}

export function androidManifestSourceLabel(source: AndroidManifestSource) {
  const manifest = source.manifestEncoding === "axml" ? "Binary AXML manifest" :
    source.manifestEncoding === "xml" ? "XML manifest" : "Manifest encoding unknown";
  if (source.kind === "apk") return `APK · ${manifest}`;
  if (source.kind === "apk-container") return `APK container · ${manifest}`;
  if (source.kind === "unknown") return "Android source format unknown";
  return manifest;
}

export function androidManifestSourceMediaType(source: AndroidManifestSource): string {
  if (source.kind === "apk") return "application/vnd.android.package-archive";
  if (source.kind === "apk-container") return "application/zip";
  if (source.kind === "manifest" && source.manifestEncoding === "xml") return "application/xml";
  return "application/octet-stream";
}

export function reconcileAndroidManifestSource(info: AndroidManifestInfo): AndroidManifestInfo {
  const manifestSource = resolveAndroidManifestSource(info);
  const rows = info.axmlRows ?? [];
  const axmlRows = manifestSource.manifestEncoding === "xml"
    ? rows.filter(([label, detail]) => label !== "AXML format" || !detail.startsWith("plain XML"))
    : rows;
  return { ...info, manifestSource, sourceFormat: androidManifestSourceLabel(manifestSource), axmlRows };
}
