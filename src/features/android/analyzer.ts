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

import { unzipSync } from "fflate";
import type { AndroidApkEntry, AndroidComponent, AndroidManifestInfo, AndroidManifestSource, AndroidPermissionDeclaration, AndroidSkippedApk } from "../../models";
import { fileSignatureForBytes, fileSignatures, previewText, shannonEntropy } from "../../utils/binary";
import { archiveExtension, formatBytes } from "../../utils/files";
import { androidPermissionApiRanges, androidPermissionSeverity, reconcileAndroidPermissionReview, summarizeAndroidPermissions } from "./permissionReview";
import { validateZipExpansion, zipEntryPayload, type ZipDirectoryEntry } from "../archive/zipDirectory";
import { inflateZipEntry } from "../archive/zipEntry";
import { inspectApkSigningBlock } from "./signing";
import { androidManifestSourceLabel, decodeAndroidTextManifest, isAndroidBinaryXml, type AndroidManifestSourceInfo } from "./manifestSource";
import { androidBasePermissionEvidence, androidTargetApi, componentExportedEffective, reconcileAndroidComponentExposure, summarizeAndroidComponentExposure } from "./componentExposure";

const androidNamespace = "http://schemas.android.com/apk/res/android";

const androidResourceNames: Record<number, string> = {
  0x01010000: "theme",
  0x01010001: "label",
  0x01010002: "icon",
  0x01010003: "name",
  0x01010006: "permission",
  0x01010007: "readPermission",
  0x01010008: "writePermission",
  0x01010009: "protectionLevel",
  0x0101000a: "permissionGroup",
  0x0101000b: "sharedUserId",
  0x0101000c: "hasCode",
  0x0101000d: "persistent",
  0x0101000e: "enabled",
  0x0101000f: "debuggable",
  0x01010010: "exported",
  0x01010011: "process",
  0x01010012: "taskAffinity",
  0x01010013: "multiprocess",
  0x01010014: "finishOnTaskLaunch",
  0x01010015: "clearTaskOnLaunch",
  0x01010016: "stateNotNeeded",
  0x01010017: "excludeFromRecents",
  0x01010018: "authorities",
  0x01010019: "syncable",
  0x0101001b: "grantUriPermissions",
  0x0101001c: "priority",
  0x0101001d: "launchMode",
  0x0101001e: "screenOrientation",
  0x0101001f: "configChanges",
  0x01010020: "description",
  0x01010021: "targetPackage",
  0x01010024: "value",
  0x01010025: "resource",
  0x01010026: "mimeType",
  0x01010027: "scheme",
  0x01010028: "host",
  0x01010029: "port",
  0x0101002a: "path",
  0x0101002b: "pathPrefix",
  0x0101002c: "pathPattern",
  0x0101002d: "action",
  0x0101002e: "data",
  0x0101002f: "targetClass",
  0x01010036: "id",
  0x01010039: "tag",
  0x0101003d: "manageSpaceActivity",
  0x0101003f: "allowClearUserData",
  0x01010066: "permissionGroup",
  0x0101006c: "required",
  0x0101021f: "hardwareAccelerated",
  0x0101020c: "minSdkVersion",
  0x0101021b: "versionCode",
  0x0101021c: "versionName",
  0x01010271: "maxSdkVersion",
  0x01010270: "targetSdkVersion",
  0x01010280: "allowBackup",
  0x010102be: "installLocation",
  0x010102c9: "largeHeap",
  0x01010327: "requiresSmallestWidthDp",
  0x01010328: "compatibleWidthLimitDp",
  0x01010329: "largestWidthLimitDp",
  0x010103a9: "supportsRtl",
  0x010104ec: "usesCleartextTraffic",
  0x010104f1: "networkSecurityConfig",
  0x01010572: "compileSdkVersion",
  0x01010573: "compileSdkVersionCodename",
  0x01010591: "requestLegacyExternalStorage",
  0x010105c3: "foregroundServiceType",
  0x010105c4: "directBootAware",
  0x0101063e: "usesPermissionFlags"
};

function xmlEscape(value: string) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function readLength8(bytes: Uint8Array, offset: number): [number, number] {
  if (offset >= bytes.length) throw new Error("Invalid AXML string length");
  const first = bytes[offset];
  if ((first & 0x80) === 0) return [first, offset + 1];
  if (offset + 1 >= bytes.length) throw new Error("Invalid AXML string length");
  return [((first & 0x7f) << 7) | bytes[offset + 1], offset + 2];
}

function readLength16(view: DataView, offset: number): [number, number] {
  const first = view.getUint16(offset, true);
  if ((first & 0x8000) === 0) return [first, offset + 2];
  return [((first & 0x7fff) << 16) | view.getUint16(offset + 2, true), offset + 4];
}

function parseAndroidStringPool(bytes: Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const headerSize = view.getUint16(2, true);
  if (headerSize < 28) throw new Error("Invalid AXML string pool header");
  const stringCount = view.getUint32(8, true);
  if (!stringCount) return [];
  const styleCount = view.getUint32(12, true);
  const flags = view.getUint32(16, true);
  const stringsStart = view.getUint32(20, true);
  const stringsEnd = view.getUint32(24, true) || bytes.length;
  if (stringsStart < headerSize + 4 * (stringCount + styleCount) || stringsStart >= stringsEnd || stringsEnd > bytes.length) {
    throw new Error("Invalid AXML string pool bounds");
  }
  const utf8 = Boolean(flags & 0x100);
  const decoder = new TextDecoder(utf8 ? "utf-8" : "utf-16le");
  const stringBytes = bytes.subarray(0, stringsEnd);
  const strings: string[] = [];
  for (let index = 0; index < stringCount; index += 1) {
    const stringOffset = stringsStart + view.getUint32(headerSize + index * 4, true);
    if (stringOffset >= stringsEnd) throw new Error("Invalid AXML string offset");
    const [length, dataOffset] = utf8
      ? readLength8(stringBytes, readLength8(stringBytes, stringOffset)[1])
      : readLength16(view, stringOffset);
    const dataEnd = dataOffset + length * (utf8 ? 1 : 2);
    if (dataEnd > stringsEnd) throw new Error("Invalid AXML string bounds");
    strings.push(decoder.decode(bytes.subarray(dataOffset, dataEnd)));
  }
  return strings;
}

function androidString(strings: string[], index: number) {
  return index >= 0 && index < strings.length ? strings[index] : "";
}

function formatAndroidTypedValue(dataType: number, data: number, strings: string[]) {
  if (dataType === 0x03) return androidString(strings, data);
  if (dataType === 0x10) return String(data | 0);
  if (dataType === 0x11) return `0x${data.toString(16)}`;
  if (dataType === 0x12) return data ? "true" : "false";
  if (dataType === 0x01) return `@0x${data.toString(16).padStart(8, "0")}`;
  if (dataType === 0x02) return `?0x${data.toString(16).padStart(8, "0")}`;
  if (dataType === 0x04) {
    const buffer = new ArrayBuffer(4);
    new DataView(buffer).setUint32(0, data, true);
    return String(new DataView(buffer).getFloat32(0, true));
  }
  if (dataType >= 0x1c && dataType <= 0x1f) return `#${data.toString(16).padStart(8, "0")}`;
  return String(data);
}

function formatAndroidAttributeValue(name: string, dataType: number, data: number, strings: string[], raw: string) {
  if (raw) return raw;
  if (name === "protectionLevel" && (dataType === 0x10 || dataType === 0x11)) {
    const base = data & 0x0f;
    const baseName = ({ 0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem" } as Record<number, string>)[base] ?? `0x${base.toString(16)}`;
    const flags = [
      data & 0x10 ? "privileged" : "",
      data & 0x20 ? "development" : "",
      data & 0x40 ? "appop" : "",
      data & 0x80 ? "pre23" : "",
      data & 0x100 ? "installer" : "",
      data & 0x200 ? "verifier" : "",
      data & 0x400 ? "preinstalled" : "",
      data & 0x800 ? "setup" : "",
      data & 0x1000 ? "instant" : "",
      data & 0x2000 ? "runtime" : ""
    ].filter(Boolean);
    return [baseName, ...flags].join("|");
  }
  if (name === "launchMode" && (dataType === 0x10 || dataType === 0x11)) {
    return ({ 0: "standard", 1: "singleTop", 2: "singleTask", 3: "singleInstance", 4: "singleInstancePerTask" } as Record<number, string>)[data] ?? String(data);
  }
  if (name === "installLocation" && (dataType === 0x10 || dataType === 0x11)) {
    return ({ 0: "auto", 1: "internalOnly", 2: "preferExternal" } as Record<number, string>)[data] ?? String(data);
  }
  return formatAndroidTypedValue(dataType, data, strings);
}

function decodeAndroidBinaryXml(bytes: Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint16(0, true) !== 0x0003) throw new Error("Not an Android binary XML document");
  let offset = view.getUint16(2, true);
  let strings: string[] = [];
  const resourceIds: number[] = [];
  const namespaces: Record<string, string> = {};
  const output: string[] = [];
  const stack: string[] = [];
  let rootStarted = false;

  while (offset + 8 <= bytes.length) {
    const type = view.getUint16(offset, true);
    const headerSize = view.getUint16(offset + 2, true);
    const size = view.getUint32(offset + 4, true);
    const end = offset + size;
    const extension = offset + headerSize;
    if (headerSize < 8 || size < headerSize || end > bytes.length) throw new Error("Invalid AXML chunk bounds");

    if (type === 0x0001) {
      strings = parseAndroidStringPool(bytes.subarray(offset, end));
    } else if (type === 0x0180) {
      for (let cursor = offset + 8; cursor + 4 <= offset + size; cursor += 4) {
        resourceIds.push(view.getUint32(cursor, true));
      }
    } else if (type === 0x0100) {
      if (headerSize < 16 || extension + 8 > end) throw new Error("Invalid AXML namespace");
      const prefix = androidString(strings, view.getInt32(extension, true));
      const uri = androidString(strings, view.getInt32(extension + 4, true));
      if (prefix && uri) namespaces[prefix] = uri;
    } else if (type === 0x0102) {
      if (headerSize < 16 || extension + 20 > end) throw new Error("Invalid AXML start element");
      const nameIndex = view.getInt32(extension + 4, true);
      const tagName = androidString(strings, nameIndex);
      // AXML stores the attribute offset relative to ResXMLTree_attrExt.
      const attrStart = view.getUint16(extension + 8, true);
      const attrSize = view.getUint16(extension + 10, true);
      const attrCount = view.getUint16(extension + 12, true);
      if (attrCount && (attrSize < 20 || attrStart < 20 || extension + attrStart + attrCount * attrSize > end)) {
        throw new Error("Invalid AXML attribute bounds");
      }
      const attrs: string[] = [];
      if (!rootStarted) {
        Object.entries(namespaces).forEach(([prefix, uri]) => attrs.push(prefix ? `xmlns:${prefix}="${xmlEscape(uri)}"` : `xmlns="${xmlEscape(uri)}"`));
        if (!Object.values(namespaces).includes(androidNamespace)) attrs.push(`xmlns:android="${androidNamespace}"`);
        rootStarted = true;
      }
      for (let index = 0; index < attrCount; index += 1) {
        const attrOffset = extension + attrStart + index * attrSize;
        const attrNs = view.getInt32(attrOffset, true);
        const attrNameIndex = view.getInt32(attrOffset + 4, true);
        const rawValueIndex = view.getInt32(attrOffset + 8, true);
        const dataType = bytes[attrOffset + 15];
        const data = view.getUint32(attrOffset + 16, true);
        const resourceName = androidResourceNames[resourceIds[attrNameIndex]];
        const localName = androidString(strings, attrNameIndex) || resourceName || `attr_${index}`;
        const attrNsUri = androidString(strings, attrNs);
        const prefix = attrNsUri === androidNamespace ? "android:" : "";
        const raw = androidString(strings, rawValueIndex);
        const value = formatAndroidAttributeValue(localName, dataType, data, strings, raw);
        attrs.push(`${prefix}${localName}="${xmlEscape(value)}"`);
      }
      const name = tagName;
      output.push(`${"  ".repeat(stack.length)}<${name}${attrs.length ? ` ${attrs.join(" ")}` : ""}>`);
      stack.push(name);
    } else if (type === 0x0103) {
      if (headerSize < 16 || extension + 8 > end) throw new Error("Invalid AXML end element");
      const name = stack.pop() || androidString(strings, view.getInt32(extension + 4, true));
      output.push(`${"  ".repeat(stack.length)}</${name}>`);
    }

    offset = end;
  }

  if (!output.length) throw new Error("Binary XML did not contain readable tags");
  return output.join("\n");
}

function inspectAndroidBinaryXml(bytes: Uint8Array) {
  const rows: Array<[string, string]> = [];
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  if (!isAndroidBinaryXml(bytes)) return { rows, findings };
  try {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const declaredSize = view.getUint32(4, true);
    let offset = view.getUint16(2, true);
    let stringCount = 0;
    let resourceIds = 0;
    let startTags = 0;
    let endTags = 0;
    let namespaces = 0;
    let maxAttrs = 0;
    let totalAttrs = 0;
    let maxDepth = 0;
    let depth = 0;
    const chunkTypes: Record<string, number> = {};
    while (offset + 8 <= bytes.length) {
      const type = view.getUint16(offset, true);
      const size = view.getUint32(offset + 4, true);
      const key = `0x${type.toString(16).padStart(4, "0")}`;
      chunkTypes[key] = (chunkTypes[key] ?? 0) + 1;
      if (size < 8 || offset + size > bytes.length) {
        findings.push({ level: "danger", title: "AXML chunk boundary anomaly", detail: `${key}@${offset} declares ${size} bytes, file has ${bytes.length - offset} remaining.` });
        break;
      }
      if (type === 0x0001) stringCount = view.getUint32(offset + 8, true);
      if (type === 0x0180) resourceIds += Math.max(0, Math.floor((size - 8) / 4));
      if (type === 0x0100 || type === 0x0101) namespaces += 1;
      if (type === 0x0102) {
        startTags += 1;
        depth += 1;
        maxDepth = Math.max(maxDepth, depth);
        const attrCount = view.getUint16(offset + 28, true);
        totalAttrs += attrCount;
        maxAttrs = Math.max(maxAttrs, attrCount);
      }
      if (type === 0x0103) {
        endTags += 1;
        depth = Math.max(0, depth - 1);
      }
      offset += size;
    }
    rows.push(
      ["AXML declared size", formatBytes(declaredSize)],
      ["AXML actual size", formatBytes(bytes.length)],
      ["String pool strings", String(stringCount)],
      ["Resource IDs", String(resourceIds)],
      ["Start tags", String(startTags)],
      ["End tags", String(endTags)],
      ["Namespace chunks", String(namespaces)],
      ["Max depth", String(maxDepth)],
      ["Total attributes", String(totalAttrs)],
      ["Max attributes/tag", String(maxAttrs)],
      ["Chunk types", Object.entries(chunkTypes).map(([type, count]) => `${type}:${count}`).join(", ")]
    );
    if (declaredSize && declaredSize !== bytes.length) findings.push({ level: "warn", title: "AXML size mismatch", detail: `Header declares ${formatBytes(declaredSize)}, file has ${formatBytes(bytes.length)}.` });
    if (startTags !== endTags) findings.push({ level: "warn", title: "AXML tag count mismatch", detail: `start=${startTags}, end=${endTags}. Decoder may have recovered partial structure.` });
  } catch (error) {
    findings.push({ level: "danger", title: "AXML inspection failed", detail: error instanceof Error ? error.message : String(error) });
  }
  return { rows, findings };
}

function decodeAndroidManifestBytes(bytes: Uint8Array) {
  return isAndroidBinaryXml(bytes) ? decodeAndroidBinaryXml(bytes) : decodeAndroidTextManifest(bytes);
}

function classifyAndroidApkEntry(name: string, bytes: Uint8Array): AndroidApkEntry {
  const lower = name.toLowerCase();
  const directory = name.includes("/") ? name.slice(0, name.lastIndexOf("/")) : "/";
  const extension = archiveExtension(name);
  const signature = fileSignatureForBytes(bytes)?.label ?? (bytes.length ? "Unknown" : "Directory/empty");
  const role = /^classes\d*\.dex$/i.test(name)
    ? "DEX bytecode"
    : /^lib\/[^/]+\/.+\.so$/i.test(name)
      ? "Native library"
      : /^META-INF\/.+\.(RSA|DSA|EC|SF)$/i.test(name)
        ? "APK signature metadata"
        : /^assets\//i.test(name)
          ? "Asset"
          : /^res\/raw\//i.test(name)
            ? "Raw resource"
            : /^res\//i.test(name)
              ? "Resource"
              : lower === "androidmanifest.xml"
                ? "Manifest"
                : "Package entry";
  const risk = [
    /^lib\/[^/]+\/.+\.so$/i.test(name) ? "native code" : "",
    /^assets\//i.test(name) || /^res\/raw\//i.test(name) ? "opaque app content" : "",
    /\.(exe|dll|scr|js|vbs|ps1|bat|cmd|hta|jar|dex|so)$/i.test(name) && !/^classes\d*\.dex$/i.test(name) ? "executable-like entry" : "",
    /\.\.\//.test(name) || name.startsWith("/") ? "path traversal marker" : "",
    signature !== "Unknown" && extension && !fileSignatures.some((item) => item.label === signature && item.extensions.includes(extension)) && !/xml|arsc|dex|so/i.test(extension) ? "extension/signature mismatch" : "",
    bytes.length > 25 * 1024 * 1024 ? "large payload" : "",
    bytes.length && shannonEntropy(bytes.slice(0, Math.min(bytes.length, 1024 * 1024))) > 7.55 ? "high entropy sample" : ""
  ].filter(Boolean);
  return {
    name,
    directory,
    extension: extension || "--",
    size: bytes.length,
    signature,
    role,
    risk,
    preview: previewText(bytes, 600)
  };
}

const androidZipPolicy = {
  maxEntries: 12_000,
  maxEntryUncompressed: 128 * 1024 * 1024,
  maxTotalUncompressed: 512 * 1024 * 1024,
  maxCompressionRatio: 500,
  ratioGuardMinimum: 16 * 1024 * 1024
} as const;

const manifestEntry = "AndroidManifest.xml";
const skippedApkDisplayLimit = 12;
const skippedApkReason: Record<AndroidSkippedApk["reason"], string> = {
  "unreadable-apk": "Unreadable APK",
  "missing-manifest": "AndroidManifest.xml is missing",
  "invalid-manifest": "Invalid Android manifest"
};

function readAndroidZipEntry(bytes: Uint8Array, entry: ZipDirectoryEntry) {
  if (!entry.zip) throw new Error("ZIP entry is missing its directory metadata.");
  const payload = zipEntryPayload(bytes, entry);
  return inflateZipEntry(payload, entry.method, entry.uncompressed, entry.zip.crc32);
}

function androidApkPriority(name: string) {
  if (/(^|\/)base\.apk$/i.test(name)) return 0;
  if (/(^|\/)universal\.apk$/i.test(name)) return 1;
  return /split_config/i.test(name) ? 3 : 2;
}

async function selectNestedAndroidApk(
  bytes: Uint8Array,
  outerEntries: ZipDirectoryEntry[],
  validateManifest: (xml: string) => Promise<boolean>
) {
  const candidates = outerEntries.filter(({ name }) => /\.apk$/i.test(name))
    .sort((a, b) => androidApkPriority(a.name) - androidApkPriority(b.name) || b.uncompressed - a.uncompressed);
  const skipped: AndroidSkippedApk[] = [];
  let skippedCount = 0;
  let selected: { bytes: Uint8Array; files: Record<string, Uint8Array>; name: string; xml: string } | undefined;

  for (const entry of candidates) {
    let reason: AndroidSkippedApk["reason"] = "unreadable-apk";
    try {
      const apkBytes = readAndroidZipEntry(bytes, entry);
      const directory = validateZipExpansion(apkBytes, androidZipPolicy);
      const manifests = directory.entries.filter(({ name }) => name === manifestEntry);
      reason = manifests.length ? "invalid-manifest" : "missing-manifest";
      if (manifests.length === 1) {
        const xml = decodeAndroidManifestBytes(readAndroidZipEntry(apkBytes, manifests[0]));
        if (await validateManifest(xml)) {
          reason = "unreadable-apk";
          const files = unzipSync(apkBytes);
          selected = { bytes: apkBytes, files, name: entry.name, xml };
          break;
        }
      }
    } catch {
      // An unreadable or invalid candidate does not invalidate its siblings.
    }
    skippedCount++;
    if (skipped.length < skippedApkDisplayLimit) skipped.push({ name: entry.name, reason });
  }

  const failures = skipped.map(({ name, reason }) => `${name} (${skippedApkReason[reason]})`).join(" · ");
  if (!selected) {
    const more = skippedCount - skipped.length;
    const detail = failures ? ` ${failures}${more ? ` (+${more} more)` : ""}` : "";
    throw new Error(`No readable AndroidManifest.xml in ${candidates.length} nested APK candidate(s).${detail}`);
  }

  return { selected, candidates, failures, skippedApks: skippedCount ? { count: skippedCount, entries: skipped } : undefined };
}

async function inspectAndroidArchive(bytes: Uint8Array, validateManifest: (xml: string) => Promise<boolean>) {
  const outerEntries = validateZipExpansion(bytes, androidZipPolicy).entries;
  let files: Record<string, Uint8Array>;
  let verificationBytes = bytes;
  let nestedXml: string | undefined;
  let nestedApkPath: string | undefined;
  let skippedApks: AndroidManifestSource["skippedApks"];
  const wrapperRows: Array<[string, string]> = [];
  const wrapperFindings: AndroidManifestInfo["findings"] = [];

  if (outerEntries.some(({ name }) => name === manifestEntry)) {
    files = unzipSync(bytes);
  } else {
    const nested = await selectNestedAndroidApk(bytes, outerEntries, validateManifest);
    files = nested.selected.files;
    verificationBytes = nested.selected.bytes;
    nestedXml = nested.selected.xml;
    nestedApkPath = nested.selected.name;
    skippedApks = nested.skippedApks;
    wrapperRows.push(
      ["Outer archive entries", String(outerEntries.length)],
      ["Selected nested APK", nestedApkPath],
      ["Selected nested APK size", formatBytes(verificationBytes.length)]
    );
    wrapperFindings.push({
      level: "info",
      title: "Nested APK container",
      detail: `Outer archive contains ${nested.candidates.length} APK candidate(s); parsed ${nestedApkPath}.`
    });
    if (nested.candidates.length > 1) {
      wrapperFindings.push({
        level: "info",
        title: "Split APK set",
        detail: nested.candidates.slice(0, skippedApkDisplayLimit).map(({ name }) => name).join(", ")
      });
    }
    if (skippedApks) {
      const more = skippedApks.count - skippedApks.entries.length;
      wrapperFindings.push({
        level: "warn",
        title: "Skipped nested APK candidates",
        detail: `${skippedApks.count} skipped before selecting ${nestedApkPath}. ${nested.failures}${more ? ` (+${more} more)` : ""}`
      });
    }
  }

  const manifest = files[manifestEntry];
  if (!manifest) throw new Error("APK archive does not contain AndroidManifest.xml");
  const signing = inspectApkSigningBlock(verificationBytes);
  const entries = Object.keys(files);
  const apkEntries = entries.map((name) => classifyAndroidApkEntry(name, files[name])).sort((a, b) => Number(Boolean(b.risk.length)) - Number(Boolean(a.risk.length)) || b.size - a.size);
  const dexEntries = entries.filter((name) => /^classes\d*\.dex$/i.test(name));
  const nativeLibs = entries.filter((name) => /^lib\/[^/]+\/.+\.so$/i.test(name));
  const certEntries = entries.filter((name) => /^META-INF\/.+\.(RSA|DSA|EC|SF)$/i.test(name));
  const assetEntries = entries.filter((name) => /^assets\//i.test(name));
  const rawEntries = entries.filter((name) => /^res\/raw\//i.test(name));
  const riskyEntries = entries.filter((name) => {
    const normalDex = /^classes\d*\.dex$/i.test(name);
    const normalNativeLib = /^lib\/[^/]+\/.+\.so$/i.test(name);
    const activeScript = /\.(exe|dll|scr|js|vbs|ps1|bat|cmd|hta|jar)$/i.test(name);
    const unusualDexOrSo = /\.(dex|so)$/i.test(name) && !normalDex && !normalNativeLib;
    return activeScript || unusualDexOrSo || /\.\.\//.test(name);
  });
  const riskyApkEntries = apkEntries.filter((entry) => entry.risk.length);
  const rows: Array<[string, string]> = [
    ...wrapperRows,
    ["APK entries", String(entries.length)],
    ["DEX files", dexEntries.join(", ") || "--"],
    ["Native libraries", nativeLibs.length ? `${nativeLibs.length} (${nativeLibs.slice(0, 8).join(", ")})` : "--"],
    ["Certificate / signature files", certEntries.join(", ") || "--"],
    ["APK Signing Block", signing.present ? `${signing.schemes.join(" + ") || "present"} · ${signing.signers.length} signer(s)` : "--"],
    ["APK Signing Block offset", signing.blockOffset == null ? "--" : `0x${signing.blockOffset.toString(16).toUpperCase()}`],
    ["Assets", String(assetEntries.length)],
    ["res/raw", String(rawEntries.length)],
    ["Review entries", String(riskyApkEntries.length)]
  ];
  const findings = [
    ...wrapperFindings,
    !certEntries.length && !signing.schemes.length ? { level: "warn", title: "No APK signature metadata detected", detail: "Neither JAR-style META-INF signature files nor a parsed v2/v3 signer block was detected; verify with apksigner when evidentiary certainty is required." } : null,
    signing.schemes.length ? { level: "info", title: "APK Signing Block parsed", detail: `${signing.schemes.join(" + ")} · ${signing.signers.length} signer(s). Cryptographic verification is performed separately by the Android worker when the selected APK bytes are available.` } : null,
    ...signing.warnings.map((detail) => ({ level: "warn", title: "APK signing parse note", detail })),
    nativeLibs.length ? { level: "info", title: "Native code present", detail: nativeLibs.slice(0, 12).join(", ") } : null,
    dexEntries.length > 1 ? { level: "info", title: "Multidex APK", detail: dexEntries.join(", ") } : null,
    riskyEntries.length ? { level: "warn", title: "Executable-like archive entries", detail: riskyEntries.slice(0, 12).join(", ") } : null,
    riskyApkEntries.length ? { level: "warn", title: "APK entry notes", detail: riskyApkEntries.slice(0, 12).map((entry) => `${entry.name}: ${entry.risk.join(", ")}`).join(" | ") } : null
  ].filter(Boolean) as Array<{ level: string; title: string; detail: string }>;
  return { manifest, rows, findings, entries: apkEntries, signing, nestedXml, nestedApkPath, skippedApks, verificationBytes };
}

function androidAttr(element: Element | null | undefined, name: string) {
  if (!element) return "--";
  return element.getAttributeNS(androidNamespace, name) ?? element.getAttribute(`android:${name}`) ?? element.getAttribute(name) ?? "--";
}

function normalizeAndroidName(name: string, packageName: string) {
  if (!name || name === "--") return "--";
  if (name.startsWith(".")) return `${packageName}${name}`;
  if (!name.includes(".") && packageName) return `${packageName}.${name}`;
  return name;
}

function getDirectChildren(parent: Element | null | undefined, tagName: string) {
  if (!parent) return [];
  return Array.from(parent.children).filter((child) => child.tagName === tagName);
}

function androidPermissionOr(element: Element | null, name: string, fallback: string | null) {
  const declared = androidAttr(element, name);
  return declared === "--" || declared === "@null" ? fallback : declared || null;
}

function parseAndroidComponent(element: Element, type: string, packageName: string, appPermission: string | null): AndroidComponent {
  const intentFilters = getDirectChildren(element, "intent-filter");
  const actions = intentFilters.flatMap((filter) =>
    getDirectChildren(filter, "action")
      .map((item) => androidAttr(item, "name"))
      .filter((item) => item !== "--")
  );
  const categories = intentFilters.flatMap((filter) =>
    getDirectChildren(filter, "category")
      .map((item) => androidAttr(item, "name"))
      .filter((item) => item !== "--")
  );
  const data = intentFilters.flatMap((filter) =>
    getDirectChildren(filter, "data")
      .map((item) => {
        const scheme = androidAttr(item, "scheme");
        const host = androidAttr(item, "host");
        const port = androidAttr(item, "port");
        const path = androidAttr(item, "path");
        const pathPrefix = androidAttr(item, "pathPrefix");
        const pathPattern = androidAttr(item, "pathPattern");
        const pathAdvancedPattern = androidAttr(item, "pathAdvancedPattern");
        const mime = androidAttr(item, "mimeType");
        return [
          scheme !== "--" ? `scheme=${scheme}` : "",
          host !== "--" ? `host=${host}` : "",
          port !== "--" ? `port=${port}` : "",
          path !== "--" ? `path=${path}` : "",
          pathPrefix !== "--" ? `pathPrefix=${pathPrefix}` : "",
          pathPattern !== "--" ? `pathPattern=${pathPattern}` : "",
          pathAdvancedPattern !== "--" ? `pathAdvancedPattern=${pathAdvancedPattern}` : "",
          mime !== "--" ? `mime=${mime}` : ""
        ].filter(Boolean).join(" ");
      })
      .filter(Boolean)
  );
  const componentPermission = [
    androidAttr(element, "permission"),
    androidAttr(element, "readPermission"),
    androidAttr(element, "writePermission")
  ].filter((item, index, items) => item !== "--" && items.indexOf(item) === index).join(" / ") || "--";

  const permission = androidPermissionOr(element, "permission", type === "activity-alias" ? null : appPermission);
  const enabled = androidAttr(element, "enabled");
  const isActivity = type === "activity" || type === "activity-alias";
  return {
    type,
    name: normalizeAndroidName(androidAttr(element, "name"), packageName),
    exported: androidAttr(element, "exported"),
    enabled,
    permission: componentPermission,
    hasIntentFilters: isActivity ? actions.some(Boolean) : intentFilters.length > 0,
    effectivePermissions: type === "provider"
      ? { read: androidPermissionOr(element, "readPermission", permission), write: androidPermissionOr(element, "writePermission", permission) }
      : { permission },
    actions,
    categories,
    data,
    risk: [
      actions.some(action => /BOOT_COMPLETED|SMS_RECEIVED|PACKAGE_ADDED|USER_PRESENT|MEDIA_MOUNTED/i.test(action)) ? "sensitive broadcast/action" : "",
      data.some(item => /scheme=https?|host=|mime=/i.test(item)) ? "deep link / external data filter" : "",
      enabled === "false" ? "disabled" : "",
    ].filter(Boolean),
  };
}

function readAndroidManifestDocument(xml: string): Document {
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  const parseError = doc.querySelector("parsererror");
  if (parseError) throw new Error(parseError.textContent?.trim() || "Invalid XML");

  const manifest = doc.documentElement;
  if (manifest.tagName !== "manifest") throw new Error("Root element is not <manifest>");
  return doc;
}

function parseAndroidManifest(xml: string, name: string, size: number, sourceInfo?: AndroidManifestSourceInfo): AndroidManifestInfo {
  const doc = readAndroidManifestDocument(xml);
  const manifest = doc.documentElement;
  const packageName = manifest.getAttribute("package") ?? "--";
  const usesSdk = getDirectChildren(manifest, "uses-sdk")[0];
  const application = getDirectChildren(manifest, "application")[0] ?? null;
  const permissionDeclarations = new Map<string, AndroidPermissionDeclaration[]>();
  for (const element of Array.from(manifest.children)) {
    const tag = element.tagName;
    if (tag !== "uses-permission" && tag !== "uses-permission-sdk-23" && tag !== "uses-permission-sdk-m") continue;
    const permission = androidAttr(element, "name");
    if (!permission || permission === "--") continue;
    const maxSdkVersion = androidAttr(element, "maxSdkVersion");
    const declaration: AndroidPermissionDeclaration = {
      tag, minSdk: tag === "uses-permission" ? 1 : 23,
      ...(maxSdkVersion !== "--" ? { maxSdkVersion } : {}),
    };
    const previous = permissionDeclarations.get(permission);
    if (previous) previous.push(declaration);
    else permissionDeclarations.set(permission, [declaration]);
  }
  const permissions = [...permissionDeclarations.keys()];
  const features = Array.from(doc.querySelectorAll("uses-feature"))
    .map((item) => {
      const featureName = androidAttr(item, "name");
      const required = androidAttr(item, "required");
      const glEsVersion = androidAttr(item, "glEsVersion");
      const parts = [
        featureName !== "--" ? featureName : "",
        glEsVersion !== "--" ? `glEsVersion=${glEsVersion}` : "",
        required !== "--" ? `required=${required}` : ""
      ].filter(Boolean);
      return parts.join(" ");
    })
    .filter(Boolean);
  const declaredPermissions = [
    ...Array.from(doc.querySelectorAll("permission")).map((item) => {
      const permissionName = androidAttr(item, "name");
      const protection = androidAttr(item, "protectionLevel");
      const group = androidAttr(item, "permissionGroup");
      return [
        permissionName,
        protection !== "--" ? `protection=${protection}` : "",
        group !== "--" ? `group=${group}` : ""
      ].filter(Boolean).join(" ");
    }),
    ...Array.from(doc.querySelectorAll("permission-group")).map((item) => `permission-group:${androidAttr(item, "name")}`),
    ...Array.from(doc.querySelectorAll("permission-tree")).map((item) => `permission-tree:${androidAttr(item, "name")}`)
  ].filter((item) => item && !item.endsWith(":--"));
  const declaredLegacyPermissions = Array.from(doc.querySelectorAll("permission"))
    .map((item) => {
      const permissionName = androidAttr(item, "name");
      const protection = androidAttr(item, "protectionLevel");
      return protection === "--" ? permissionName : `${permissionName} (${protection})`;
    })
    .filter((item) => item !== "--");
  const libraries = Array.from(doc.querySelectorAll("uses-library"))
    .map((item) => {
      const libraryName = androidAttr(item, "name");
      const required = androidAttr(item, "required");
      return required === "--" ? libraryName : `${libraryName} (required=${required})`;
    })
    .filter((item) => item !== "--");
  const queries = [
    ...Array.from(doc.querySelectorAll("queries > package")).map((item) => `package:${androidAttr(item, "name")}`),
    ...Array.from(doc.querySelectorAll("queries > provider")).map((item) => `provider:${androidAttr(item, "authorities")}`),
    ...Array.from(doc.querySelectorAll("queries intent")).map((intent) => {
      const actions = getDirectChildren(intent, "action").map((item) => androidAttr(item, "name")).filter((item) => item !== "--");
      const categories = getDirectChildren(intent, "category").map((item) => androidAttr(item, "name")).filter((item) => item !== "--");
      const data = getDirectChildren(intent, "data").map((item) => [
        androidAttr(item, "scheme") !== "--" ? `scheme=${androidAttr(item, "scheme")}` : "",
        androidAttr(item, "host") !== "--" ? `host=${androidAttr(item, "host")}` : "",
        androidAttr(item, "mimeType") !== "--" ? `mime=${androidAttr(item, "mimeType")}` : ""
      ].filter(Boolean).join(" ")).filter(Boolean);
      return `intent:${[...actions, ...categories, ...data].join(" / ") || "--"}`;
    })
  ].filter((item) => !item.endsWith(":--"));
  const appPermission = androidPermissionOr(application, "permission", null);
  const components = ["activity", "activity-alias", "service", "receiver", "provider"].flatMap(type =>
    getDirectChildren(application, type).map(element => parseAndroidComponent(element, type, packageName, appPermission))
  );
  const minSdk = androidAttr(usesSdk, "minSdkVersion");
  const targetSdk = androidAttr(usesSdk, "targetSdkVersion");
  const effectiveTargetSdk = androidTargetApi(targetSdk, minSdk);
  const launcher = components.find(
    (component) =>
      component.actions.includes("android.intent.action.MAIN") &&
      component.categories.includes("android.intent.category.LAUNCHER")
  );
  const componentRows: Array<[string, string]> = [
    ["Activities", String(components.filter((component) => component.type === "activity" || component.type === "activity-alias").length)],
    ["Services", String(components.filter((component) => component.type === "service").length)],
    ["Receivers", String(components.filter((component) => component.type === "receiver").length)],
    ["Providers", String(components.filter((component) => component.type === "provider").length)],
    ["Deep link components", String(components.filter((component) => component.risk.some((risk) => /deep link/i.test(risk))).length)],
    ["Sensitive action components", String(components.filter((component) => component.risk.some((risk) => /sensitive broadcast/i.test(risk))).length)],
    ["Declared custom permissions", declaredPermissions.join(", ") || "--"],
    ["Package visibility queries", queries.join(", ") || "--"],
    ["Uses libraries", libraries.join(", ") || "--"]
  ];

  const findings = [
    application && androidAttr(application, "debuggable") === "true" ? { level: "warn", title: "Debuggable enabled", detail: "android:debuggable=true exposes debug surface in non-test builds." } : null,
    application && androidAttr(application, "allowBackup") !== "false" ? { level: "warn", title: "Backup may be allowed", detail: `android:allowBackup=${androidAttr(application, "allowBackup")}` } : null,
    application && androidAttr(application, "usesCleartextTraffic") === "true" ? { level: "warn", title: "Cleartext traffic allowed", detail: "android:usesCleartextTraffic=true" } : null,
    manifest.hasAttribute("android:sharedUserId") || manifest.hasAttribute("sharedUserId") ? { level: "warn", title: "sharedUserId declared", detail: androidAttr(manifest, "sharedUserId") } : null,
    effectiveTargetSdk !== null && effectiveTargetSdk < 28 ? { level: "warn", title: "Old target SDK", detail: `Effective target API ${effectiveTargetSdk}` } : null,
    declaredPermissions.some((permission) => /signature|privileged|dangerous|permission-group|permission-tree/i.test(permission)) ? { level: "info", title: "Custom permission declarations", detail: declaredPermissions.join(", ") } : null,
    queries.length ? { level: "info", title: "Android package visibility queries", detail: queries.slice(0, 20).join(", ") } : null,
    libraries.length ? { level: "info", title: "uses-library declarations", detail: libraries.slice(0, 20).join(", ") } : null,
    components.some((component) => component.risk.some((item) => /deep link/i.test(item))) ? { level: "warn", title: "External deep link surface", detail: components.filter((component) => component.risk.some((item) => /deep link/i.test(item))).slice(0, 12).map((component) => component.name).join(", ") } : null,
    ...(sourceInfo?.findings ?? []),
    ...(sourceInfo?.axmlFindings ?? [])
  ].filter(Boolean) as Array<{ level: string; title: string; detail: string }>;
  const manifestSource = sourceInfo?.manifestSource ?? { kind: "manifest", manifestEncoding: "xml" };
  return reconcileAndroidComponentExposure(reconcileAndroidPermissionReview({
    name,
    size,
    sourceFormat: androidManifestSourceLabel(manifestSource),
    manifestSource,
    packageName,
    versionCode: androidAttr(manifest, "versionCode"),
    versionName: androidAttr(manifest, "versionName"),
    minSdk,
    targetSdk,
    compileSdk: androidAttr(manifest, "compileSdkVersion"),
    appLabel: androidAttr(application, "label"),
    appIcon: androidAttr(application, "icon"),
    appTheme: androidAttr(application, "theme"),
    debuggable: androidAttr(application, "debuggable"),
    allowBackup: androidAttr(application, "allowBackup"),
    cleartextTraffic: androidAttr(application, "usesCleartextTraffic"),
    networkSecurityConfig: androidAttr(application, "networkSecurityConfig"),
    launcherActivity: launcher?.name ?? "--",
    permissions,
    permissionRows: [],
    features: Array.from(new Set([...features, ...declaredLegacyPermissions.map((item) => `declared-permission:${item}`)])),
    libraries,
    queries,
    componentRows,
    axmlRows: sourceInfo?.axmlRows ?? [],
    components,
    apkRows: sourceInfo?.rows ?? [],
    apkEntries: sourceInfo?.entries ?? [],
    signing: sourceInfo?.signing,
    findings
  }, permissionDeclarations));
}

function androidComponentsToCsv(components: AndroidComponent[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["type", "name", "exported", "enabled", "permission", "actions", "categories", "data", "risk",
      "effective_exported", "effective_permission", "provider_read_permission", "provider_write_permission", "permission_evidence"].join(","),
    ...components.map((component) => {
      const permissions = component.effectivePermissions;
      return [
        component.type,
        component.name,
        component.exported,
        component.enabled,
        component.permission,
        component.actions.join("; "),
        component.categories.join("; "),
        component.data.join("; "),
        component.risk.join("; "),
        component.effectiveExported ?? "",
        permissions && "permission" in permissions ? permissions.permission ?? "" : "",
        permissions && "read" in permissions ? permissions.read ?? "" : "",
        permissions && "write" in permissions ? permissions.write ?? "" : "",
        androidBasePermissionEvidence(component),
      ].map(escape).join(",");
    })
  ].join("\n");
}

function androidPermissionsToCsv(rows: AndroidManifestInfo["permissionRows"]) {
  const escape = (value: string) => /[",\n\r]/.test(value) ? `"${value.replace(/"/g, "\"\"")}"` : value;
  return [
    ["permission", "name_zh", "name_en", "category", "severity", "risk", "description", "classification_source",
      "api_ranges", "manifest_declarations"].join(","),
    ...rows.map(row => [
      row.permission, row.labelZh, row.labelEn, row.categoryEn, androidPermissionSeverity(row), row.risk.join("; "), row.descEn,
      row.known ? "platform_catalog" : "uncatalogued",
      androidPermissionApiRanges(row) || "unknown",
      row.declarations ? JSON.stringify(row.declarations) : "",
    ].map(escape).join(","))
  ].join("\n");
}

function androidApkEntriesToCsv(entries: AndroidApkEntry[]) {
  const escape = (value: unknown) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["name", "directory", "extension", "role", "size", "signature", "preview"].join(","),
    ...entries.map((entry) => [
      entry.name,
      entry.directory,
      entry.extension,
      entry.role,
      entry.size,
      entry.signature,
      entry.preview
    ].map(escape).join(","))
  ].join("\n");
}

function androidManifestSecurityRows(info: AndroidManifestInfo) {
  const { exported, unprotected, missingDeclaration, unresolved, permissionUnknown } = summarizeAndroidComponentExposure(info.components);
  const effectiveTargetSdk = androidTargetApi(info.targetSdk, info.minSdk);
  const deepLinks = info.components.filter((component) => component.risk.some((risk) => /deep link/i.test(risk)));
  const sensitiveActions = info.components.filter((component) => component.risk.some((risk) => /sensitive broadcast/i.test(risk)));
  const riskyPermissions = info.permissionRows.filter((row) => row.risk.length);
  const permissionCounts = summarizeAndroidPermissions(info.permissionRows);
  const riskyEntries = info.apkEntries.filter((entry) => entry.risk.length);
  const nativeEntries = info.apkEntries.filter((entry) => entry.role === "Native library");
  const opaqueEntries = info.apkEntries.filter((entry) => entry.risk.includes("opaque app content"));
  const axmlRisks = info.findings.filter((finding) => /AXML/i.test(`${finding.title} ${finding.detail}`));
  return [
    {
      area: "Identity",
      count: 1,
      primary: `${info.packageName} / ${info.versionName} (${info.versionCode}) / launcher=${info.launcherActivity}`,
      risk: [info.packageName === "--" ? "missing package" : "", info.launcherActivity === "--" ? "no launcher activity" : ""].filter(Boolean).join(", ") || "--",
      action: "Confirm package/version/launcher against evidence source and report app identity."
    },
    {
      area: "SDK / Platform",
      count: effectiveTargetSdk ?? 0,
      primary: `min=${info.minSdk}, declared target=${info.targetSdk}, effective target=${effectiveTargetSdk ?? "unknown"}, compile=${info.compileSdk}`,
      risk: effectiveTargetSdk !== null && effectiveTargetSdk < 28 ? "old target SDK" : "--",
      action: "Use target SDK to interpret exported defaults and Android 12 exported requirements."
    },
    {
      area: "Application Flags",
      count: 4,
      primary: `debuggable=${info.debuggable}; allowBackup=${info.allowBackup}; cleartext=${info.cleartextTraffic}; networkSecurity=${info.networkSecurityConfig}`,
      risk: [
        info.debuggable === "true" ? "debuggable" : "",
        info.allowBackup !== "false" ? "backup may be allowed" : "",
        info.cleartextTraffic === "true" ? "cleartext traffic allowed" : "",
        info.networkSecurityConfig !== "--" ? "network security config referenced" : ""
      ].filter(Boolean).join(", ") || "--",
      action: "Review debug/backup/cleartext flags and pull referenced network security config when present."
    },
    {
      area: "Permissions",
      count: info.permissions.length,
      primary: riskyPermissions.slice(0, 8).map((row) => `${row.permission} (${row.category})`).join(" / ") || "--",
      risk: `${permissionCounts.dangerous} dangerous; ${permissionCounts.special} special; ${permissionCounts.signature} signature; ${permissionCounts.unknown} unknown`,
      action: "Export permission CSV and verify whether requested capabilities match app purpose."
    },
    {
      area: "Exported Components",
      count: exported.length,
      primary: exported.slice(0, 8).map((component) => `${component.type}:${component.name}`).join(" / ") || "--",
      risk: `${unprotected.length} unprotected exported component(s)`,
      action: "Prioritize exported activities/services/receivers/providers without permission for attack-surface review."
    },
    {
      area: "Component Exposure Review",
      count: missingDeclaration.length + unresolved.length + permissionUnknown.length,
      primary: `${missingDeclaration.length} missing declaration; ${unresolved.length} unresolved export; ${permissionUnknown.length} unresolved permissions`,
      risk: "--",
      action: "Review unresolved cases against the original Android manifest.",
    },
    {
      area: "Deep Links / Intent Filters",
      count: deepLinks.length,
      primary: deepLinks.slice(0, 8).map((component) => `${component.name}: ${component.data.join("; ") || component.actions.join("; ")}`).join(" / ") || "--",
      risk: `${deepLinks.length} external data filter component(s)`,
      action: "Review scheme/host/path filters and test whether external apps can invoke sensitive flows."
    },
    {
      area: "Sensitive Broadcasts",
      count: sensitiveActions.length,
      primary: sensitiveActions.slice(0, 8).map((component) => `${component.name}: ${component.actions.join("; ")}`).join(" / ") || "--",
      risk: sensitiveActions.length ? "sensitive broadcast/action receiver" : "--",
      action: "Review BOOT/SMS/package/user-present/media receivers for persistence or data collection behavior."
    },
    {
      area: "APK Contents",
      count: info.apkEntries.length,
      primary: `${nativeEntries.length} native; ${opaqueEntries.length} opaque asset/raw; ${riskyEntries.length} review-marked`,
      risk: riskyEntries.slice(0, 8).map((entry) => `${entry.name}: ${entry.risk.join("/")}`).join(" / ") || "--",
      action: "Export APK entry index; send native/opaque/review-marked entries to file ID, strings, YARA, archive, or hash tools."
    },
    {
      area: "AXML Structure",
      count: info.axmlRows.length,
      primary: info.axmlRows.map(([key, value]) => `${key}=${value}`).slice(0, 5).join("; ") || "--",
      risk: axmlRisks.map((finding) => finding.title).join(", ") || "--",
      action: "Use AXML rows to document binary manifest structure and possible partial decode/chunk anomalies."
    },
    {
      area: "Visibility / Queries",
      count: info.queries.length,
      primary: info.queries.slice(0, 10).join(" / ") || "--",
      risk: info.queries.length ? "package visibility declared" : "--",
      action: "Review package/provider/action queries to infer app discovery targets."
    }
  ];
}

function androidComponentKey(component: AndroidComponent) {
  return [component.type, component.name, component.exported, component.permission, component.actions.join("|"), component.data.join("|")].join("::");
}

export { androidComponentKey, androidManifestSecurityRows, componentExportedEffective, readAndroidManifestDocument, parseAndroidManifest, inspectAndroidArchive, inspectAndroidBinaryXml, decodeAndroidManifestBytes, androidComponentsToCsv, androidPermissionsToCsv, androidApkEntriesToCsv };
