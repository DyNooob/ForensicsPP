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

import * as CFB from "cfb";
import { unzipSync, type UnzipFileInfo } from "fflate";

export type DocumentFinding = {
  category: "metadata" | "external" | "embedded" | "macro" | "action" | "structure";
  label: string;
  detail: string;
  location: string;
  byteRange?: DocumentByteRange;
};

export type DocumentByteRange = { offset: number; length: number };

export function documentFindingByteRange(finding: Pick<DocumentFinding, "location" | "byteRange">, size: number): DocumentByteRange | undefined {
  const legacy = /^offset (\d+)$/.exec(finding.location);
  const range = finding.byteRange ?? (legacy ? { offset: Number(legacy[1]), length: 1 } : undefined);
  if (range && Number.isSafeInteger(range.offset) && Number.isSafeInteger(range.length)
    && range.offset >= 0 && range.length > 0 && range.length <= 64 && range.offset + range.length <= size) return range;
  return undefined;
}

export type DocumentEntry = {
  name: string;
  size: number;
  kind: string;
};

export type DocumentExtract = {
  id: string;
  name: string;
  size: number;
  kind: string;
  bytes: Uint8Array;
  location?: string;
};

export type DocumentAnalysis = {
  name: string;
  size: number;
  kind: "PDF" | "OOXML" | "OLE";
  subtype: string;
  metadata: Array<[string, string]>;
  findings: DocumentFinding[];
  entries: DocumentEntry[];
  extracts: DocumentExtract[];
  pages: number;
  revisions: number;
  encrypted: boolean;
  notes: string[];
};

// Keep the workspace useful after navigation without letting embedded objects
// consume the whole browser quota. The live analysis still retains the full
// extraction set; this limit applies only to the persisted snapshot.
export const MAX_PERSISTED_DOCUMENT_EXTRACT_BYTES = 8 * 1024 * 1024;

export function persistableDocumentAnalysis(analysis: DocumentAnalysis): DocumentAnalysis {
  let retained = 0;
  return {
    ...analysis,
    extracts: analysis.extracts.map((extract) => {
      if (extract.bytes.byteLength > 0 && retained + extract.bytes.byteLength <= MAX_PERSISTED_DOCUMENT_EXTRACT_BYTES) {
        retained += extract.bytes.byteLength;
        return { ...extract, bytes: extract.bytes.slice() };
      }
      return { ...extract, bytes: new Uint8Array() };
    })
  };
}

const MAX_ENTRY_BYTES = 64 * 1024 * 1024;
const MAX_EXTRACT_BYTES = 128 * 1024 * 1024;
const MAX_XML_ENTRY_BYTES = 8 * 1024 * 1024;
const MAX_XML_BYTES = 32 * 1024 * 1024;

function decodeXml(value: string) {
  return value.replace(/&#(x[0-9a-f]+|\d+);/gi, (entity, raw: string) => {
    const point = /^x/i.test(raw) ? Number.parseInt(raw.slice(1), 16) : Number(raw);
    return point <= 0x10ffff && (point < 0xd800 || point > 0xdfff) ? String.fromCodePoint(point) : entity;
  })
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}

function xmlText(xml: string, localName: string) {
  const match = xml.match(new RegExp(`<(?:[\\w.-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[\\w.-]+:)?${localName}>`, "i"));
  return match ? decodeXml(match[1].replace(/<[^>]+>/g, "").trim()) : "";
}

function text(bytes?: Uint8Array) {
  return bytes ? new TextDecoder("utf-8", { fatal: false }).decode(bytes) : "";
}

function ooxmlSubtype(names: string[]) {
  if (names.some((name) => name.startsWith("word/"))) return "Word OOXML";
  if (names.some((name) => name.startsWith("xl/"))) return "Excel OOXML";
  if (names.some((name) => name.startsWith("ppt/"))) return "PowerPoint OOXML";
  return "OOXML package";
}

function kindForEntry(name: string) {
  if (/vbaproject\.bin$/i.test(name)) return "VBA project";
  if (/(?:^|\/)embeddings\//i.test(name)) return "Embedded object";
  if (/(?:^|\/)activeX\//i.test(name)) return "ActiveX";
  if (/\.rels$/i.test(name)) return "Relationships";
  if (/\.xml$/i.test(name)) return "XML";
  if (/\.(?:png|jpe?g|gif|bmp|tiff?|emf|wmf)$/i.test(name)) return "Media";
  return "Package part";
}

function createExtraction() {
  const extracts: DocumentExtract[] = [];
  let used = 0;
  return {
    extracts,
    add(name: string, kind: string, bytes: Uint8Array, location: string) {
      if (bytes.byteLength > MAX_ENTRY_BYTES || used + bytes.byteLength > MAX_EXTRACT_BYTES) return false;
      used += bytes.byteLength;
      extracts.push({ id: `${location}:${bytes.byteLength}`, name: name.split("/").pop() || name, size: bytes.byteLength, kind, bytes, location });
      return true;
    },
  };
}

function inspectCfb(bytes: Uint8Array, source: string, parent?: string) {
  const findings: DocumentFinding[] = [];
  const entries: DocumentEntry[] = [];
  const { extracts, add } = createExtraction();
  const cfb = CFB.parse(bytes, { type: "array" });
  cfb.FileIndex.forEach((entry, index) => {
    const stream = cfb.FullPaths[index] ?? entry.name;
    const path = parent ? `${parent} › ${stream}` : stream;
    if (entry.type !== 2 || !entry.content) return;
    const content = entry.content instanceof Uint8Array ? entry.content : new Uint8Array(entry.content);
    const kind = /VBA|_VBA_PROJECT|dir$/i.test(stream) ? "VBA stream" : /ObjectPool|Ole10Native|Package/i.test(stream) ? "Embedded object stream" : "OLE stream";
    entries.push({ name: path, size: content.byteLength, kind });
    if (kind !== "OLE stream") {
      findings.push({ category: kind === "VBA stream" ? "macro" : "embedded", label: kind, detail: `${content.byteLength} bytes`, location: path });
      add(`${source}-${entry.name}.bin`, kind, content, path);
    }
  });
  return { findings, entries, extracts };
}

export function analyzeOoxml(bytes: Uint8Array, name: string): DocumentAnalysis {
  const directory: UnzipFileInfo[] = [];
  const counts = new Map<string, number>();
  unzipSync(bytes, { filter: entry => {
    directory.push(entry);
    counts.set(entry.name, (counts.get(entry.name) ?? 0) + 1);
    return false;
  } });
  const names = [...counts.keys()].sort();
  if (!names.some(entry => entry.toLowerCase() === "[content_types].xml")) throw new Error("The ZIP file is not an OOXML package.");
  const notes: string[] = [];
  let omittedParts = 0;
  let skippedXml = 0;
  let retainedXml = 0;
  let retainedObjects = 0;
  const isMetadata = (path: string) => path === "docProps/core.xml" || path === "docProps/app.xml";
  const isExtract = (kind: string) => kind === "VBA project" || kind === "Embedded object" || kind === "ActiveX";
  const files = unzipSync(bytes, {
    filter: entry => {
      const xml = isMetadata(entry.name) || /\.rels$/i.test(entry.name);
      if (!xml && !isExtract(kindForEntry(entry.name))) return false;
      const size = entry.originalSize;
      const supported = counts.get(entry.name) === 1 && (entry.compression === 0 || entry.compression === 8)
        && (entry.compression !== 0 || entry.size === size)
        && !(entry.size > 0 && size > 16 * 1024 * 1024 && size / entry.size > 500);
      if (xml) {
        if (!supported || size > MAX_XML_ENTRY_BYTES || retainedXml + size > MAX_XML_BYTES) {
          skippedXml++;
          return false;
        }
        retainedXml += size;
      } else {
        if (!supported || size > MAX_ENTRY_BYTES || retainedObjects + size > MAX_EXTRACT_BYTES) {
          omittedParts++;
          return false;
        }
        retainedObjects += size;
      }
      return true;
    }
  });
  const metadata: Array<[string, string]> = [];
  const findings: DocumentFinding[] = [];
  const { extracts, add } = createExtraction();
  const entriesExtra: DocumentEntry[] = [];
  const core = text(files["docProps/core.xml"]);
  const app = text(files["docProps/app.xml"]);
  const metadataFields: Array<[string, string]> = [
    ["Title", xmlText(core, "title")], ["Subject", xmlText(core, "subject")], ["Creator", xmlText(core, "creator")],
    ["Last modified by", xmlText(core, "lastModifiedBy")], ["Created", xmlText(core, "created")], ["Modified", xmlText(core, "modified")],
    ["Application", xmlText(app, "Application")], ["App version", xmlText(app, "AppVersion")], ["Company", xmlText(app, "Company")]
  ];
  metadata.push(...metadataFields.filter((row) => row[1]));

  for (const relationName of names.filter(entry => /\.rels$/i.test(entry))) {
    const xml = text(files[relationName]);
    for (const match of xml.matchAll(/<Relationship\b([^>]*)\/?\s*>/gi)) {
      const attrs = match[1];
      const target = attrs.match(/\bTarget\s*=\s*(?:"([^"]*)"|'([^']*)')/i)?.slice(1).find(Boolean) ?? "";
      const mode = attrs.match(/\bTargetMode\s*=\s*(?:"([^"]*)"|'([^']*)')/i)?.slice(1).find(Boolean) ?? "";
      const type = attrs.match(/\bType\s*=\s*(?:"([^"]*)"|'([^']*)')/i)?.slice(1).find(Boolean)?.split("/").pop() ?? "relationship";
      if (mode.toLowerCase() === "external" || /^(?:https?|file|ftp|mailto):/i.test(target)) findings.push({ category: "external", label: `External ${type}`, detail: decodeXml(target), location: relationName });
    }
  }

  const entries = directory.map(entry => ({ name: entry.name, size: entry.originalSize, kind: kindForEntry(entry.name) }))
    .sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
  for (const { name: entryName, size, kind } of entries) {
    if (!isExtract(kind)) continue;
    const category = kind === "VBA project" ? "macro" : "embedded";
    findings.push({ category, label: kind, detail: `${size} bytes`, location: entryName });
    const content = files[entryName];
    if (content) {
      if (content.byteLength !== size || !add(entryName, kind, content, entryName)) {
        omittedParts++;
        continue;
      }
      if (kind === "VBA project" || (kind === "Embedded object" && isOle(content))) {
        try {
          const nested = inspectCfb(content, entryName, entryName);
          findings.push(...nested.findings);
          nested.entries.forEach((entry) => entriesExtra.push(entry));
          nested.extracts.forEach(extract => {
            if (!add(`${entryName}-${extract.name}`, extract.kind, extract.bytes, extract.location ?? entryName)) omittedParts++;
          });
        } catch {
          notes.push(`Compound streams could not be enumerated: ${entryName}`);
        }
      }
    }
  }
  if (skippedXml) notes.push(`XML parts not inspected due to size limits, unsupported compression, or duplicate paths: ${skippedXml}.`);
  if (omittedParts) notes.push(`Embedded items not retained due to size limits, unsupported compression, or duplicate paths: ${omittedParts}.`);
  entries.push(...entriesExtra);
  return { name, size: bytes.byteLength, kind: "OOXML", subtype: ooxmlSubtype(names), metadata, findings, entries, extracts, pages: 0, revisions: 0, encrypted: names.some((entry) => /EncryptedPackage/i.test(entry)), notes };
}

export function analyzeOle(bytes: Uint8Array, name: string): DocumentAnalysis {
  const inspected = inspectCfb(bytes, name);
  return {
    name, size: bytes.byteLength, kind: "OLE", subtype: "OLE Compound File", metadata: [], findings: inspected.findings,
    entries: inspected.entries, extracts: inspected.extracts, pages: 0, revisions: 0, encrypted: false, notes: []
  };
}

export function isPdf(bytes: Uint8Array) {
  return new TextDecoder("ascii").decode(bytes.subarray(0, 8)).startsWith("%PDF-");
}

export function isOle(bytes: Uint8Array) {
  return bytes.byteLength >= 8 && [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1].every((value, index) => bytes[index] === value);
}

export function isZip(bytes: Uint8Array) {
  return bytes.byteLength >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && [0x03, 0x05, 0x07].includes(bytes[2]);
}
