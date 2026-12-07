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

import type { ImageFinding, TiffDirectoryLink, TiffDirectoryRecord, TiffEntry, TiffReferencedExtent, TiffStructure } from "../../models";

const entryPreviewLimit = 512;
const componentPreviewLimit = 8;
const textPreviewLimit = 160;
const directoryLimit = 256;
const directoryScanLimit = 150_000;
const directoryLinkLimit = 2_048;
const types: Record<number, { name: string; size: number }> = {
  1: { name: "BYTE", size: 1 }, 2: { name: "ASCII", size: 1 }, 3: { name: "SHORT", size: 2 },
  4: { name: "LONG", size: 4 }, 5: { name: "RATIONAL", size: 8 }, 6: { name: "SBYTE", size: 1 },
  7: { name: "UNDEFINED", size: 1 }, 8: { name: "SSHORT", size: 2 }, 9: { name: "SLONG", size: 4 },
  10: { name: "SRATIONAL", size: 8 }, 11: { name: "FLOAT", size: 4 }, 12: { name: "DOUBLE", size: 8 },
  13: { name: "IFD", size: 4 }
};
const tags: Record<number, string> = {
  254: "NewSubfileType", 256: "ImageWidth", 257: "ImageLength", 258: "BitsPerSample", 259: "Compression",
  262: "PhotometricInterpretation", 266: "FillOrder", 270: "ImageDescription", 271: "Make", 272: "Model", 273: "StripOffsets",
  274: "Orientation", 277: "SamplesPerPixel", 278: "RowsPerStrip", 279: "StripByteCounts", 282: "XResolution",
  283: "YResolution", 284: "PlanarConfiguration", 288: "FreeOffsets", 289: "FreeByteCounts", 296: "ResolutionUnit", 305: "Software", 306: "DateTime",
  315: "Artist", 317: "Predictor", 320: "ColorMap", 322: "TileWidth", 323: "TileLength", 324: "TileOffsets", 325: "TileByteCounts",
  330: "SubIFDs", 338: "ExtraSamples", 339: "SampleFormat", 400: "GlobalParametersIFD", 513: "JPEGInterchangeFormat", 514: "JPEGInterchangeFormatLength",
  33434: "ExposureTime", 33437: "FNumber", 34665: "ExifIFD", 34675: "ICCProfile", 34853: "GPSIFD", 34855: "ISOSpeedRatings",
  36864: "ExifVersion", 36867: "DateTimeOriginal", 36868: "DateTimeDigitized", 37385: "Flash", 37386: "FocalLength",
  37500: "MakerNote", 37510: "UserComment", 40962: "PixelXDimension", 40963: "PixelYDimension", 40965: "InteroperabilityIFD"
};
const linkTags: Partial<Record<number, TiffDirectoryLink["kind"]>> = {
  330: "subifd", 400: "ifd", 34665: "exif", 34853: "gps", 40965: "interop"
};
const gpsTags: Record<number, string> = {
  0: "GPSVersionID", 1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude",
  5: "GPSAltitudeRef", 6: "GPSAltitude", 7: "GPSTimeStamp", 18: "GPSMapDatum", 29: "GPSDateStamp"
};
const tagName = (tag: number, kind?: TiffDirectoryLink["kind"]) =>
  (kind === "gps" ? gpsTags[tag] : kind === "interop" && tag < 3 ? [undefined, "InteroperabilityIndex", "InteroperabilityVersion"][tag] : tags[tag])
  ?? `0x${tag.toString(16)}`;

function readHeader(bytes: Uint8Array) {
  if (bytes.length < 8 || bytes[0] !== bytes[1] || (bytes[0] !== 0x49 && bytes[0] !== 0x4d)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const little = bytes[0] === 0x49;
  return { view, little, magic: view.getUint16(2, little), ifd0Offset: view.getUint32(4, little) };
}

type TiffHeader = NonNullable<ReturnType<typeof readHeader>>;

function readDirectory({ view, little }: TiffHeader, offset: number) {
  if (offset < 8 || offset + 2 > view.byteLength) return null;
  const count = view.getUint16(offset, little);
  const start = offset + 2;
  const end = start + count * 12 + 4;
  const readableCount = Math.min(count, Math.floor((view.byteLength - start) / 12));
  const nextOffset = end <= view.byteLength ? view.getUint32(end - 4, little) : null;
  return { start, count, readableCount, end, nextOffset };
}

function readEntry({ view, little }: Pick<TiffHeader, "view" | "little">, offset: number, base = 0, fileLength = view.byteLength) {
  const tag = view.getUint16(offset, little);
  const type = view.getUint16(offset + 2, little);
  const count = view.getUint32(offset + 4, little);
  const field = types[type];
  const byteLength = count * (field?.size ?? 0);
  const dataOffset = byteLength <= 4 ? base + offset + 8 : view.getUint32(offset + 8, little);
  const dataEnd = dataOffset + byteLength;
  const issue = !field ? "unsupported-type" as const : !count ? "empty" as const
    : dataOffset < 8 || dataEnd > fileLength ? "out-of-range" as const : undefined;
  return { tag, type, count, dataOffset, dataEnd, issue };
}

type TiffField = ReturnType<typeof readEntry>;
const rasterTags = new Set([256, 257, 258, 259, 262, 266, 273, 274, 277, 278, 279, 284, 317, 320, 322, 323, 324, 325, 338, 339]);
const rasterSegmentTags = new Set([273, 279, 324, 325]);

function readUnsignedValue(view: DataView, little: boolean, type: number, offset: number) {
  switch (type) {
    case 1: return view.getUint8(offset);
    case 3: return view.getUint16(offset, little);
    default: return view.getUint32(offset, little);
  }
}

function readUnsigned({ view, little }: TiffHeader, entry: TiffField, index = 0) {
  return readUnsignedValue(view, little, entry.type, entry.dataOffset + types[entry.type].size * index);
}

export type TiffRangeReader = {
  length: number;
  read: (start: number, length: number) => Uint8Array | Promise<Uint8Array>;
};

export async function readTiffRasterFields(source: TiffRangeReader, offset: number | undefined, maxSegments: number) {
  if (source.length < 8) return null;
  const header = readHeader(await source.read(0, 8));
  if (header?.magic !== 42) return null;
  const { little } = header;
  const directory = offset ?? header.ifd0Offset;
  if (!Number.isSafeInteger(directory) || directory < 8 || directory > source.length - 2) return null;
  const lengthBytes = await source.read(directory, 2);
  const count = new DataView(lengthBytes.buffer, lengthBytes.byteOffset, lengthBytes.byteLength).getUint16(0, little);
  const start = directory + 2;
  const directoryLength = count * 12;
  if (start + directoryLength + 4 > source.length) return null;
  const bytes = await source.read(start, directoryLength);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = new Map<number, TiffField | null>();
  for (let index = 0; index < count; index += 1) {
    const entry = readEntry({ view, little }, index * 12, start, source.length);
    if (rasterTags.has(entry.tag)) entries.set(entry.tag, entries.has(entry.tag) ? null : entry);
  }
  const fields = new Map<number, { count: number; at: (index: number) => number }>();
  await Promise.all(Array.from(entries, async ([tag, field]) => {
    if (!field || field.issue || ![1, 3, 4].includes(field.type)) return;
    const maxValues = rasterSegmentTags.has(tag) ? maxSegments : tag === 320 ? 768 : tag === 258 || tag === 339 ? 4 : 1;
    if (field.count > maxValues) return;
    const size = types[field.type].size;
    const length = size * field.count;
    const value = length <= 4
      ? bytes.subarray(field.dataOffset - start, field.dataEnd - start)
      : await source.read(field.dataOffset, length);
    const values = new DataView(value.buffer, value.byteOffset, value.byteLength);
    fields.set(tag, { count: field.count, at: index => readUnsignedValue(values, little, field.type, size * index) });
  }));
  return {
    little,
    has: (tag: number) => entries.has(tag),
    read: (tag: number) => fields.get(tag)
  };
}

/** Find the compressed Exif thumbnail described by the first thumbnail directory. */
export function readTiffJpegThumbnail(bytes: Uint8Array) {
  const header = readHeader(bytes);
  if (header?.magic !== 42) return null;
  const first = readDirectory(header, header.ifd0Offset);
  if (!first?.nextOffset || first.nextOffset === header.ifd0Offset) return null;
  const thumbnail = readDirectory(header, first.nextOffset);
  if (!thumbnail || thumbnail.nextOffset === null) return null;
  let offset: number | undefined;
  let length: number | undefined;
  let compression: number | undefined;
  for (let index = 0; index < thumbnail.readableCount; index += 1) {
    const entry = readEntry(header, thumbnail.start + index * 12);
    if (entry.issue || entry.count !== 1) continue;
    if (entry.tag === 259 && entry.type === 3) compression = readUnsigned(header, entry);
    if (entry.tag === 513 && entry.type === 4) offset = readUnsigned(header, entry);
    if (entry.tag === 514 && entry.type === 4) length = readUnsigned(header, entry);
  }
  return offset === undefined || length === undefined || (compression !== undefined && compression !== 6) ? null : { offset, length };
}

function directoryDimensions(header: TiffHeader, directory: NonNullable<ReturnType<typeof readDirectory>>) {
  let width = 0;
  let height = 0;
  for (let index = 0; index < directory.readableCount && (!width || !height); index += 1) {
    const entry = readEntry(header, directory.start + index * 12);
    if (entry.issue || entry.count !== 1 || ![1, 3, 4].includes(entry.type)) continue;
    if (entry.tag === 256 && !width) width = readUnsigned(header, entry);
    if (entry.tag === 257 && !height) height = readUnsigned(header, entry);
  }
  return { width, height };
}

export function guessTiffDimensions(bytes: Uint8Array) {
  const header = readHeader(bytes);
  const directory = header?.magic === 42 ? readDirectory(header, header.ifd0Offset) : null;
  return header && directory ? directoryDimensions(header, directory) : { width: 0, height: 0 };
}

function previewValue(header: TiffHeader, entry: TiffField) {
  const { view, little } = header;
  const { type, count, dataOffset } = entry;
  if (type === 2) {
    const length = Math.min(count, textPreviewLimit);
    const chars = new Uint8Array(view.buffer, view.byteOffset + dataOffset, length);
    const value = String.fromCharCode(...chars).replace(/\0+$/, "").replace(/\0/g, " · ");
    return { value, previewLimited: count > length };
  }
  const length = Math.min(count, componentPreviewLimit);
  const size = types[type].size;
  const values = [];
  for (let index = 0; index < length; index += 1) {
    const offset = dataOffset + size * index;
    switch (type) {
      case 5: values.push(`${view.getUint32(offset, little)}/${view.getUint32(offset + 4, little)}`); break;
      case 6: values.push(view.getInt8(offset)); break;
      case 7: values.push(`0x${view.getUint8(offset).toString(16).padStart(2, "0")}`); break;
      case 8: values.push(view.getInt16(offset, little)); break;
      case 9: values.push(view.getInt32(offset, little)); break;
      case 10: values.push(`${view.getInt32(offset, little)}/${view.getInt32(offset + 4, little)}`); break;
      case 11: values.push(view.getFloat32(offset, little)); break;
      case 12: values.push(view.getFloat64(offset, little)); break;
      default: values.push(readUnsigned(header, entry, index));
    }
  }
  return { value: values.join(", "), previewLimited: count > length };
}

function summarizeEntry(header: TiffHeader, entry: TiffField, kind?: TiffDirectoryLink["kind"]): TiffEntry {
  return { tag: entry.tag, tagName: tagName(entry.tag, kind), type: types[entry.type]?.name ?? `type ${entry.type}`,
    count: entry.count, ...(entry.issue ? { value: null, issue: entry.issue } : previewValue(header, entry)) };
}

export function openTiffDirectory(bytes: Uint8Array, record: TiffDirectoryRecord) {
  const header = readHeader(bytes);
  const directory = header?.magic === 42 ? readDirectory(header, record.offset) : null;
  if (!header || !directory) return null;
  const kind = record.parent?.kind;
  return {
    find(query: string) {
      if (/^#\d+$/.test(query)) {
        const index = Number(query.slice(1)) - 1;
        return index >= 0 && index < directory.readableCount ? [index] : [];
      }
      const tagMatch = /^0X[\dA-F]{1,4}$/.test(query) ? Number(query) : null;
      const location = /^@(?:0X[\dA-F]+|\d+)$/.test(query) ? Number(query.slice(1)) : null;
      const indices: number[] = [];
      for (let index = 0; index < directory.readableCount; index += 1) {
        const offset = directory.start + index * 12;
        if (location !== null) {
          const entry = readEntry(header, offset);
          if ((location >= offset && location < offset + 12) || (!entry.issue && location >= entry.dataOffset && location < entry.dataEnd)) indices.push(index);
          continue;
        }
        const tag = header.view.getUint16(offset, header.little);
        if (tagMatch !== null ? tag === tagMatch : tagName(tag, kind).toUpperCase().includes(query)) indices.push(index);
      }
      return indices;
    },
    read(index: number) {
      if (!Number.isInteger(index) || index < 0 || index >= directory.readableCount) return null;
      const offset = directory.start + index * 12;
      const entry = readEntry(header, offset);
      return { ...summarizeEntry(header, entry, kind), offset,
        valueRange: entry.issue ? null : { offset: entry.dataOffset, end: entry.dataEnd } };
    }
  };
}

function mapDirectories(header: TiffHeader, first: NonNullable<ReturnType<typeof readDirectory>>) {
  const directories: TiffDirectoryRecord[] = [];
  const pending: Array<{ offset: number; directory: typeof first; parent?: TiffDirectoryRecord["parent"] }> = [
    { offset: header.ifd0Offset, directory: first }
  ];
  const seen = new Set([header.ifd0Offset]);
  let invalidLinks = 0;
  let remainingEntries = directoryScanLimit;
  let remainingLinks = directoryLinkLimit;
  let limited = false;
  for (const { offset, directory, parent } of pending) {
    const links: TiffDirectoryLink[] = [];
    const record: TiffDirectoryRecord = { offset, end: Math.min(directory.end, header.view.byteLength), declaredEnd: directory.end, parent, links,
      entryCount: directory.readableCount, declaredEntryCount: directory.count, nextIfdOffset: directory.nextOffset };
    directories.push(record);
    const follow = (link: TiffDirectoryLink) => {
      if (!link.target) return;
      if (remainingLinks <= 0) { limited = true; return; }
      remainingLinks -= 1;
      links.push(link);
      if (seen.has(link.target)) return;
      const target = readDirectory(header, link.target);
      if (!target) { invalidLinks += 1; return; }
      if (pending.length >= directoryLimit) { limited = true; return; }
      seen.add(link.target);
      pending.push({ offset: link.target, directory: target, parent: { offset, kind: link.kind } });
    };
    if (directory.nextOffset) follow({ kind: "next", target: directory.nextOffset });
    const scanCount = Math.min(directory.readableCount, remainingEntries);
    if (scanCount < directory.readableCount) limited = true;
    remainingEntries -= scanCount;
    let width = 0;
    let height = 0;
    let orientation = 1;
    let hasRaster = false;
    for (let index = 0; index < scanCount; index += 1) {
      const fieldOffset = directory.start + index * 12;
      const entry = readEntry(header, fieldOffset);
      if (entry.tag === 273 || entry.tag === 324) hasRaster = true;
      if ((entry.tag === 256 || entry.tag === 257 || entry.tag === 274) && !entry.issue && entry.count === 1 && [1, 3, 4].includes(entry.type)) {
        if (entry.tag === 256) width = readUnsigned(header, entry);
        else if (entry.tag === 257) height = readUnsigned(header, entry);
        else orientation = readUnsigned(header, entry);
      }
      const kind = linkTags[entry.tag] ?? (entry.type === 13 ? "ifd" : undefined);
      if (!kind || !isOffsetField(entry)) continue;
      const count = Math.min(remainingLinks, entry.count);
      if (count < entry.count) limited = true;
      for (let component = 0; component < count; component += 1) {
        follow({ kind, fieldOffset, target: readUnsigned(header, entry, component) });
      }
    }
    if (width && height && hasRaster) record.raster = { width, height, orientation };
  }
  const graph = new Map(directories.map(record => [record.offset, record.links]));
  const active = new Set<number>();
  const closed = new Set<number>();
  const cycle = (offset: number): boolean => {
    if (active.has(offset)) return true;
    if (closed.has(offset) || !graph.has(offset)) return false;
    active.add(offset);
    const found = graph.get(offset)!.some(link => cycle(link.target));
    active.delete(offset);
    closed.add(offset);
    return found;
  };
  return { directories, invalidLinks, limited, cyclic: cycle(header.ifd0Offset) };
}

export function parseTiffStructure(bytes: Uint8Array): { rows: Array<[string, string]>; findings: ImageFinding[]; tiff: TiffStructure } {
  const header = readHeader(bytes);
  const directory = header?.magic === 42 ? readDirectory(header, header.ifd0Offset) : null;
  const dimensions = header && directory ? directoryDimensions(header, directory) : null;
  const findings: ImageFinding[] = [];
  const tiff: TiffStructure = {
    endian: header ? (header.little ? "little" : "big") : null,
    magic: header?.magic ?? null,
    ifd0Offset: header?.ifd0Offset ?? null,
    entryCount: directory?.readableCount ?? 0,
    declaredEntryCount: directory?.count ?? null,
    nextIfdOffset: directory?.nextOffset ?? null,
    entries: [], directories: [], directoryLimitReached: false,
    referencedExtent: inspectTiffReferences(header, directoryLimit), width: dimensions?.width || null, height: dimensions?.height || null
  };
  let outOfRange = 0;
  if (!header) findings.push({ level: "warn", title: "TIFF header unavailable", detail: "The TIFF byte order or header could not be read." });
  else if (header.magic !== 42) findings.push({ level: "warn", title: "TIFF magic mismatch", detail: `Expected 42, got ${header.magic}.` });
  else if (!directory) findings.push({ level: "warn", title: "TIFF IFD offset out of range", detail: `First IFD offset ${header.ifd0Offset} is outside the readable directory range.` });

  if (directory && header) {
    for (let index = 0; index < directory.readableCount; index += 1) {
      const entry = readEntry(header, directory.start + index * 12);
      if (entry.issue === "out-of-range") outOfRange += 1;
      if (index < entryPreviewLimit) tiff.entries.push(summarizeEntry(header, entry));
    }
    if (directory.nextOffset === null) findings.push({
      level: "warn", title: "TIFF directory truncated",
      detail: "The first directory has missing entries or a missing next-directory pointer."
    });
    if (outOfRange) findings.push({
      level: "warn", title: "TIFF value offset out of range", detail: `${outOfRange} directory value range(s) cross the TIFF file bounds.`
    });
    if (tiff.entryCount > tiff.entries.length) findings.push({
      level: "info", title: "TIFF entry list limited", detail: `The report preview contains ${entryPreviewLimit} of ${tiff.entryCount} readable first-directory entries.`
    });
    const catalog = mapDirectories(header, directory);
    tiff.directories = catalog.directories;
    tiff.directoryLimitReached = catalog.limited;
    if (catalog.invalidLinks) findings.push({ level: "warn", title: "TIFF linked directory out of range",
      detail: `${catalog.invalidLinks} directory pointer(s) are outside the available bytes.` });
    if (catalog.cyclic) findings.push({ level: "warn", title: "TIFF directory cycle", detail: "At least one link returns to a directory already on its path." });
  }
  const rows: Array<[string, string]> = [
    ["TIFF endian", tiff.endian ?? "--"],
    ["TIFF magic", tiff.magic === null ? "--" : String(tiff.magic)],
    ["IFD0 entries", `${tiff.entryCount} / ${tiff.declaredEntryCount ?? "--"}`]
  ];
  if (tiff.width) rows.push(["ImageWidth", String(tiff.width)]);
  if (tiff.height) rows.push(["ImageLength", String(tiff.height)]);
  const make = tiff.entries.find((entry) => entry.tag === 271)?.value;
  const model = tiff.entries.find((entry) => entry.tag === 272)?.value;
  if (make || model) rows.push(["Camera", [make, model].filter(Boolean).join(" ")]);
  return { rows, findings, tiff };
}

function isOffsetField(entry: TiffField) {
  return !entry.issue && (entry.type === 3 || entry.type === 4 || entry.type === 13);
}

type ReferenceProblem = Extract<TiffReferencedExtent, { status: "unresolved" }>["reason"];
const rangedFields = [[273, 279], [324, 325], [513, 514], [288, 289]] as const;
const rangedTags = new Set<number>(rangedFields.flat());
const legacyJpegTableTags = new Set([519, 520, 521]);

function inspectTiffReferences(header: TiffHeader | null, maxDirectories: number): TiffReferencedExtent {
  if (!header || header.magic !== 42) return { status: "unresolved", reason: "header" };
  const active = new Set<number>();
  const visited = new Set<number>();
  let maxEnd = 8;
  let remainingReferences = 1_000_000;
  let remainingEntries = 100_000;
  let remainingLinks = directoryLinkLimit;

  const walk = (current: number): ReferenceProblem | null => {
    if (active.has(current)) return "cycle";
    if (visited.has(current)) return null;
    const directory = readDirectory(header, current);
    if (!directory || !directory.count || directory.nextOffset === null) return "directory";
    if (visited.size + active.size >= maxDirectories || directory.count > remainingEntries) return "limit";
    active.add(current);
    remainingEntries -= directory.count;
    maxEnd = Math.max(maxEnd, directory.end);
    const fields = new Map<number, TiffField>();
    const links: number[] = [];
    if (directory.nextOffset) links.push(directory.nextOffset);
    for (let index = 0; index < directory.count; index += 1) {
      const entry = readEntry(header, directory.start + index * 12);
      if (entry.issue) return "field";
      maxEnd = Math.max(maxEnd, entry.dataEnd);
      if (legacyJpegTableTags.has(entry.tag)) return "unsupported-offsets";
      const isLink = Boolean(linkTags[entry.tag]) || entry.type === 13;
      if (isLink || rangedTags.has(entry.tag)) {
        if (fields.has(entry.tag)) return "field";
        fields.set(entry.tag, entry);
      }
      if (isLink) {
        if (!isOffsetField(entry)) return "field";
        if (entry.count > remainingLinks) return "limit";
        remainingLinks -= entry.count;
        for (let component = 0; component < entry.count; component += 1) {
          const target = readUnsigned(header, entry, component);
          if (target) links.push(target);
        }
      }
    }
    for (const [offsetTag, sizeTag] of rangedFields) {
      const offsets = fields.get(offsetTag);
      const sizes = fields.get(sizeTag);
      if (!offsets && !sizes) continue;
      if (!offsets || !sizes || !isOffsetField(offsets) || !isOffsetField(sizes)
        || offsets.type === 13 || sizes.type === 13 || offsets.count !== sizes.count) return "range";
      if (offsets.count > remainingReferences) return "limit";
      remainingReferences -= offsets.count;
      for (let index = 0; index < offsets.count; index += 1) {
        const start = readUnsigned(header, offsets, index);
        const size = readUnsigned(header, sizes, index);
        if (!start && !size) continue;
        if (start < 8 || start + size > header.view.byteLength) return "range";
        maxEnd = Math.max(maxEnd, start + size);
      }
    }
    for (const link of links) {
      const problem = walk(link);
      if (problem) return problem;
    }
    active.delete(current);
    visited.add(current);
    return null;
  };
  const problem = walk(header.ifd0Offset);
  return problem ? { status: "unresolved", reason: problem }
    : { status: "resolved", end: maxEnd, trailingBytes: header.view.byteLength - maxEnd };
}

export function getTiffReferencedEnd(bytes: Uint8Array, offset: number) {
  const extent = inspectTiffReferences(readHeader(bytes.subarray(offset)), 64);
  return extent.status === "resolved" ? offset + extent.end : -1;
}
