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

import type { HeifStructure, ImageFinding } from "../../models";
import { fourcc, readIsoFileType, walkIsoBoxes, type IsoBox, type IsoBoxProblem } from "../isobmff/boxes";
import { indexHeifChildren } from "./heifDirectory";

const SCAN_LIMIT = 10000;
const BRAND_SCAN_LIMIT = 1024;
const BRAND_DETAIL_LIMIT = 64;
const HEVC_BRANDS = /^(heic|heix|hevc|hevx|heim|heis|hevm|hevs)$/;
const AV1_BRANDS = /^(avif|avis)$/;
const GENERIC_BRANDS = /^(mif1|msf1)$/;

/** Complete boxes only. Call inspectHeif when the stop reason matters. */
export function readIsoBoxes(bytes: Uint8Array, start = 0, end = bytes.length): IsoBox[] {
  if (start < 0 || end > bytes.length || start > end) return [];
  const boxes: IsoBox[] = [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  walkIsoBoxes(view, start, end, start === 0 && end === bytes.length, { remaining: SCAN_LIMIT }, (box) => { boxes.push(box); });
  return boxes;
}

function readFileType(view: DataView) {
  const fileType = readIsoFileType(view);
  if (!fileType) return null;
  const { majorBrand, minorVersion, brandCount, brandsOffset } = fileType;
  const compatibleBrands: string[] = [];
  let avif = false;
  let heic = false;
  let generic = false;
  for (let index = 0; index < Math.min(brandCount, BRAND_SCAN_LIMIT); index += 1) {
    const brand = fourcc(view, brandsOffset + index * 4);
    if (index < BRAND_DETAIL_LIMIT) compatibleBrands.push(brand);
    avif ||= AV1_BRANDS.test(brand);
    heic ||= HEVC_BRANDS.test(brand);
    generic ||= GENERIC_BRANDS.test(brand);
  }
  const mime = AV1_BRANDS.test(majorBrand) ? "image/avif"
    : HEVC_BRANDS.test(majorBrand) ? "image/heic"
      : avif ? "image/avif" : heic ? "image/heic"
        : generic || GENERIC_BRANDS.test(majorBrand) ? "image/heif" : null;
  return { mime, majorBrand, minorVersion, compatibleBrands, brandCount };
}

export function sniffHeifMime(bytes: Uint8Array, offset = 0) {
  if (bytes.length - offset < 16) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, bytes.length - offset);
  return fourcc(view, 4) === "ftyp" ? readFileType(view)?.mime ?? null : null;
}

export function inspectHeif(bytes: Uint8Array, collectBoxes = true) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fileType = readFileType(view);
  const boxes: IsoBox[] = [];
  let boxCount = 0;
  let width = 0;
  let height = 0;
  let hasMeta = false;
  let hasMovie = false;
  let hasMdia = false;
  let hasImageData = false;
  let usesEofBox = false;
  let nestedProblem: IsoBoxProblem | undefined;
  const childBudget = { remaining: SCAN_LIMIT };
  const inspectBox = (box: IsoBox, depth: number) => {
    if (box.type === "ispe" && box.end - box.dataOffset >= 12) {
      const w = view.getUint32(box.dataOffset + 4);
      const h = view.getUint32(box.dataOffset + 8);
      // Use the largest declared image as a conservative pre-decode bound.
      if (w * h > width * height) { width = w; height = h; }
    }
    hasMdia ||= box.type === "mdia";
    hasImageData ||= box.type === "idat" && box.end > box.dataOffset;
    if (!["meta", "iprp", "ipco", "moov", "trak", "mdia"].includes(box.type) || nestedProblem?.kind === "limit") return;
    const start = box.dataOffset + (box.type === "meta" ? 4 : 0);
    if (start > box.end || depth >= 8) {
      nestedProblem ??= { kind: depth >= 8 ? "limit" : "header-truncated", offset: box.offset, type: box.type, declaredEnd: null };
      return;
    }
    const result = walkIsoBoxes(view, start, box.end, false, childBudget, (child) => inspectBox(child, depth + 1));
    nestedProblem ??= result.problem;
  };
  const top = walkIsoBoxes(view, 0, bytes.length, true, { remaining: SCAN_LIMIT }, (box) => {
    boxCount += 1;
    if (collectBoxes) boxes.push(box);
    hasMeta ||= box.type === "meta";
    hasMovie ||= box.type === "moov";
    hasImageData ||= box.type === "mdat" && box.end > box.dataOffset;
    usesEofBox ||= box.toEof;
    inspectBox(box, 0);
  });
  const isHeif = Boolean(fileType?.mime);
  const completeLayout = isHeif && (hasMeta || hasMovie) && hasImageData;
  const logicalEnd = !top.problem && completeLayout ? top.parsedEnd : -1;
  return {
    majorBrand: fileType?.majorBrand ?? "", minorVersion: fileType?.minorVersion ?? 0,
    compatibleBrands: fileType?.compatibleBrands ?? [], brandCount: fileType?.brandCount ?? 0,
    width, height, hasMeta, hasMdia, hasImageData, usesEofBox, isHeif, boxCount, boxes,
    parsedEnd: top.parsedEnd, logicalEnd, problem: top.problem ?? null, nestedProblem: nestedProblem ?? null
  };
}

export function parseHeifStructure(bytes: Uint8Array): { rows: Array<[string, string]>; findings: ImageFinding[]; heif: HeifStructure } {
  const { isHeif, width, height, ...structure } = inspectHeif(bytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const heif: HeifStructure = { ...structure, ...indexHeifChildren(view, structure.boxes), width: width || null, height: height || null };
  const rows: Array<[string, string]> = [
    ["Major brand", heif.majorBrand || "--"],
    ["Dimensions (ispe)", width && height ? `${width} × ${height}` : "--"],
    ["Top-level boxes", String(heif.boxCount)]
  ];
  const findings: ImageFinding[] = [];
  const problem = heif.problem;
  if (problem) {
    const title = problem.kind === "body-truncated" || problem.kind === "header-truncated" ? "HEIF box truncated"
      : problem.kind === "limit" ? "HEIF scan limit reached" : "HEIF box header invalid";
    findings.push({
      level: "warn", title,
      detail: `${problem.type ?? "Box"} at offset ${problem.offset} could not be read in full.`
    });
  } else if (!isHeif || heif.logicalEnd < 0) findings.push({
    level: "warn", title: "HEIF image layout incomplete", detail: "The file type, image metadata or media data box could not be verified."
  });
  if (heif.nestedProblem || heif.directoryIssues.length) findings.push({
    level: "warn", title: "HEIF nested box scan incomplete", detail: "Some nested box data could not be read. Item metadata may be incomplete."
  });
  if (heif.brandCount > heif.compatibleBrands.length) findings.push({
    level: "info", title: "HEIF detail list limited", detail: `Showing the first ${BRAND_DETAIL_LIMIT} compatible brands.`
  });
  return { rows, findings, heif };
}
