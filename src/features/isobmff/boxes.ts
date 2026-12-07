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

export type IsoBox = { type: string; offset: number; dataOffset: number; end: number; toEof: boolean };
export type IsoBoxProblem = {
  kind: "header-truncated" | "body-truncated" | "invalid" | "limit";
  offset: number;
  type: string | null;
  declaredEnd: number | null;
};

export function fourcc(view: DataView, offset: number) {
  return String.fromCharCode(view.getUint8(offset), view.getUint8(offset + 1), view.getUint8(offset + 2), view.getUint8(offset + 3));
}

type BoxStop = "end" | "suffix" | "next-file" | IsoBoxProblem["kind"];
type BoxScan = { stop: BoxStop; parsedEnd: number; problem?: IsoBoxProblem };

export function walkIsoBoxes(
  view: DataView, start: number, end: number, topLevel: boolean,
  budget: { remaining: number }, visit: (box: IsoBox) => void | false
): BoxScan {
  let offset = start;
  while (offset < end) {
    const fail = (kind: IsoBoxProblem["kind"], type: string | null, declaredEnd: number | null = null): BoxScan =>
      ({ stop: kind, parsedEnd: offset, problem: { kind, offset, type, declaredEnd } });
    if (!budget.remaining) return fail("limit", null);
    const available = end - offset;
    if (available < 8) {
      // A binary size prefix may be the only bytes left from the next header.
      if (!topLevel || view.getUint8(offset) < 0x20) return fail("header-truncated", null);
      return { stop: "suffix", parsedEnd: offset };
    }
    const type = fourcc(view, offset + 4);
    const sizeField = view.getUint32(offset);
    if (!/^(?:[ -~]{4}|©[ -~]{3})$/.test(type)) {
      if (!topLevel || sizeField <= available || view.getUint8(offset) < 0x20) return fail("invalid", null);
      return { stop: "suffix", parsedEnd: offset };
    }

    const toEof = sizeField === 0;
    let size = sizeField;
    let header = 8;
    if (sizeField === 1) {
      if (available < 16) return fail("header-truncated", type);
      size = Number(view.getBigUint64(offset + 8));
      header = 16;
    } else if (toEof) {
      if (!topLevel) return fail("invalid", type);
      size = available;
    }
    if (type === "uuid") header += 16;
    if (!Number.isSafeInteger(size) || size < header) return fail("invalid", type);
    if (size > available) {
      if (topLevel && !["ftyp", "styp", "meta", "moov", "moof", "mdat", "mfra", "sidx", "free", "skip", "uuid", "wide"].includes(type) &&
          /^[ -~]{4}$/.test(fourcc(view, offset))) return { stop: "suffix", parsedEnd: offset };
      const declaredEnd = offset + size;
      return fail("body-truncated", type, Number.isSafeInteger(declaredEnd) ? declaredEnd : null);
    }
    budget.remaining -= 1;
    if (visit({ type, offset, dataOffset: offset + header, end: offset + size, toEof }) === false) {
      return { stop: "next-file", parsedEnd: offset };
    }
    offset += size;
  }
  return { stop: "end", parsedEnd: offset };
}

export function readIsoFileType(view: DataView, offset = 0) {
  if (offset < 0 || view.byteLength - offset < 16 || fourcc(view, offset + 4) !== "ftyp") return null;
  let fileType: IsoBox | undefined;
  walkIsoBoxes(view, offset, view.byteLength, true, { remaining: 1 }, (box) => { fileType = box; });
  if (!fileType || fileType.toEof) return null;
  const { dataOffset, end } = fileType;
  if (end - dataOffset < 8 || (end - dataOffset) % 4 !== 0) return null;
  const majorBrand = fourcc(view, dataOffset);
  if (!/^[ -~]{4}$/.test(majorBrand) || !majorBrand.trim()) return null;
  return { majorBrand, minorVersion: view.getUint32(dataOffset + 4), brandCount: (end - dataOffset - 8) / 4, brandsOffset: dataOffset + 8 };
}
