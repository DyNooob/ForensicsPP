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

import type { HeifDirectoryIssue, HeifStructure } from "../../models";
import { fourcc, walkIsoBoxes, type IsoBox } from "../isobmff/boxes";

const NESTED_BOX_LIMIT = 10_000;
const MAX_DEPTH = 16;
const CONTAINERS = new Set(["dinf", "edts", "ipco", "iprp", "mdia", "minf", "moof", "moov", "mvex", "stbl", "traf", "trak", "tref"]);
const COUNTER_WIDTH = new Set(["dref", "iinf", "stsd"]);

function childrenLayout(view: DataView, box: IsoBox) {
  if (CONTAINERS.has(box.type)) return { start: box.dataOffset, kind: box.type };
  if (box.type === "iref" || box.type === "meta") return { start: box.dataOffset + 4, kind: box.type };
  if (!COUNTER_WIDTH.has(box.type)) return null;

  const version = box.dataOffset < box.end ? view.getUint8(box.dataOffset) : 0;
  const counterWidth = box.type === "iinf" && version === 0 ? 2 : 4;
  const countOffset = box.dataOffset + 4;
  const start = countOffset + counterWidth;
  const count = start <= box.end ? (counterWidth === 2 ? view.getUint16(countOffset) : view.getUint32(countOffset)) : undefined;
  return { start, count, kind: box.type };
}

export function indexHeifChildren(view: DataView, roots: IsoBox[]) {
  const nestedBoxes: HeifStructure["nestedBoxes"] = [];
  const directoryIssues: HeifDirectoryIssue[] = [];
  const budget = { remaining: NESTED_BOX_LIMIT };

  const visitChildren = (parent: IsoBox, depth: number) => {
    const layout = childrenLayout(view, parent);
    if (!layout) return;
    const { start, count, kind } = layout;
    if (start > parent.end || ((!budget.remaining || depth >= MAX_DEPTH) && start < parent.end)) {
      directoryIssues.push({ parentOffset: parent.offset,
        problem: { kind: start > parent.end ? "header-truncated" : "limit", offset: parent.dataOffset, type: parent.type, declaredEnd: null } });
      return;
    }
    let parsedChildren = 0;
    // Child FourCCs in reference tables and sample-entry lists describe records, not general containers.
    const recordList = kind === "iref" || kind === "tref" || COUNTER_WIDTH.has(kind);
    const result = walkIsoBoxes(view, start, parent.end, false, budget, child => {
      nestedBoxes.push({ ...child, parentOffset: parent.offset });
      parsedChildren += 1;
      if (!recordList) visitChildren(child, depth + 1);
    });
    if (result.problem) directoryIssues.push({ parentOffset: parent.offset, problem: result.problem });
    else if (count !== undefined && parsedChildren !== count) {
      directoryIssues.push({ parentOffset: parent.offset, declaredChildren: count, parsedChildren });
    }
  };

  for (const root of roots) {
    visitChildren(root, 0);
    if (!budget.remaining && directoryIssues.some(issue => "problem" in issue && issue.problem.kind === "limit")) break;
  }
  return { nestedBoxes, directoryIssues };
}

export function readHeifItemId(view: DataView, box: IsoBox) {
  const { type, dataOffset: start, end } = box;
  const length = end - start;
  if (length < 6) return undefined;
  const version = view.getUint8(start);
  if ((type === "pitm" && version === 0) || (type === "infe" && version === 2 && length >= 12)) return view.getUint16(start + 4);
  if ((type === "pitm" && version === 1 && length >= 8) || (type === "infe" && version === 3 && length >= 14)) return view.getUint32(start + 4);
}

export function readHeifBoxFields(bytes: Uint8Array, box: IsoBox, parent?: IsoBox) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const { type, dataOffset: start, end } = box;
  const length = end - start;
  const version = length >= 4 ? view.getUint8(start) : -1;
  if (type === "uuid") {
    const identifier = Array.from(bytes.subarray(start - 16, start), value => value.toString(16).padStart(2, "0")).join("");
    return { identifier };
  }
  if (parent?.type === "iref" && parent.end - parent.dataOffset >= 4) {
    const referenceVersion = view.getUint8(parent.dataOffset);
    if (referenceVersion > 1) return null;
    const width = referenceVersion === 0 ? 2 : 4;
    if (length < width + 2) return null;
    const readId = (offset: number) => width === 2 ? view.getUint16(offset) : view.getUint32(offset);
    const referenceCount = view.getUint16(start + width);
    const listStart = start + width + 2;
    if (listStart + referenceCount * width !== end) return null;
    return { fromItem: readId(start), referenceCount,
      toItems: Array.from({ length: Math.min(referenceCount, 64) }, (_, index) => readId(listStart + index * width)) };
  }
  if (type === "ispe" && length >= 12 && version === 0) {
    return { width: view.getUint32(start + 4), height: view.getUint32(start + 8) };
  }
  const itemId = readHeifItemId(view, box);
  if (type === "pitm" && itemId !== undefined) return { itemId };
  if (type === "hdlr" && length >= 12 && version === 0) return { handler: fourcc(view, start + 8) };
  if (type === "infe" && itemId !== undefined) {
    const itemTypeOffset = start + (version === 2 ? 8 : 10);
    const text = bytes.subarray(itemTypeOffset + 4, Math.min(end, itemTypeOffset + 260));
    const terminator = text.indexOf(0);
    const name = new TextDecoder().decode(terminator < 0 ? text : text.subarray(0, terminator));
    return { itemId, itemType: fourcc(view, itemTypeOffset), name: terminator < 0 && text.length === 256 ? name + "…" : name };
  }
  return null;
}
