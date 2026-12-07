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

import { readIsoFileType, walkIsoBoxes, type IsoBox, type IsoBoxProblem } from "./boxes";

const TOP_LEVEL_LIMIT = 100_000;
const METADATA_BOX_LIMIT = 10_000;
const CHUNK_OFFSET_LIMIT = 1_000_000;

function readMovieReferences(view: DataView, movie: IsoBox, media: IsoBox[]) {
  const boxBudget = { remaining: METADATA_BOX_LIMIT };
  const metadataChild: Record<string, string> = { moov: "trak", trak: "mdia", mdia: "minf", minf: "stbl" };
  let offsetBudget = CHUNK_OFFSET_LIMIT;
  let hasTracks = false;
  let hasFragments = false;
  let chunkCount = 0;
  let issue: string | undefined;
  const contains = (offset: number) => {
    let low = 0;
    let high = media.length;
    while (low < high) {
      const midpoint = (low + high) >>> 1;
      if (media[midpoint].end <= offset) low = midpoint + 1;
      else high = midpoint;
    }
    return low < media.length && media[low].dataOffset <= offset;
  };
  const inspectChildren = (parent: IsoBox) => {
    const result = walkIsoBoxes(view, parent.dataOffset, parent.end, false, boxBudget, (box) => {
      if (issue) return;
      hasTracks ||= parent.type === "moov" && box.type === "trak";
      hasFragments ||= parent.type === "moov" && box.type === "mvex";
      if (box.type === metadataChild[parent.type]) {
        inspectChildren(box);
        return;
      }
      if (parent.type !== "stbl" || (box.type !== "stco" && box.type !== "co64")) return;
      const start = box.dataOffset + 8;
      if (start > box.end) {
        issue = "The ISO BMFF chunk-offset table header is incomplete.";
        return;
      }
      const count = view.getUint32(start - 4);
      const stride = box.type === "co64" ? 8 : 4;
      if (count * stride > box.end - start || count > offsetBudget) {
        issue = "The ISO BMFF chunk-offset table exceeds its box or the scan limit.";
        return;
      }
      chunkCount += count;
      offsetBudget -= count;
      for (let index = 0; index < count; index += 1) {
        const position = start + index * stride;
        const offset = stride === 8 ? Number(view.getBigUint64(position)) : view.getUint32(position);
        if (!contains(offset)) {
          issue = "An ISO BMFF chunk offset points outside the available media boxes.";
          break;
        }
      }
    });
    if (result.problem) issue ??= "The ISO BMFF movie metadata could not be read in full.";
  };
  inspectChildren(movie);
  return { issue, hasTracks, hasFragments, chunkCount };
}

export type IsoMediaInspection = {
  majorBrand: string;
  size: number;
  extent: "structural" | "heuristic" | "unknown";
  confidence: "medium" | "low";
  detail: string;
  problem?: IsoBoxProblem;
};

export function inspectIsoMedia(bytes: Uint8Array, offset = 0): IsoMediaInspection | null {
  if (offset < 0 || bytes.length - offset < 16) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, bytes.length - offset);
  const fileType = readIsoFileType(view);
  if (!fileType) return null;

  const media: IsoBox[] = [];
  let movie: IsoBox | undefined;
  let hasFragment = false;
  let awaitingFragmentMedia = false;
  let fragmentWithoutMedia = false;
  let usesEofBox = false;
  const boxes = walkIsoBoxes(view, 0, view.byteLength, true, { remaining: TOP_LEVEL_LIMIT }, (box) => {
    if (box.offset > 0 && box.type === "ftyp" && (movie || media.length) && readIsoFileType(view, box.offset)) return false;
    usesEofBox ||= box.toEof;
    if (box.type === "moov") movie ??= box;
    if (box.type === "moof") {
      fragmentWithoutMedia ||= awaitingFragmentMedia;
      awaitingFragmentMedia = true;
      hasFragment = true;
    }
    if (box.type === "mdat" && box.end > box.dataOffset) {
      media.push(box);
      awaitingFragmentMedia = false;
    }
  });
  const majorBrand = fileType.majorBrand;
  const unresolved = (detail: string, problem?: IsoBoxProblem): IsoMediaInspection => ({
    majorBrand, size: view.byteLength, extent: "unknown", confidence: "low", detail, ...(problem ? { problem } : {})
  });
  if (boxes.problem) {
    const problem = boxes.problem;
    return unresolved(`ISO BMFF box ${problem.type ?? "header"} at relative offset ${problem.offset} could not be verified. Available bytes were retained.`, problem);
  }
  if (awaitingFragmentMedia || fragmentWithoutMedia) {
    return unresolved("An ISO BMFF movie fragment has no complete media data box.");
  }
  const references = movie ? readMovieReferences(view, movie, media) : undefined;
  if (references?.issue) return unresolved(references.issue);
  const initialization = references?.hasTracks && references.hasFragments && !references.chunkCount && !media.length;
  if (!initialization && !(media.length && (hasFragment || references?.hasTracks))) {
    return unresolved("ISO BMFF movie or media boxes are missing. A standalone media range could not be confirmed.");
  }
  if (usesEofBox) return {
    majorBrand, size: boxes.parsedEnd, extent: "heuristic", confidence: "medium",
    detail: "ISO BMFF box extends to the end of the input"
  };
  return {
    majorBrand, size: boxes.parsedEnd, extent: "structural", confidence: "medium",
    detail: initialization ? "ISO BMFF initialization segment without media samples"
      : "ISO BMFF top-level box ranges and available movie chunk offsets"
  };
}
