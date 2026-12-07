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

import { describe, expect, it } from "vitest";
import { inspectHeif, readIsoBoxes, sniffHeifMime } from "../src/features/image/heif";
import { readHeifBoxFields } from "../src/features/image/heifDirectory";
import { analyzeUndecodedImageBytes, buildImageRepairCandidates, detectImageFormat, getImageLogicalEnd, guessImageDimensions, imageExtensionForMime, parseHeifStructure } from "../src/features/image/analyzer";
import { scanCarvableObjects } from "../src/features/file/carver";

function join(...parts: Uint8Array[]) { const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0)); let offset = 0; for (const part of parts) { out.set(part, offset); offset += part.length; } return out; }
const ascii = (text: string) => new TextEncoder().encode(text);
function uint32(...values: number[]) { const bytes = new Uint8Array(values.length * 4); values.forEach((value, i) => new DataView(bytes.buffer).setUint32(i * 4, value)); return bytes; }
const box = (type: string, data: Uint8Array) => join(uint32(data.length + 8), ascii(type), data);
const ftyp = box("ftyp", join(ascii("mif1"), uint32(0), ascii("heic")));

describe("HEIF container boundaries", () => {
  it("includes meta and mdat in the image instead of reporting them as appended data", () => {
    const file = join(ftyp, box("meta", uint32(0)), box("mdat", new Uint8Array(12)));
    expect(detectImageFormat(file, "")).toBe("HEIF/AVIF");
    expect(getImageLogicalEnd(file, "HEIF/AVIF")).toBe(file.length);
    expect(getImageLogicalEnd(join(file, ascii("TRAILER")), "HEIF/AVIF")).toBe(file.length);
  });
  it("reads nested ispe dimensions and limits brands to the ftyp box", () => {
    const ispe = box("ispe", uint32(0, 4032, 3024));
    const file = join(ftyp, box("meta", join(uint32(0), box("iprp", box("ipco", ispe)))), box("mdat", ascii("FAKE")));
    expect(guessImageDimensions(file, "HEIF/AVIF")).toEqual({ width: 4032, height: 3024 });
    expect(parseHeifStructure(file).heif.compatibleBrands).toEqual(["heic"]);
    expect(inspectHeif(file).hasMeta).toBe(true);
  });
  it("handles extended-size, zero-size and truncated boxes safely", () => {
    const extended = join(uint32(1), ascii("mdat"), uint32(0, 20), uint32(0));
    expect(readIsoBoxes(extended)[0].end).toBe(20);
    const zero = join(uint32(0), ascii("mdat"), ascii("data"));
    expect(readIsoBoxes(zero)[0].end).toBe(zero.length);
    expect(readIsoBoxes(extended.subarray(0, 19))).toEqual([]);
    expect(() => inspectHeif(box("ispe", uint32(0)))).not.toThrow();
    expect(inspectHeif(new Uint8Array()).logicalEnd).toBe(-1);
  });

  it("keeps a truncated mdat separate from an unframed suffix, even with a JPEG signature in the remaining data", () => {
    const metadata = box("meta", join(uint32(0), box("iprp", box("ipco", box("ispe", uint32(0, 24, 18))))));
    const mediaOffset = ftyp.length + metadata.length;
    const complete = join(ftyp, metadata, box("mdat", join(Uint8Array.of(0xff, 0xd8, 0xff), ascii("payload"))));
    const partial = complete.subarray(0, complete.length - 1);
    const state = analyzeUndecodedImageBytes(partial, "image/heic", 0, []);
    expect(state.trailerBytes).toHaveLength(0);
    expect(state.formatLayer).toMatchObject({
      format: "HEIF/AVIF",
      heif: { width: 24, height: 18, parsedEnd: mediaOffset, logicalEnd: -1,
        problem: { kind: "body-truncated", offset: mediaOffset, type: "mdat", declaredEnd: complete.length } }
    });
    expect(buildImageRepairCandidates(partial, "HEIF/AVIF")).toEqual([]);
    const candidate = scanCarvableObjects(join(ascii("prefix"), partial)).find(({ label }) => label === "HEIC");
    expect(candidate).toMatchObject({ offset: 6, mime: "image/heic", confidence: "low" });
    const trailer = ascii("appended text");
    const withTrailer = join(complete, trailer);
    expect(analyzeUndecodedImageBytes(withTrailer, "image/heic", 0, []).trailerBytes).toEqual(trailer);
    expect(buildImageRepairCandidates(withTrailer, "HEIF/AVIF")[0]).toMatchObject({ bytes: complete, mime: "image/heic" });
  });

  it("does not trim after a partial extended header, an invalid box size, or metadata without image data", () => {
    const prefix = join(ftyp, box("meta", uint32(0)), box("mdat", ascii("data")));
    for (const [tail, kind] of [
      [join(uint32(1), ascii("uuid"), uint32(0)), "header-truncated"],
      [join(uint32(7), ascii("mdat")), "invalid"],
      [uint32(48), "header-truncated"]
    ] as const) {
      const file = join(prefix, tail);
      expect(inspectHeif(file)).toMatchObject({ parsedEnd: prefix.length, logicalEnd: -1, problem: { kind } });
    }
    const noImage = join(ftyp, box("meta", uint32(0)), ascii("suffix text"));
    expect(inspectHeif(noImage)).toMatchObject({ logicalEnd: -1, hasImageData: false });
  });

  it("recognizes AVIF and uses the correct standalone MIME and extension", () => {
    const avif = join(box("ftyp", join(ascii("avif"), uint32(0), ascii("mif1"))), box("meta", join(uint32(0), box("idat", ascii("image")))));
    expect(sniffHeifMime(avif)).toBe("image/avif");
    expect(imageExtensionForMime("image/avif")).toBe("avif");
    expect(imageExtensionForMime("image/heic")).toBe("heic");
    expect(inspectHeif(avif)).toMatchObject({ logicalEnd: avif.length, hasImageData: true, problem: null });
    const full = join(avif, ascii("evidence"));
    expect(buildImageRepairCandidates(full, "HEIF/AVIF")[0]).toMatchObject({ bytes: avif, mime: "image/avif" });
    expect(scanCarvableObjects(join(ascii("prefix"), full)).find(({ label }) => label === "AVIF")).toMatchObject({
      offset: 6, size: avif.length, mime: "image/avif", extent: "structural"
    });
  });

  it("keeps size-zero media boxes through EOF and bounds the reported box and brand lists", () => {
    const zero = join(ftyp, box("meta", uint32(0)), uint32(0), ascii("mdat"), ascii("media data plus any following bytes"));
    expect(inspectHeif(zero)).toMatchObject({ logicalEnd: zero.length, usesEofBox: true });
    expect(buildImageRepairCandidates(zero, "HEIF/AVIF")).toEqual([]);
    const wide = join(
      box("ftyp", join(ascii("avif"), uint32(0), ascii("mif1".repeat(100)))), box("meta", uint32(0)),
      ...Array.from({ length: 270 }, () => box("free", new Uint8Array())),
      box("mdat", ascii("data"))
    );
    const inspected = inspectHeif(wide);
    expect(inspected).toMatchObject({ boxCount: 273, brandCount: 100, hasImageData: true, logicalEnd: wide.length });
    expect(inspected.boxes).toHaveLength(273);
    expect(inspected.compatibleBrands).toHaveLength(64);
    const tooMany = join(zero.subarray(0, ftyp.length), ascii("\0\0\0\x08free".repeat(10000)));
    expect(inspectHeif(tooMany)).toMatchObject({ logicalEnd: -1, problem: { kind: "limit" } });
  });

  it("indexes parent offsets, FullBox prefixes and counted lists without looking inside media payloads", () => {
    const ispe = box("ispe", uint32(0, 24, 18));
    const iprp = box("iprp", box("ipco", ispe));
    const pitm = box("pitm", uint32(0x01000000, 80_000));
    const infe = box("infe", join(uint32(0x03000000, 80_000), Uint8Array.of(0, 0), ascii("av01Primary\0")));
    const iinf = box("iinf", join(uint32(0x01000000, 2), infe));
    const reference = box("dimg", join(uint32(80_000), Uint8Array.of(0, 2), uint32(80_001, 80_002)));
    const iref = box("iref", join(uint32(0x01000000), reference));
    const metadata = box("meta", join(uint32(0), iprp, pitm, iinf, iref));
    const bytes = join(ftyp, metadata, box("mdat", box("free", ascii("not an actual child"))));
    const { heif } = parseHeifStructure(bytes);
    const find = (type: string) => heif.nestedBoxes.find(entry => entry.type === type)!;
    expect(heif.boxes.map(entry => entry.type)).toEqual(["ftyp", "meta", "mdat"]);
    expect(heif.nestedBoxes.map(entry => entry.type)).toEqual(["iprp", "ipco", "ispe", "pitm", "iinf", "infe", "iref", "dimg"]);
    expect(find("iprp").parentOffset).toBe(ftyp.length);
    expect(find("ispe").parentOffset).toBe(find("ipco").offset);
    expect(find("infe").offset).toBe(find("iinf").dataOffset + 8);
    expect(bytes.subarray(find("infe").offset, find("infe").end)).toEqual(infe);
    expect(readHeifBoxFields(bytes, find("pitm"))).toEqual({ itemId: 80_000 });
    expect(readHeifBoxFields(bytes, find("infe"))).toEqual({ itemId: 80_000, itemType: "av01", name: "Primary" });
    expect(readHeifBoxFields(bytes, find("ispe"))).toEqual({ width: 24, height: 18 });
    expect(readHeifBoxFields(bytes, find("dimg"), find("iref"))).toEqual({ fromItem: 80_000, referenceCount: 2, toItems: [80_001, 80_002] });
    expect(heif.directoryIssues).toEqual([{ parentOffset: find("iinf").offset, declaredChildren: 2, parsedChildren: 1 }]);
  });

  it("keeps complete siblings when a nested header declares a range outside its container", () => {
    const children = join(box("free", ascii("valid")), uint32(44), ascii("iloc"), uint32(0));
    const bytes = join(ftyp, box("meta", join(uint32(0), children)), box("mdat", ascii("data")));
    const { heif } = parseHeifStructure(bytes);
    const [entry] = heif.nestedBoxes;
    expect(heif.nestedBoxes).toHaveLength(1);
    expect(entry).toMatchObject({ type: "free", parentOffset: ftyp.length });
    expect(heif.directoryIssues).toEqual([{ parentOffset: ftyp.length,
      problem: { kind: "body-truncated", type: "iloc", offset: entry.end, declaredEnd: entry.end + 44 } }]);
    expect(heif.boxes.at(-1)?.type).toBe("mdat");
  });

  it("reports unindexed children if a previous complete container exactly consumes the nested scan budget", () => {
    const fill = ascii("\0\0\0\x08free".repeat(10_000));
    const first = box("meta", join(uint32(0), fill));
    const second = box("meta", join(uint32(0), box("free", ascii("late child"))));
    const { heif } = parseHeifStructure(join(ftyp, first, second, box("mdat", ascii("data"))));
    expect(heif.nestedBoxes).toHaveLength(10_000);
    expect(heif.boxes).toHaveLength(4);
    expect(heif.directoryIssues).toContainEqual(expect.objectContaining({
      parentOffset: ftyp.length + first.length, problem: expect.objectContaining({ kind: "limit" })
    }));
  });
});
