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

import { afterEach, describe, expect, it, vi } from "vitest";
import { strToU8, zipSync } from "fflate";
import { carvePayloadBytes, revokeImagePreviewUrl, revokeImagePreviewUrls } from "../src/features/image/analyzer";
import type { ImageInfo } from "../src/models";
import { findEmbeddedFileSignatures } from "../src/utils/binary";

describe("image ZIP extraction", () => {
  it("finds a ZIP boundary before long trailing data and recognizes a separate empty archive", () => {
    const archive = zipSync({ "note.txt": strToU8("Forensic sample") });
    const empty = zipSync({});
    const emptyOffset = archive.length + 80_000;
    const stream = new Uint8Array(emptyOffset + empty.length);
    stream.set(archive);
    stream.set(empty, emptyOffset);
    expect(findEmbeddedFileSignatures(stream, 0).filter((hit) => hit.label.startsWith("ZIP"))).toEqual([
      { label: "ZIP", offset: 0 }, { label: "ZIP empty", offset: emptyOffset }
    ]);
    expect(carvePayloadBytes("ZIP", stream)).toEqual(archive);
    expect(carvePayloadBytes("ZIP empty", stream.subarray(emptyOffset))).toEqual(empty);
  });
});

describe("image preview resource cleanup", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("releases generated blob URLs without touching data URLs", () => {
    const revoke = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const channels = {
      red: "blob:red",
      green: "data:image/png;base64,placeholder",
      blue: "",
      alpha: "",
      lsb: "",
      lsbRed: "",
      lsbGreen: "",
      lsbBlue: "",
      lowBitHeatmap: "",
      noiseMap: "",
      bitPlanes: [{ label: "R bit 0", src: "blob:plane" }]
    } as ImageInfo["channelDataUrls"];

    revokeImagePreviewUrls(channels);

    expect(revoke.mock.calls.map(([url]) => url)).toEqual(["blob:red", "blob:plane"]);
    expect(revoke).not.toHaveBeenCalledWith("data:image/png;base64,placeholder");
  });

  it("releases an individual generated preview URL", () => {
    const revoke = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    revokeImagePreviewUrl("blob:repair-preview");
    revokeImagePreviewUrl("data:image/png;base64,placeholder");

    expect(revoke).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith("blob:repair-preview");
  });
});
