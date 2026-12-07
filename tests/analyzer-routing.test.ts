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

import { describe, expect, it, vi } from "vitest";
import { strToU8, zipSync } from "fflate";
import { analyzerForArtifact, analyzerForFile } from "../src/core/analyzerRouting";

describe("central analyzer routing", () => {
  it("routes carved forensic artifacts without tool-local if/else chains", () => {
    expect(analyzerForArtifact({ label: "SQLite", extension: "db" })).toBe("sqlite");
    expect(analyzerForArtifact({ label: "EXT filesystem", extension: "img" })).toBe("disk");
    expect(analyzerForArtifact({ label: "ELF", extension: "elf" })).toBe("binary");
    expect(analyzerForArtifact({ label: "APK / ZIP archive", extension: "apk" })).toBe("android");
  });

  it("routes common evidence files opened from the home workbench", () => {
    expect(analyzerForArtifact({ label: "Security.evtx", extension: "evtx" })).toBe("evtx");
    expect(analyzerForArtifact({ label: "com.apple.finder.plist", extension: "plist" })).toBe("plist");
    expect(analyzerForArtifact({ label: "message.eml", extension: "eml", mime: "message/rfc822" })).toBe("email");
    expect(analyzerForArtifact({ label: "NTUSER.DAT", extension: "dat" })).toBe("registry");
    expect(analyzerForArtifact({ label: "History" })).toBe("browserartifacts");
    expect(analyzerForArtifact({ label: "memory.dmp", extension: "dmp" })).toBe("memory");
  });
});

describe("selected file routing", () => {
  it.each([
    ["photo.pdf", "application/pdf", [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], "image"],
    ["capture", "", [0x4d, 0x3c, 0xb2, 0xa1], "pcap"],
    ["log", "", "ElfFile\0", "evtx"],
    ["binary.data", "", "bplist00", "plist"],
    ["NTUSER", "", "regf", "registry"],
    ["History", "", "SQLite format 3\0", "browserartifacts"],
    ["snapshot.png", "image/png", "SQLite format 3\0", "sqlite"],
    ["History", "", "%PDF-1.7", "documentforensics"],
    ["movie.png", "image/png", [0, 0, 0, 16, 102, 116, 121, 112, 105, 115, 111, 109, 0, 0, 0, 0], "binary"]
  ] as const)("routes %s by its recognizable content", async (name, type, payload, target) => {
    const bytes = typeof payload === "string" ? strToU8(payload) : Uint8Array.from(payload);
    const file = new File([bytes], name, { type });
    await expect(analyzerForFile(file)).resolves.toEqual({ target, fromContent: true });
  });

  it("distinguishes ZIP archive, OOXML and Android using actual entry names", async () => {
    const generic = zipSync({ "notes.txt": strToU8("AndroidManifest.xml [Content_Types].xml word/main.xml") });
    const document = zipSync({ "[Content_Types].xml": strToU8("types"), "word/document.xml": strToU8("document") });
    const apk = zipSync({ "AndroidManifest.xml": strToU8("manifest"), "classes.dex": new Uint8Array() });

    await expect(analyzerForFile(new File([generic], "notes.pdf"))).resolves.toEqual({ target: "archive", fromContent: true });
    await expect(analyzerForFile(new File([document], "unknown"))).resolves.toEqual({ target: "documentforensics", fromContent: true });
    await expect(analyzerForFile(new File([apk], "unknown"))).resolves.toEqual({ target: "android", fromContent: true });
  });

  it("identifies large archives by their directory without reading the whole file", async () => {
    const zip = zipSync({
      "media.dat": new Uint8Array(2 * 1024 * 1024),
      "[Content_Types].xml": strToU8("types"),
      "word/document.xml": strToU8("document")
    }, { level: 0 });
    const file = new File([zip], "report.apk");
    const slice = vi.spyOn(file, "slice");
    await expect(analyzerForFile(file)).resolves.toEqual({ target: "documentforensics", fromContent: true });
    expect(slice.mock.calls.reduce((sum, [start, end]) => sum + ((end ?? file.size) - (start ?? 0)), 0)).toBeLessThan(200_000);
  });

  it("keeps a complete generic ZIP in the archive tool regardless of a renamed extension", async () => {
    const zip = zipSync({ "notes.txt": strToU8("plain ZIP notes") });
    await expect(analyzerForFile(new File([zip], "report.docx"))).resolves.toEqual({ target: "archive", fromContent: true });
  });

  it("limits the probe to 64 KiB and falls back to exact filename or MIME hints", async () => {
    const file = new File([new Uint8Array(70_000)], "restart-history-photo.bin");
    const slice = vi.spyOn(file, "slice");
    await expect(analyzerForFile(file)).resolves.toEqual({ target: "binary", fromContent: false });
    expect(slice).toHaveBeenCalledWith(0, 64 * 1024);
    await expect(analyzerForFile(new File(["unrecognized"], "disk.dd"))).resolves.toEqual({ target: "disk", fromContent: false });
    await expect(analyzerForFile(new File(["unrecognized"], "incoming", { type: "message/rfc822" }))).resolves.toEqual({ target: "email", fromContent: false });
  });

  it("falls back to metadata when the browser cannot read the file header", async () => {
    const file = new File(["x"], "mail.eml");
    const prefix = file.slice(0, 1);
    vi.spyOn(prefix, "arrayBuffer").mockRejectedValue(new Error("read refused"));
    vi.spyOn(file, "slice").mockReturnValue(prefix);
    await expect(analyzerForFile(file)).resolves.toEqual({ target: "email", fromContent: false });
  });

  it("retries the probe when a previous read failed", async () => {
    const file = new File([Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)], "photo.pdf");
    const refused = file.slice(0, 1);
    vi.spyOn(refused, "arrayBuffer").mockRejectedValue(new Error("read refused"));
    const slice = vi.spyOn(file, "slice").mockReturnValueOnce(refused);
    try {
      await expect(analyzerForFile(file)).resolves.toEqual({ target: "documentforensics", fromContent: false });
      await expect(analyzerForFile(file)).resolves.toEqual({ target: "image", fromContent: true });
      await expect(analyzerForFile(file)).resolves.toEqual({ target: "image", fromContent: true });
      expect(slice).toHaveBeenCalledTimes(2);
    } finally {
      slice.mockRestore();
    }
  });
});
