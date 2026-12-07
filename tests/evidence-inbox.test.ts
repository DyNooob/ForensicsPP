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

import { createHash } from "node:crypto";
import { describe, expect, it, beforeEach, vi } from "vitest";
import {
  analyzerForEvidenceInput,
  captureEvidence,
  clearEvidenceInbox,
  evidenceInputForSelection,
  evidenceInputFromAcquisition,
  getEvidenceInboxSnapshot,
  handoffEvidenceInput,
  noteEvidenceUsed,
  resolveEvidenceAcquisition,
  subscribeEvidenceInbox
} from "../src/core/evidence/inbox";
import { takeToolHandoff } from "../src/core/toolHandoff";
import { createEvidenceInventory, filterEvidenceInventory } from "../src/core/evidence/inventory";

beforeEach(() => clearEvidenceInbox());

describe("evidence inbox store", () => {
  it("reopens a SQLite set from a companion while excluding separately acquired files", async () => {
    const database = new File(["SQLite format 3\0"], "History");
    const wal = new File(["wal"], "History-wal");
    const other = new File(["shm"], "History-shm");
    captureEvidence([wal, database], "upload", "home");
    captureEvidence([other], "paste", "home");
    expect(await analyzerForEvidenceInput(evidenceInputFromAcquisition(database))).toMatchObject({ target: "sqlite" });
    handoffEvidenceInput(evidenceInputFromAcquisition(wal), "evidence-inbox", "sqlite");
    expect(takeToolHandoff("sqlite")).toMatchObject({ file: database, companionFiles: [wal] });
    expect(getEvidenceInboxSnapshot().find((item) => item.file === other)?.usedByTools).toEqual(["home"]);
    expect(getEvidenceInboxSnapshot().find((item) => item.file === wal)?.usedByTools).toEqual(["home", "sqlite"]);

    clearEvidenceInbox();
    captureEvidence([wal], "upload", "home");
    handoffEvidenceInput(evidenceInputFromAcquisition(wal), "evidence-inbox", "sqlite");
    const next = takeToolHandoff("sqlite");
    expect(next?.file).toBe(wal);
    expect(next?.companionFiles).toBeUndefined();
  });

  it("keeps the acquisition group when the same file is reused in another selection", () => {
    const database = new File(["SQLite format 3\0"], "History");
    const originalWal = new File(["original"], "History-wal");
    const newWal = new File(["new"], "History-wal");
    captureEvidence([database, originalWal], "upload", "home");
    captureEvidence([database, newWal], "drop", "binary");
    handoffEvidenceInput(evidenceInputFromAcquisition(database), "evidence-inbox", "sqlite");
    expect(takeToolHandoff("sqlite")).toMatchObject({ file: database, companionFiles: [originalWal] });
    const [newItem, original, main] = getEvidenceInboxSnapshot();
    expect(main.batch).toBe(original.batch);
    expect(main.batchSize).toBe(2);
    expect(newItem.batch).not.toBe(main.batch);
    expect(newItem.batchSize).toBe(1);
    expect(newItem.usedByTools).toEqual(["binary"]);
    expect(evidenceInputForSelection([database, newWal])).toEqual({ file: database, companionFiles: [newWal] });
  });

  it("shares one header probe when the database and its companion recommend the same analysis", async () => {
    const database = new File(["SQLite format 3\0"], "History");
    const wal = new File(["wal"], "History-wal");
    captureEvidence([database, wal], "upload");
    const slice = vi.spyOn(database, "slice");
    try {
      const routes = await Promise.all([resolveEvidenceAcquisition(database), resolveEvidenceAcquisition(wal)]);
      for (const route of routes) expect(route).toEqual({ target: "sqlite", fromContent: true, input: { file: database, companionFiles: [wal] } });
      await resolveEvidenceAcquisition(wal);
      expect(slice.mock.calls.filter(([start, end]) => start === 0 && end === 64 * 1024)).toHaveLength(1);
    } finally {
      slice.mockRestore();
    }
  });

  it("recommends the original file when a name-based SQLite group has a non-database primary file", async () => {
    const image = new File([Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)], "History");
    const sidecar = new File(["unrelated"], "History-wal");
    captureEvidence([image, sidecar], "drop");
    expect(await resolveEvidenceAcquisition(image)).toEqual({ target: "image", fromContent: true, input: { file: image } });
    expect(await resolveEvidenceAcquisition(sidecar)).toEqual({ target: "sqlite", fromContent: false, input: { file: sidecar } });
  });

  it("opens exactly one SQLite input group and defers mixed or ambiguous selections", async () => {
    const database = new File(["SQLite format 3\0"], "History");
    const wal = new File(["wal"], "History-wal");
    const shm = new File(["shm"], "History-shm");
    const duplicateWal = new File(["other"], "History-wal");
    const unrelated = new File(["notes"], "notes.txt");
    const selection = evidenceInputForSelection([shm, wal, database]);
    expect(selection).toEqual({ file: database, companionFiles: [wal, shm] });
    expect(await analyzerForEvidenceInput(selection!)).toMatchObject({ target: "sqlite" });
    expect(evidenceInputForSelection([database, wal, duplicateWal])).toBeNull();
    expect(evidenceInputForSelection([wal, shm])).toBeNull();
    expect(evidenceInputForSelection([database, wal, unrelated])).toBeNull();
    expect(evidenceInputForSelection([unrelated, unrelated])).toEqual({ file: unrelated });
  });

  it("captures a file and stamps it with the loading tool", () => {
    const file = new File(["hello"], "hello.bin", { type: "application/octet-stream" });
    captureEvidence([file], "upload", "binary");
    const snap = getEvidenceInboxSnapshot();
    expect(snap).toHaveLength(1);
    expect(snap[0].name).toBe("hello.bin");
    expect(snap[0].usedByTools).toEqual(["binary"]);
    expect(snap[0].source).toBe("upload");
  });

  it("merges the tool trail only for the same File object", () => {
    const file = new File(["x"], "a.bin", { type: "application/octet-stream" });
    captureEvidence([file], "upload", "binary");
    captureEvidence([file], "drop", "image");
    const snap = getEvidenceInboxSnapshot();
    expect(snap).toHaveLength(1);
    expect(snap[0].usedByTools).toEqual(["binary", "image"]);
  });

  it("keeps same-metadata acquisitions and their fingerprints correctly associated", async () => {
    const first = new File(["abc"], "sample.bin", { lastModified: 1000 });
    const second = new File(["xyz"], "sample.bin", { lastModified: 1000 });
    captureEvidence([first, first, second], "upload", "binary");
    expect(getEvidenceInboxSnapshot()).toHaveLength(2);
    await vi.waitFor(() => expect(getEvidenceInboxSnapshot().every((item) => !item.hashing)).toBe(true));
    const hashes = new Map(getEvidenceInboxSnapshot().map((item) => [item.file, item.sha256]));
    expect(hashes.get(first)).toBe(createHash("sha256").update("abc").digest("hex"));
    expect(hashes.get(second)).toBe(createHash("sha256").update("xyz").digest("hex"));
    const [newest, earlier] = getEvidenceInboxSnapshot();
    expect(newest.number).toBe(earlier.number + 1);
    expect(newest.batch).toBe(earlier.batch);
    expect(newest.batchSize).toBe(2);
    clearEvidenceInbox();
    captureEvidence([second], "paste");
    expect(getEvidenceInboxSnapshot()[0].number).toBeGreaterThan(newest.number);
  });

  it("filters by acquisition, source, batch, tool and digest with exact inventory fields", async () => {
    const a = new File(["note A"], "record.txt", { type: "text/plain", lastModified: 400 });
    const b = new File(["note B"], "record.txt", { type: "text/plain", lastModified: 400 });
    const c = new File(["unnamed"], "clipboard.txt");
    captureEvidence([a, b], "upload", "hash");
    captureEvidence([c], "paste");
    await vi.waitFor(() => expect(getEvidenceInboxSnapshot().every(item => !item.hashing)).toBe(true));
    const items = getEvidenceInboxSnapshot();
    const [clipboard, second, first] = items;
    const only = (filters: Partial<Parameters<typeof filterEvidenceInventory>[1]>) =>
      filterEvidenceInventory(items, { query: "", source: "all", tool: "all", batch: null, ...filters });
    expect(only({ query: `#${first.number}` })).toEqual([first]);
    expect(only({ query: "record", source: "upload", tool: "hash", batch: first.batch })).toEqual([second, first]);
    expect(only({ tool: "unused" })).toEqual([clipboard]);
    expect(only({ query: "SHA-256:" + second.sha256!.slice(15, 35).toUpperCase() })).toEqual([second]);
    const manifest = createEvidenceInventory([second], 12_000);
    expect(manifest).toMatchObject({
      version: 1, count: 1, exportedAt: "1970-01-01T00:00:12.000Z",
      files: [{
        acquisition: second.number, batch: second.batch, batchSize: 2,
        name: "record.txt", source: "upload", sha256: second.sha256, fingerprintStatus: "calculated",
        usedByTools: ["hash"],
      }],
    });
    expect(manifest.files[0]).not.toHaveProperty("file");
  });

  it("limits explicit SHA-256 searches to verified fingerprints", async () => {
    const digest = createHash("sha256").update("original").digest("hex");
    const query = `SHA-256:${digest}`;
    const original = new File(["original"], "record.txt");
    const other = new File(["different"], query);
    const repeated = new File(["original"], "other-name.txt");
    captureEvidence([original, other], "upload");
    captureEvidence([repeated], "drop");
    await vi.waitFor(() => expect(getEvidenceInboxSnapshot().every(item => !item.hashing)).toBe(true));
    const filter = { query, source: "all", tool: "all", batch: null } as const;
    expect(filterEvidenceInventory(getEvidenceInboxSnapshot(), filter).map(item => item.file)).toEqual([repeated, original]);
    expect(filterEvidenceInventory(getEvidenceInboxSnapshot(), { ...filter, query: digest }).map(item => item.file))
      .toEqual([repeated, other, original]);
  });

  it("does not apply fingerprints from an acquisition that was cleared", async () => {
    const first = new File(["abc"], "sample.bin", { lastModified: 1000 });
    const second = new File(["xyz"], "sample.bin", { lastModified: 1000 });
    captureEvidence([first], "upload", "binary");
    clearEvidenceInbox();
    captureEvidence([second], "drop", "disk");
    await vi.waitFor(() => {
      const items = getEvidenceInboxSnapshot();
      expect(items).toHaveLength(1);
      expect(items[0].file).toBe(second);
      expect(items[0].sha256).toBe(createHash("sha256").update("xyz").digest("hex"));
    });
  });

  it("orders items newest-acquired first", () => {
    const a = new File(["1"], "a.bin", { lastModified: 1000 });
    const b = new File(["2"], "b.bin", { lastModified: 2000 });
    captureEvidence([a], "upload", "binary");
    captureEvidence([b], "upload", "disk");
    const snap = getEvidenceInboxSnapshot();
    expect(snap.map((item) => item.name)).toEqual(["b.bin", "a.bin"]);
  });

  it("noteEvidenceUsed adds a tool without duplication", () => {
    const file = new File(["y"], "c.bin", { type: "application/octet-stream" });
    captureEvidence([file], "upload", "binary");
    const key = getEvidenceInboxSnapshot()[0].key;
    noteEvidenceUsed(key, "sqlite");
    noteEvidenceUsed(key, "sqlite");
    expect(getEvidenceInboxSnapshot()[0].usedByTools).toEqual(["binary", "sqlite"]);
  });

  it("clearEvidenceInbox empties the store and notifies subscribers", () => {
    const file = new File(["z"], "d.bin", { type: "application/octet-stream" });
    captureEvidence([file], "upload", "binary");
    let notified = false;
    const unsub = subscribeEvidenceInbox(() => {
      notified = true;
    });
    clearEvidenceInbox();
    unsub();
    expect(getEvidenceInboxSnapshot()).toHaveLength(0);
    expect(notified).toBe(true);
  });
});
