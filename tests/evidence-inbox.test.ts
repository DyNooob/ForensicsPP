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
  analyzerForCapturedFile,
  captureEvidence,
  clearEvidenceInbox,
  getEvidenceInboxSnapshot,
  handoffCapturedEvidence,
  noteEvidenceUsed,
  subscribeEvidenceInbox
} from "../src/core/evidence/inbox";
import { takeToolHandoff } from "../src/core/toolHandoff";

beforeEach(() => clearEvidenceInbox());

describe("evidence inbox store", () => {
  it("reopens a SQLite set from a companion while excluding separately acquired files", async () => {
    const database = new File(["SQLite format 3\0"], "History");
    const wal = new File(["wal"], "History-wal");
    const other = new File(["shm"], "History-shm");
    captureEvidence([wal, database], "upload", "home");
    captureEvidence([other], "paste", "home");
    expect(await analyzerForCapturedFile(database)).toMatchObject({ target: "sqlite" });
    handoffCapturedEvidence(wal, "evidence-inbox", "sqlite");
    expect(takeToolHandoff("sqlite")).toMatchObject({ file: database, companionFiles: [wal] });
    expect(getEvidenceInboxSnapshot().find((item) => item.file === other)?.usedByTools).toEqual(["home"]);
    expect(getEvidenceInboxSnapshot().find((item) => item.file === wal)?.usedByTools).toEqual(["home", "sqlite"]);

    clearEvidenceInbox();
    captureEvidence([wal], "upload", "home");
    handoffCapturedEvidence(wal, "evidence-inbox", "sqlite");
    const next = takeToolHandoff("sqlite");
    expect(next?.file).toBe(wal);
    expect(next?.companionFiles).toBeUndefined();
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
