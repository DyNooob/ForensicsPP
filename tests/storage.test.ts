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
import { clearToolSessions, getToolSessionClearRevision, getToolSessionGeneration, markToolSessionCleared, readToolSessionResult, writeToolSession } from "../src/utils/toolSessions";
import { isForensicsDataCache, isStoredValueCompatible, parseStoredState, shouldUseIndexedState } from "../src/utils/storage";

describe("browser state persistence", () => {
  it("keeps small values in localStorage and routes large values to IndexedDB", () => {
    expect(shouldUseIndexedState("x".repeat(128 * 1024))).toBe(false);
    expect(shouldUseIndexedState("x".repeat(128 * 1024 + 1))).toBe(true);
  });

  it("treats malformed local values as absent so IndexedDB can be used as a fallback", () => {
    expect(parseStoredState<{ value: string }>("not-json")).toEqual({ found: false });
    expect(parseStoredState<{ value: string }>(JSON.stringify({ value: "restored" }))).toEqual({
      found: true,
      value: { value: "restored" }
    });
  });

  it("rejects valid JSON with an obsolete or unexpected shape", () => {
    const isString = (value: unknown): value is string => typeof value === "string";
    expect(parseStoredState<string>(JSON.stringify({ value: "old" }), isString)).toEqual({ found: false });
    expect(parseStoredState<string>(JSON.stringify("current"), isString)).toEqual({ found: true, value: "current" });
  });

  it("infers a safe primitive or collection shape when no validator is supplied", () => {
    expect(isStoredValueCompatible("10", 10)).toBe(false);
    expect(isStoredValueCompatible(10, 10)).toBe(true);
    expect(isStoredValueCompatible({}, [])).toBe(false);
    expect(isStoredValueCompatible([], [])).toBe(true);
    expect(isStoredValueCompatible({ value: "ready" }, { value: "" })).toBe(true);
  });

  it("identifies data-pack caches without matching the app-shell cache", () => {
    expect(isForensicsDataCache("forensicspp-data-lookup-v1")).toBe(true);
    expect(isForensicsDataCache("forensicspp-lookup-data-v1")).toBe(true);
    expect(isForensicsDataCache("forensicspp-v1.0.0")).toBe(false);
  });

  it("does not permanently disable IndexedDB writes after clearing without IndexedDB", async () => {
    const originalDescriptor = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
    Object.defineProperty(globalThis, "indexedDB", { configurable: true, value: undefined });
    await clearToolSessions();

    const open = vi.fn();
    Object.defineProperty(globalThis, "indexedDB", { configurable: true, value: { open } });
    await expect(writeToolSession("storage-test", { value: "after-clear" })).rejects.toThrow();
    expect(open).toHaveBeenCalledTimes(1);

    if (originalDescriptor) Object.defineProperty(globalThis, "indexedDB", originalDescriptor);
    else delete (globalThis as { indexedDB?: unknown }).indexedDB;
  });

  it("closes the database if a request throws before its transaction can commit", async () => {
    const error = new DOMException("Cannot clone value", "DataCloneError");
    const database = {
      close: vi.fn(),
      transaction: () => ({ objectStore: () => ({ put: () => { throw error; } }) }),
    };
    const request = { result: database, onsuccess: () => undefined as void };
    vi.stubGlobal("indexedDB", { open: () => { queueMicrotask(() => request.onsuccess()); return request; } });
    try {
      await expect(writeToolSession("storage-test", () => undefined)).rejects.toBe(error);
      expect(database.close).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("closes an IndexedDB connection if a blocked open succeeds after the caller was told it failed", async () => {
    const close = vi.fn();
    const request = { result: { close }, onblocked: () => undefined as void, onsuccess: () => undefined as void };
    vi.stubGlobal("indexedDB", { open: () => { queueMicrotask(() => request.onblocked()); return request; } });
    try {
      expect((await readToolSessionResult("storage-test")).error?.message).toMatch(/blocked/);
      request.onsuccess();
      expect(close).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("discards a queued snapshot from before a workspace clear", async () => {
    const generation = getToolSessionGeneration();
    vi.stubGlobal("indexedDB", undefined);
    try {
      const queued = writeToolSession("storage-test", "stale", generation);
      await clearToolSessions();
      await expect(queued).resolves.toBe(false);
      await expect(writeToolSession("storage-test", "delayed", generation)).resolves.toBe(false);
      expect(getToolSessionGeneration()).not.toBe(generation);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("skips queued and delayed snapshots from before that workspace was cleared", async () => {
    const values = new Map<string, string>();
    const open = vi.fn();
    vi.stubGlobal("window", { localStorage: {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
    } });
    vi.stubGlobal("indexedDB", { open });
    try {
      const previous = getToolSessionClearRevision("storage-test");
      const generation = getToolSessionGeneration();
      const queued = writeToolSession("storage-test", "queued", generation, previous);
      const revision = markToolSessionCleared("storage-test");
      expect(revision).not.toBeNull();
      expect(getToolSessionClearRevision("storage-test")).toBe(revision);
      await expect(queued).resolves.toBe(false);
      await expect(writeToolSession("storage-test", "delayed", generation, previous)).resolves.toBe(false);
      expect(open).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
