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
import { clearToolHandoff, dispatchToolHandoff, pendingToolHandoffCount, subscribeToolHandoff, takeToolHandoff } from "../src/core/toolHandoff";

afterEach(() => {
  for (const id of ["sqlite", "archive", "image", "android", "documentforensics", "binary"] as const) clearToolHandoff(id);
  vi.useRealTimers();
});

describe("inter-tool artifact handoff", () => {
  it("notifies the target and consumes an in-memory carved File exactly once", () => {
    const listener = vi.fn();
    const unsubscribe = subscribeToolHandoff("sqlite", listener);
    const file = new File([Uint8Array.from([1, 2, 3])], "carved.sqlite", { type: "application/vnd.sqlite3" });
    dispatchToolHandoff({ sourceTool: "binary", targetTool: "sqlite", label: "SQLite @ 0x100", file });
    expect(listener).toHaveBeenCalledTimes(1);
    expect(takeToolHandoff("sqlite")?.file).toBe(file);
    expect(takeToolHandoff("sqlite")).toBeNull();
    unsubscribe();
  });

  it("queues multiple carved artifacts for the same target instead of overwriting them", () => {
    const first = new File([Uint8Array.from([1])], "first.sqlite");
    const second = new File([Uint8Array.from([2])], "second.sqlite");
    dispatchToolHandoff({ sourceTool: "firmware", targetTool: "sqlite", label: "first", file: first });
    dispatchToolHandoff({ sourceTool: "firmware", targetTool: "sqlite", label: "second", file: second });
    expect(pendingToolHandoffCount("sqlite")).toBe(2);
    expect(takeToolHandoff("sqlite")?.file.name).toBe("first.sqlite");
    expect(takeToolHandoff("sqlite")?.file.name).toBe("second.sqlite");
  });

  it("releases expired handoffs even when the target has never been opened", () => {
    vi.useFakeTimers();
    const file = new File(["queue fixture"], "source.bin");
    dispatchToolHandoff({ sourceTool: "home", targetTool: "binary", label: file.name, file });
    vi.advanceTimersByTime(60_000);
    dispatchToolHandoff({ sourceTool: "home", targetTool: "binary", label: file.name, file });
    expect(vi.getTimerCount()).toBe(1);
    vi.advanceTimersByTime(4 * 60_000 + 1);
    expect(vi.getTimerCount()).toBe(1);
    expect(pendingToolHandoffCount("binary")).toBe(1);
    vi.advanceTimersByTime(60_000);
    expect(vi.getTimerCount()).toBe(0);
    expect(takeToolHandoff("binary")).toBeNull();
  });

  it("keeps new subscribers when an old unsubscribe function is used twice", () => {
    const unsubscribeOld = subscribeToolHandoff("binary", vi.fn());
    unsubscribeOld();
    const onHandoff = vi.fn();
    const unsubscribeNew = subscribeToolHandoff("binary", onHandoff);
    try {
      unsubscribeOld();
      const file = new File(["queue fixture"], "source.bin");
      dispatchToolHandoff({ sourceTool: "home", targetTool: "binary", label: file.name, file });
      expect(onHandoff).toHaveBeenCalledOnce();
    } finally {
      unsubscribeNew();
    }
  });
});
