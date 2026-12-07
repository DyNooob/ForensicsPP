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
import { clearCopyFeedback, copyText, getCopyFeedback, subscribeCopyFeedback } from "../src/utils/clipboard";

describe("clipboard fallback", () => {
  afterEach(() => {
    clearCopyFeedback();
    vi.unstubAllGlobals();
  });

  it("uses the browser clipboard when available", async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });

    await expect(copyText("evidence")).resolves.toBe(true);
    expect(writeText).toHaveBeenCalledWith("evidence");
  });

  it("uses a legacy textarea when the browser clipboard is unavailable", async () => {
    const textarea = {
      value: "",
      style: {} as Record<string, string>,
      setAttribute: vi.fn(),
      focus: vi.fn(),
      select: vi.fn(),
      remove: vi.fn()
    };
    const documentMock = {
      createElement: vi.fn(() => textarea),
      body: { appendChild: vi.fn() },
      execCommand: vi.fn(() => true)
    };
    vi.stubGlobal("navigator", {});
    vi.stubGlobal("document", documentMock);

    await expect(copyText("static release")).resolves.toBe(true);
    expect(textarea.value).toBe("static release");
    expect(documentMock.execCommand).toHaveBeenCalledWith("copy");
    expect(textarea.remove).toHaveBeenCalled();
  });

  it("ignores a denied write that settles after a newer copy", async () => {
    let denyEarlierWrite: (reason: Error) => void = () => {};
    const earlier = new Promise<void>((_, reject) => { denyEarlierWrite = reject; });
    const writeText = vi.fn((text: string) => text === "older" ? earlier : Promise.resolve());
    const execCommand = vi.fn(() => false);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    vi.stubGlobal("document", { body: {}, execCommand });
    const listener = vi.fn();
    const unsubscribe = subscribeCopyFeedback(listener);

    try {
      const pending = copyText("older");
      await expect(copyText("newer")).resolves.toBe(true);
      const newerFeedback = getCopyFeedback();
      expect(newerFeedback?.kind).toBe("success");
      denyEarlierWrite(new Error("Clipboard access denied"));
      await expect(pending).resolves.toBe(false);
      expect(execCommand).not.toHaveBeenCalled();
      expect(getCopyFeedback()).toBe(newerFeedback);
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      unsubscribe();
    }
  });
});
