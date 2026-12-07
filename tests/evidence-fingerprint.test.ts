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

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { captureEvidence, clearEvidenceInbox, getEvidenceInboxSnapshot } from "../src/core/evidence/inbox";
import { fingerprintEvidenceFile } from "../src/features/reporter/evidence";
import { hashSelectedFile } from "../src/utils/hash";

vi.mock("../src/utils/hash", () => ({ hashSelectedFile: vi.fn() }));

type HashJob = { file: Blob; signal?: AbortSignal; finish: (sha256: string) => void };
const jobs: HashJob[] = [];

beforeEach(() => {
  jobs.length = 0;
  vi.mocked(hashSelectedFile).mockImplementation((file, _algorithms, options) => new Promise((resolve, reject) => {
    const signal = options?.signal;
    const abort = () => reject(signal?.reason);
    signal?.addEventListener("abort", abort, { once: true });
    jobs.push({ file, signal, finish: (sha256) => {
      signal?.removeEventListener("abort", abort);
      resolve({ sha256 });
    } });
  }));
});
afterEach(clearEvidenceInbox);

describe("evidence fingerprints", () => {
  it("shares an in-flight hash and its verified digest for the same File", async () => {
    const file = new File(["original"], "sample.txt");
    const first = fingerprintEvidenceFile(file);
    const second = fingerprintEvidenceFile(file);
    expect(jobs.map((job) => job.file)).toEqual([file]);
    jobs[0].finish("verified-sha");
    expect(await first).toMatchObject({ sha256: "verified-sha" });
    expect(await second).toEqual(await first);
    expect(await fingerprintEvidenceFile(file)).toEqual(await first);
    expect(jobs).toHaveLength(1);
  });

  it("cancels a single caller without stopping another consumer of the same file", async () => {
    const file = new File(["retained"], "sample.txt");
    const controller = new AbortController();
    const cancelled = fingerprintEvidenceFile(file, { signal: controller.signal });
    const remaining = fingerprintEvidenceFile(file);
    controller.abort();
    await expect(cancelled).rejects.toMatchObject({ name: "AbortError" });
    expect(jobs[0].signal?.aborted).toBe(false);
    jobs[0].finish("kept");
    await expect(remaining).resolves.toMatchObject({ sha256: "kept" });
    expect(jobs).toHaveLength(1);
  });

  it("stops a hash with no consumers and starts a fresh attempt on retry", async () => {
    const file = new File(["retry"], "sample.txt");
    const controller = new AbortController();
    const cancelled = fingerprintEvidenceFile(file, { signal: controller.signal });
    controller.abort();
    await expect(cancelled).rejects.toMatchObject({ name: "AbortError" });
    expect(jobs[0].signal?.aborted).toBe(true);
    const retry = fingerprintEvidenceFile(file);
    expect(jobs).toHaveLength(2);
    jobs[1].finish("retry-digest");
    await expect(retry).resolves.toMatchObject({ sha256: "retry-digest" });
  });

  it("limits concurrent inbox work across acquisitions and discards queued files on clear", async () => {
    const files = Array.from({ length: 4 }, (_, index) => new File([String(index)], `item-${index}.txt`));
    for (const file of files) captureEvidence([file], "upload", "home");
    expect(jobs.map((job) => job.file)).toEqual(files.slice(0, 2));

    const reported = fingerprintEvidenceFile(files[1]);
    jobs[0].finish("first");
    await vi.waitFor(() => expect(jobs[2]?.file).toBe(files[2]));
    clearEvidenceInbox();

    expect(getEvidenceInboxSnapshot()).toEqual([]);
    expect(jobs[1].signal?.aborted).toBe(false);
    jobs[1].finish("shared-with-report");
    await expect(reported).resolves.toMatchObject({ sha256: "shared-with-report" });
    await vi.waitFor(() => expect(jobs[2].signal?.aborted).toBe(true));
    expect(jobs).toHaveLength(3);

    captureEvidence([files[3]], "drop", "home");
    await vi.waitFor(() => expect(jobs[3]?.file).toBe(files[3]));
    jobs[3].finish("new-item");
    await vi.waitFor(() => expect(getEvidenceInboxSnapshot()[0]?.sha256).toBe("new-item"));
  });
});
