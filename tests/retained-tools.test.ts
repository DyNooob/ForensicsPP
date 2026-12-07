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
import { resolveRetainedTools } from "../src/core/runtime/retainedTools";
import { parseWorkspaceSession } from "../src/app/useWorkspaceSession";
import { describeBackgroundWorkspaces, summarizeWorkspaceTasks, type WorkspaceActivity } from "../src/core/runtime/workspaceActivity";
import { copy } from "../src/i18n";

it("keeps concurrent background work cancellable and surfaces a failure after another task succeeds", () => {
  const stopped: string[] = [];
  const first = Symbol();
  const second = Symbol();
  const tasks = new Map<symbol, WorkspaceActivity>([
    [first, { state: "running", cancel: () => stopped.push("first") }],
    [second, { state: "running", cancel: () => stopped.push("second") }],
  ]);
  const running = summarizeWorkspaceTasks(tasks);
  expect(running).toMatchObject({ state: "running", count: 2 });
  if (running?.state === "running") running.cancel();
  expect(stopped).toEqual(["first", "second"]);
  tasks.set(first, { state: "failed" });
  tasks.set(second, { state: "ready" });
  expect(summarizeWorkspaceTasks(tasks)).toEqual({ state: "failed" });
});

it("shows the most recent completed event when a background task is stopped", () => {
  const source = Symbol();
  const scan = Symbol();
  const tasks = new Map<symbol, WorkspaceActivity>([
    [source, { state: "ready" }],
    [scan, { state: "cancelled" }],
  ]);
  expect(summarizeWorkspaceTasks(tasks)).toEqual({ state: "cancelled" });
  tasks.delete(source);
  tasks.set(source, { state: "ready" });
  expect(summarizeWorkspaceTasks(tasks)).toEqual({ state: "ready" });
});

it("describes each background workspace state and counts workspaces once", () => {
  expect(describeBackgroundWorkspaces([
    { state: "running", count: 2, cancel: () => {} },
    { state: "ready" },
    { state: "failed" },
    { state: "cancelled" },
  ], copy.en)).toEqual({
    count: 4,
    state: "failed",
    description: "Background workspaces (1 failed · 1 running · 1 ready to review · 1 stopped)",
  });
  expect(describeBackgroundWorkspaces([], copy.zh)).toBeNull();
});

it("restores only valid open tabs and their scroll positions from the browser session", () => {
  expect(parseWorkspaceSession({
    order: ["json", "png", "image", "home", "invalid", "regex"],
    recent: ["regex", "hash", "json", "regex"],
    positions: { home: 120, json: 484.5, image: "old", regex: -10, hash: 39 },
  })).toEqual({
    tabs: { order: ["json", "image", "regex"], recent: ["image", "regex", "json"] },
    positions: { home: 120, json: 484.5 },
  });
});

describe("resolveRetainedTools (beta.6 P1 heavy-tool governance)", () => {
  it("always keeps the active tool mounted", () => {
    const result = resolveRetainedTools("binary", ["binary", "image", "json"], 8);
    expect(result).toEqual(["image", "json", "binary"]);
  });

  it("preserves analysis results on switch while the workspace fits the cache", () => {
    const mounted = ["firmware", "disk", "binary", "image"];
    const result = resolveRetainedTools("binary", mounted, 8);
    expect(result).toEqual(["firmware", "disk", "image", "binary"]);
  });

  it("opens a heavy workspace even when the cache is already full", () => {
    expect(resolveRetainedTools("firmware", ["json", "image"], 1)).toEqual(["firmware"]);
  });

  it("retains suspendable/retain tools even when inactive", () => {
    const mounted = ["sqlite", "pcap", "binary", "image"];
    const result = resolveRetainedTools("binary", mounted, 8);
    expect(result).toEqual(expect.arrayContaining(["sqlite", "pcap", "binary", "image"]));
  });

  it("drops the oldest non-active tools when over maxMounted", () => {
    const mounted = [
      "binary",
      "image",
      "json",
      "sqlite",
      "pcap",
      "windows",
      "evtx",
      "registry",
      "plist",
      "browserartifacts"
    ];
    const result = resolveRetainedTools("binary", mounted, 8);
    expect(result).toHaveLength(8);
    expect(result).toContain("binary");
    expect(result).toContain("browserartifacts");
    // oldest non-active tools (image, json) must be dropped first
    expect(result).not.toContain("image");
    expect(result).not.toContain("json");
  });

  it("keeps a running scan and an unread result under workspace pressure", () => {
    const mounted = [
      "firmware",
      "disk",
      "memory",
      "bulk",
      "binary",
      "image",
      "json",
      "sqlite",
      "pcap",
      "windows"
    ];
    const result = resolveRetainedTools("binary", mounted, 8, ["firmware", "memory"]);
    expect(result).toContain("firmware");
    expect(result).not.toContain("disk");
    expect(result).toContain("memory");
    expect(result).not.toContain("bulk");
    expect(result).toContain("binary");
    expect(result).toContain("image");
    expect(result).toContain("sqlite");
    expect(result).toContain("pcap");
  });

  it("evicts an older clean workspace when Home and an edited database fill the cache", () => {
    const mounted: Parameters<typeof resolveRetainedTools>[1] = ["home", "sqlite", "json", "codec"];
    const retained = resolveRetainedTools("hash", mounted, 4, ["sqlite"]);
    expect(retained).toEqual(["home", "sqlite", "codec", "hash"]);
    expect(resolveRetainedTools("regex", retained, 4)).toEqual(["home", "codec", "hash", "regex"]);
  });

  it("exceeds the limit when all workspaces need protection, including a modified heavy tool", () => {
    expect(resolveRetainedTools("hash", ["firmware", "sqlite", "json"], 1, ["firmware", "sqlite"]))
      .toEqual(["firmware", "sqlite", "hash"]);
  });

  it("handles a missing route without adding or reopening a workspace", () => {
    expect(resolveRetainedTools(null, [], 8)).toEqual([]);
    expect(resolveRetainedTools(null, ["sqlite", "firmware", "json"], 8, ["sqlite"]))
      .toEqual(["sqlite", "firmware", "json"]);
  });
});
