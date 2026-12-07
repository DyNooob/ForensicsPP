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

import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { retainDeploymentAssets, refreshDeploymentCacheIdentity, snapshotPublishedDeployment } from "../scripts/retain-deployment-assets.mjs";
import { buildAssetIdentity } from "../scripts/build-assets.mjs";

const roots: string[] = [];
afterEach(async () => { await Promise.all(roots.splice(0).map((path) => rm(path, { recursive: true, force: true }))); });
async function directory() { const root = await mkdtemp(join(tmpdir(), "fpp-deployment-")); roots.push(root); await mkdir(join(root, "assets")); return root; }
const reportName = "deployment-compatibility.json";
const report = async (root: string) => JSON.parse(await readFile(join(root, reportName), "utf8"));

describe("deployment compatibility for cached HTML", () => {
  it("retains an old entry, lazy chunk and styles without replacing the current shell or bridge", async () => {
    const current = await directory(), previous = await directory();
    await writeFile(join(current, "index.html"), "new CDN shell");
    await writeFile(join(previous, "index.html"), "old self-origin shell");
    await writeFile(join(previous, "sw.js"), "obsolete worker");
    await writeFile(join(previous, "assets/index-oldentry.js"), 'import("./Tool-oldchunk.js")');
    await writeFile(join(previous, "assets/Tool-oldchunk.js"), "export const result = 42;");
    await writeFile(join(previous, "assets/index-oldstyle.css"), "body{color:black}");
    await writeFile(join(previous, "assets/hash.worker-12345678.js"), "old implementation");
    await writeFile(join(current, "assets/hash.worker-12345678.js"), "current CDN bridge");
    const retained = await retainDeploymentAssets(current, [previous]);
    expect(retained).toHaveLength(3);
    expect(await readFile(join(current, "index.html"), "utf8")).toBe("new CDN shell");
    expect(await readFile(join(current, "assets/Tool-oldchunk.js"), "utf8")).toContain("42");
    expect(await readFile(join(current, "assets/hash.worker-12345678.js"), "utf8")).toBe("current CDN bridge");
    expect(await retainDeploymentAssets(current, [previous])).toEqual([]);
  });
  it("ignores links, non-hashed files and missing historical asset directories", async () => {
    const current = await directory(), previous = await directory();
    await writeFile(join(previous, "assets/evidence.txt"), "must not copy");
    await writeFile(join(previous, "assets/config.js"), "must not copy");
    await symlink(join(previous, "assets/config.js"), join(previous, "assets/link-12345678.js"));
    expect(await retainDeploymentAssets(current, [previous, join(previous, "missing")])).toEqual([]);
  });
  it("expires inherited files across successive deployments with one available artifact", async () => {
    const generations: string[] = [];
    for (let index = 1; index <= 6; index++) {
      const current = await directory();
      const name = (generation: number) => `Tool-${String(generation).padStart(8, "0")}.js`;
      await writeFile(join(current, "assets", name(index)), `export const generation = ${index}`);
      if (index === 1) await retainDeploymentAssets(current, []);
      else await retainDeploymentAssets(current, generations.slice(-1));
      generations.push(current);
      const expected = Array.from({ length: Math.min(index, 3) }, (_, offset) => name(index - offset));
      expect((await report(current)).retainedGenerations).toEqual(expected.slice(1).map(file => [`assets/${file}`]));
      expect((await readdir(join(current, "assets"))).sort()).toEqual(expected.sort());
    }
    const latest = generations.at(-1)!;
    expect(await retainDeploymentAssets(latest, generations.slice(-3, -1).reverse())).toEqual([]);
    await retainDeploymentAssets(latest, []);
    expect(await readdir(join(latest, "assets"))).toEqual(["Tool-00000006.js"]);
  });
  it("prefers both available native snapshots to inherited assets from legacy reports", async () => {
    const current = await directory(), latest = await directory(), older = await directory();
    await writeFile(join(current, "assets/current-12345678.js"), "current");
    await writeFile(join(latest, "assets/latest1-12345678.js"), "previous");
    await writeFile(join(latest, "assets/expired-12345678.js"), "expired");
    await writeFile(join(latest, reportName), JSON.stringify({ retainedAssets: ["assets/expired-12345678.js"] }));
    await writeFile(join(older, "assets/oldtool-12345678.js"), "second previous");
    await retainDeploymentAssets(current, [latest, older]);
    expect((await readdir(join(current, "assets"))).sort()).toEqual(["current-12345678.js", "latest1-12345678.js", "oldtool-12345678.js"]);
    expect((await report(current)).activeAssets).toEqual(["assets/current-12345678.js"]);
  });
  it("keeps complete generations under the size limit and leaves the output intact on failure", async () => {
    const current = await directory(), latest = await directory(), older = await directory();
    await writeFile(join(current, "index.html"), "current shell");
    await writeFile(join(current, "assets/index-12345678.js"), "current entry");
    await writeFile(join(latest, "assets/entry-22222222.js"), "a".repeat(130));
    await writeFile(join(latest, "assets/lazy-22222222.js"), "b".repeat(130));
    await writeFile(join(older, "assets/entry-11111111.js"), "a".repeat(780));
    await writeFile(join(older, "assets/lazy-11111111.js"), "b".repeat(10));
    await retainDeploymentAssets(current, [latest, older], { maxBytes: 840 });
    expect((await readdir(join(current, "assets"))).sort()).toEqual(["entry-22222222.js", "index-12345678.js", "lazy-22222222.js"]);
    const before = await report(current);
    await expect(retainDeploymentAssets(current, [older, latest], { maxBytes: 840 })).rejects.toThrow("Cannot retain the most recent deployment");
    expect(await report(current)).toEqual(before);
    expect(await readFile(join(current, "assets/lazy-22222222.js"), "utf8")).toBe("b".repeat(130));
  });

  it("does not replace a destination link with a compatibility asset", async () => {
    const current = await directory(), previous = await directory();
    const name = "duplicate-12345678.js";
    const external = join(current, "local.txt");
    await writeFile(external, "keep these contents");
    await symlink(external, join(current, "assets", name));
    await writeFile(join(previous, "assets", name), "archive content");
    await expect(retainDeploymentAssets(current, [previous])).rejects.toMatchObject({ code: "EEXIST" });
    expect(await readFile(external, "utf8")).toBe("keep these contents");
    expect((await readdir(current)).sort()).toEqual(["assets", "local.txt"]);
  });
  it("recovers the live dependency graph and inherited assets when build artifacts expire", async () => {
    const downloaded = await directory();
    const responses = new Map([
      ["/index.html", '<script src="/assets/index-oldentry.js"></script><link href="/assets/index-oldstyle.css">'],
      ["/assets/index-oldentry.js", 'import("./Tool-oldchunk.js"); import("https://other.example/assets/app-12345678.js")'],
      ["/assets/Tool-oldchunk.js", 'new URL("/assets/runtime-12345678.wasm", import.meta.url);'],
      ["/assets/index-oldstyle.css", 'body{background:url(./image-12345678.png)}'],
      ["/assets/runtime-12345678.wasm", "wasm"],
      ["/assets/image-12345678.png", "png"],
      ["/assets/legacy-12345678.js", "legacy"],
      ["/deployment-compatibility.json", JSON.stringify({ retainedAssets: ["assets/legacy-12345678.js", "assets/../../evidence.txt"] })],
    ]);
    const seen: string[] = [];
    const assets = await snapshotPublishedDeployment("https://site.example/", downloaded, async (url: URL) => {
      expect(url.origin).toBe("https://site.example");
      seen.push(url.pathname);
      const data = responses.get(url.pathname);
      return data === undefined ? new Response(null, { status: 404 }) : new Response(data);
    });
    expect(assets).toHaveLength(6);
    expect(seen).not.toContain("/evidence.txt");
    expect(await readFile(join(downloaded, "assets", "legacy-12345678.js"), "utf8")).toBe("legacy");
    expect(await readFile(join(downloaded, "assets", "runtime-12345678.wasm"), "utf8")).toBe("wasm");
  });
  it("rejects an HTML fallback response for a published runtime asset", async () => {
    const downloaded = await directory();
    await expect(snapshotPublishedDeployment("https://site.example/", downloaded, async (url: URL) => {
      if (url.pathname === "/index.html") return new Response('<script src="/assets/index-oldentry.js"></script>');
      if (url.pathname === "/deployment-compatibility.json") return new Response(null, { status: 404 });
      return new Response("<html>Missing resource</html>", { headers: { "content-type": "text/html" } });
    })).rejects.toThrow("Published asset index-oldentry.js is unavailable");
  });
  it("downloads only eligible versioned sets when GitHub artifacts have expired", async () => {
    const downloaded = await directory();
    const active = ["assets/current-12345678.js", "assets/hash.worker-12345678.js"];
    const previous = ["assets/Tool-22222222.js"];
    const older = ["assets/Tool-11111111.js"];
    const seen: string[] = [];
    const snapshot = (root: string, currentAssets?: string[]) => snapshotPublishedDeployment("https://site.example/", root, async (url: URL) => {
      seen.push(url.pathname);
      if (url.pathname === "/index.html") return new Response('<script src="https://cdn.example/assets/index-12345678.js"></script>');
      if (url.pathname === `/${reportName}`) return Response.json({ schemaVersion: 2, activeAssets: active, retainedGenerations: [previous, older], retainedAssets: [...previous, ...older] });
      return new Response("// source");
    }, { currentAssets });
    expect(await snapshot(downloaded)).toEqual([...active, ...previous].sort());
    expect(seen).not.toContain(`/${older[0]}`);
    expect((await report(downloaded)).retainedGenerations).toEqual([previous]);

    const repeated = await directory();
    expect(await snapshot(repeated, active.map(path => path.slice(7)))).toEqual([...active, ...previous, ...older].sort());
    expect((await report(repeated)).retainedGenerations).toEqual([previous, older]);
  });
  it("rotates the cache fingerprint after adding compatibility assets while preserving current bootstrap URLs", async () => {
    const current = await directory(), previous = await directory();
    await writeFile(join(current, "index.html"), '<script src="https://cdn.example/releases/new/assets/index-12345678.js"></script>');
    await writeFile(join(current, "sw.js"), 'const CACHE_VERSION = "before";\nconst BUILD_ASSETS = [];');
    const before = await buildAssetIdentity(current);
    await writeFile(join(previous, "assets/index-oldentry.js"), "old entry");
    await retainDeploymentAssets(current, [previous]);
    await refreshDeploymentCacheIdentity(current);
    const after = await buildAssetIdentity(current);
    expect(after.fingerprint).not.toBe(before.fingerprint);
    expect(await readFile(join(current, "sw.js"), "utf8")).toContain(after.fingerprint);
    expect(await readFile(join(current, "sw.js"), "utf8")).toContain(JSON.stringify(after.bootstrap));
  });
  it("rotates the fingerprint when cache policy changes without introducing a self-reference", async () => {
    const current = await directory();
    await writeFile(join(current, "index.html"), '<script src="/assets/index-12345678.js"></script>');
    const path = join(current, "sw.js");
    await writeFile(path, 'const CACHE_VERSION = "before";\nconst BUILD_ASSETS = [];\n// prior policy');
    const before = await buildAssetIdentity(current);
    await refreshDeploymentCacheIdentity(current);
    expect(await buildAssetIdentity(current)).toEqual(before);
    await writeFile(path, (await readFile(path, "utf8")).replace("prior policy", "updated policy"));
    const after = await buildAssetIdentity(current);
    expect(after.fingerprint).not.toBe(before.fingerprint);
    await refreshDeploymentCacheIdentity(current);
    expect(await buildAssetIdentity(current)).toEqual(after);
  });
});
