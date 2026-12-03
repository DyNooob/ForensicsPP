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

import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile, access } from "node:fs/promises";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";

const assetFilename = /^[\w.-]+-[\w-]{8}\.(?:js|css|wasm|woff2?|ttf|png|svg)$/;
const assetReferences = /(?:["'`(]|\s)(?:\/?assets\/|\.\/)([\w.-]+-[\w-]{8}\.(?:js|css|wasm|woff2?|ttf|png|svg))(?=["'`)?#\s])/g;

/** Snapshot the live same-origin dependencies when the previous Pages artifact has expired. */
export async function snapshotPublishedDeployment(siteUrl, destination, fetchResource = fetch) {
  const site = new URL(siteUrl);
  if (site.protocol !== "https:" || site.username || site.password) throw new Error("The published site must use HTTPS");
  const get = async (path) => fetchResource(new URL(path, site), {
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.timeout(30_000),
  });
  const [shell, compatibility] = await Promise.all([get("/index.html"), get("/deployment-compatibility.json")]);
  if (!shell.ok) throw new Error(`Could not read the published entry (HTTP ${shell.status})`);
  const pending = new Set(Array.from((await shell.text()).matchAll(assetReferences), match => match[1]));
  if (compatibility.ok) {
    const report = await compatibility.json();
    if (!Array.isArray(report.retainedAssets)) throw new Error("Invalid published compatibility manifest");
    for (const path of report.retainedAssets) {
      if (typeof path !== "string" || !path.startsWith("assets/") || !assetFilename.test(path.slice(7))) continue;
      pending.add(path.slice(7));
    }
  } else if (compatibility.status !== 404) {
    throw new Error(`Could not read the published compatibility manifest (HTTP ${compatibility.status})`);
  }
  if (!pending.size) throw new Error("Published entry and compatibility manifest name no same-origin assets");

  const target = join(destination, "assets");
  await mkdir(target, { recursive: true });
  const downloaded = new Set();
  while (pending.size) {
    if (downloaded.size + pending.size > 1_024) throw new Error("Too many published assets to retain");
    const batch = Array.from(pending).slice(0, 8);
    for (const name of batch) {
      pending.delete(name);
      downloaded.add(name);
    }
    const results = await Promise.all(batch.map(async (name) => {
      const response = await get(`/assets/${name}`);
      const contentType = response.headers.get("content-type") ?? "";
      if (!response.ok || contentType.includes("text/html")) {
        throw new Error(`Published asset ${name} is unavailable (HTTP ${response.status}, ${contentType})`);
      }
      const bytes = Buffer.from(await response.arrayBuffer());
      await writeFile(join(target, name), bytes);
      return /\.(?:js|css)$/.test(name)
        ? Array.from(bytes.toString("utf8").matchAll(assetReferences), match => match[1])
        : [];
    }));
    for (const name of results.flat()) {
      if (!downloaded.has(name)) pending.add(name);
    }
  }
  return [...downloaded].map(name => `assets/${name}`);
}

/** Preserve immutable URLs used by cached HTML and already-open workspaces. */
export async function retainDeploymentAssets(destination, previousRoots) {
  const target = join(destination, "assets");
  await mkdir(target, { recursive: true });
  const retained = [];
  for (const root of previousRoots) {
    const source = join(root, "assets");
    const entries = await readdir(source, { withFileTypes: true }).catch((error) => {
      if (error.code === "ENOENT") return [];
      throw error;
    });
    for (const entry of entries) {
      // Only regular, content-addressed runtime assets. Never copy an old shell,
      // SW, directory, link, deployment setting, or unrelated evidence file.
      if (!entry.isFile() || !assetFilename.test(entry.name)) continue;
      const output = join(target, entry.name);
      try { await access(output); continue; }
      catch (error) { if (error.code !== "ENOENT") throw error; }
      await copyFile(join(source, entry.name), output);
      retained.push(`assets/${entry.name}`);
    }
  }
  return retained;
}

export async function refreshDeploymentCacheIdentity(root, projectRoot = process.cwd()) {
  const { buildAssetIdentity } = await import(pathToFileURL(resolve(projectRoot, "scripts/build-assets.mjs")).href);
  const { fingerprint, bootstrap } = await buildAssetIdentity(root);
  const { version } = JSON.parse(await readFile(join(projectRoot, "package.json"), "utf8"));
  const path = join(root, "sw.js");
  const source = await readFile(path, "utf8");
  if (!/const CACHE_VERSION = "[^"]+";/.test(source)) throw new Error("Missing service-worker cache identity");
  await writeFile(path, source.replace(/const CACHE_VERSION = "[^"]+";/, `const CACHE_VERSION = "forensicspp-v${version}-${fingerprint}";`)
    .replace(/const BUILD_ASSETS = \[[^;]*\];/, `const BUILD_ASSETS = ${JSON.stringify(bootstrap)};`));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [destination, ...previous] = process.argv.slice(2);
  if (!destination || !previous.length || (previous[0] === "--published" && previous.length !== 2)) {
    throw new Error("Usage: retain-deployment-assets.mjs <current-dist> <previous-dist> [...] | <current-dist> --published <site-url>");
  }
  let snapshot;
  try {
    let previousRoots = previous.map(path => resolve(path));
    if (previous[0] === "--published") {
      snapshot = await mkdtemp(join(tmpdir(), "fpp-published-assets-"));
      const downloaded = await snapshotPublishedDeployment(previous[1], snapshot);
      console.log(`Read ${downloaded.length} immutable assets from the current public site.`);
      previousRoots = [snapshot];
    }
    const retained = await retainDeploymentAssets(resolve(destination), previousRoots);
    await refreshDeploymentCacheIdentity(resolve(destination));
    await writeFile(join(destination, "deployment-compatibility.json"), JSON.stringify({ retainedAssets: retained }, null, 2));
    console.log(`Retained ${retained.length} prior immutable assets; active HTML and worker bridges stay current.`);
  } finally {
    if (snapshot) await rm(snapshot, { recursive: true, force: true });
  }
}
