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

import { constants } from "node:fs";
import { copyFile, cp, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";

const assetFilename = /^[\w.-]+-[\w-]{8}\.(?:js|css|wasm|woff2?|ttf|png|svg)$/;
const assetReferences = /(?:["'`(]|\s)(?:\/?assets\/|\.\/)([\w.-]+-[\w-]{8}\.(?:js|css|wasm|woff2?|ttf|png|svg))(?=["'`)?#\s])/g;
const manifestName = "deployment-compatibility.json";
const historyLimit = 2;
// Keep the complete site within the retained-deployment limit in verify-dist.mjs.
const sizeLimit = 128 * 1024 * 1024;
const assetPath = (name) => `assets/${name}`;

function assetNames(paths, strict = false) {
  if (!Array.isArray(paths)) throw new Error("Invalid deployment compatibility manifest");
  const names = new Set();
  for (const path of paths) {
    if (typeof path === "string" && path.startsWith("assets/") && assetFilename.test(path.slice(7))) names.add(path.slice(7));
    else if (strict) throw new Error("Invalid asset path in deployment compatibility manifest");
  }
  return [...names].sort();
}

function readManifest(report) {
  const versioned = report?.schemaVersion === 2;
  if (report?.schemaVersion != null && report.schemaVersion !== 1 && !versioned) throw new Error("Unsupported deployment compatibility manifest");
  const retained = assetNames(report?.retainedAssets, versioned);
  if (!versioned) return { active: null, retained, history: retained.length ? [retained] : [] };
  const active = assetNames(report.activeAssets, true);
  if (!Array.isArray(report.retainedGenerations) || report.retainedGenerations.length > historyLimit) {
    throw new Error("Invalid deployment compatibility history");
  }
  const history = report.retainedGenerations.map(paths => assetNames(paths, true));
  const inherited = [...new Set(history.flat())].filter(name => !active.includes(name)).sort();
  if (JSON.stringify(inherited) !== JSON.stringify(retained)) throw new Error("Inconsistent retained deployment assets");
  return { active, retained, history };
}

function manifestText(active, history, retained) {
  return JSON.stringify({
    schemaVersion: 2,
    activeAssets: active.map(assetPath),
    retainedGenerations: history.map(names => names.map(assetPath)),
    retainedAssets: retained.map(assetPath),
  }, null, 2) + "\n";
}

async function readOptional(path, read) {
  try { return await read(path); }
  catch (error) { if (error.code === "ENOENT") return null; throw error; }
}

async function readLocalDeployment(root) {
  const entries = await readOptional(join(root, "assets"), dir => readdir(dir, { withFileTypes: true }));
  const files = (entries ?? []).filter(entry => entry.isFile() && assetFilename.test(entry.name)).map(entry => entry.name).sort();
  const raw = await readOptional(join(root, manifestName), path => readFile(path, "utf8"));
  const manifest = raw == null ? { active: null, retained: [], history: [] } : readManifest(JSON.parse(raw));
  const retained = new Set(manifest.retained);
  const active = files.filter(name => !retained.has(name));
  const available = new Set(files);
  if (manifest.active && (JSON.stringify(active) !== JSON.stringify(manifest.active) || manifest.retained.some(name => !available.has(name)))) {
    throw new Error(`Assets do not match the compatibility manifest in ${root}`);
  }
  return { root, raw, active, retained: files.filter(name => retained.has(name)), history: manifest.history.map(names => names.filter(name => available.has(name))) };
}

async function directoryBytes(root) {
  let bytes = 0;
  for (const entry of await readdir(root, { withFileTypes: true })) {
    const path = join(root, entry.name);
    bytes += entry.isDirectory() ? await directoryBytes(path) : (await stat(path)).size;
  }
  return bytes;
}

/** Snapshot the live same-origin dependencies when the previous Pages artifact has expired. */
export async function snapshotPublishedDeployment(siteUrl, destination, fetchResource = fetch, { currentAssets } = {}) {
  const site = new URL(siteUrl);
  if (site.protocol !== "https:" || site.username || site.password) throw new Error("The published site must use HTTPS");
  const get = async (path) => fetchResource(new URL(path, site), {
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.timeout(30_000),
  });
  const [shell, compatibility] = await Promise.all([get("/index.html"), get(`/${manifestName}`)]);
  if (!shell.ok) throw new Error(`Could not read the published entry (HTTP ${shell.status})`);
  if (!compatibility.ok && compatibility.status !== 404) {
    throw new Error(`Could not read the published compatibility manifest (HTTP ${compatibility.status})`);
  }
  const manifest = compatibility.ok ? readManifest(await compatibility.json()) : { active: null, retained: [], history: [] };

  const target = join(destination, "assets");
  await mkdir(target, { recursive: true });
  const downloaded = new Map();
  let size = 0;
  const getAsset = async (name) => {
    if (!downloaded.has(name)) {
      const response = await get(`/assets/${name}`);
      const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
      if (!response.ok || contentType.includes("text/html")) {
        throw new Error(`Published asset ${name} is unavailable (HTTP ${response.status}, ${contentType})`);
      }
      const bytes = Buffer.from(await response.arrayBuffer());
      size += bytes.length;
      if (size > sizeLimit) throw new Error("Published compatibility assets exceed the deployment size limit");
      const references = /\.(?:js|css)$/.test(name) ? Array.from(bytes.toString("utf8").matchAll(assetReferences), match => match[1]) : [];
      downloaded.set(name, references);
      await writeFile(join(target, name), bytes);
    }
    return downloaded.get(name);
  };
  const snapshotGroup = async (seeds, followReferences) => {
    const pending = new Set(seeds);
    const members = new Set();
    while (pending.size) {
      const batch = Array.from(pending).slice(0, 8);
      if (downloaded.size + batch.filter(name => !downloaded.has(name)).length > 1_024) throw new Error("Too many published assets to retain");
      for (const name of batch) { pending.delete(name); members.add(name); }
      const results = await Promise.allSettled(batch.map(getAsset));
      const failure = results.find(result => result.status === "rejected");
      if (failure) throw failure.reason;
      if (followReferences) {
        for (const { value } of results) {
          for (const reference of value) if (!members.has(reference)) pending.add(reference);
        }
      }
    }
    return [...members].sort();
  };

  let active;
  let history;
  if (manifest.active) {
    active = await snapshotGroup(manifest.active, false);
    // Rebuilding the same asset set does not use up an older compatibility slot.
    const count = currentAssets && JSON.stringify(currentAssets) === JSON.stringify(active) ? historyLimit : historyLimit - 1;
    history = [];
    for (const names of manifest.history.slice(0, count)) history.push(await snapshotGroup(names, false));
  } else {
    const html = await shell.text();
    const markup = html.replace(/(<script\b[^>]*>)[\s\S]*?<\/script\s*>/gi, "$1</script>");
    const seeds = Array.from(markup.matchAll(assetReferences), match => match[1]);
    const fullCdn = /<meta\b[^>]*name="asset-cdn"/i.test(markup);
    if (fullCdn) {
      const config = await get("/resource-cdn.json");
      if (config.ok) seeds.push(...assetNames((await config.json()).bridges));
      else if (config.status !== 404) throw new Error(`Could not read the published resource manifest (HTTP ${config.status})`);
    }
    active = await snapshotGroup(seeds, true);
    history = manifest.retained.length ? [await snapshotGroup(manifest.retained, true)] : [];
    if (!fullCdn && !downloaded.size) throw new Error("Published entry and compatibility manifest name no same-origin assets");
  }
  const activeNames = new Set(active);
  // The live site's build can contain no local chunks in CDN mode.
  const retained = [...downloaded.keys()].filter(name => !activeNames.has(name)).sort();
  await writeFile(join(destination, manifestName), manifestText(active, history, retained));
  return [...downloaded.keys()].sort().map(assetPath);
}

/** Preserve immutable URLs used by cached HTML and already-open workspaces. */
export async function retainDeploymentAssets(destination, previousRoots, { maxBytes = sizeLimit } = {}) {
  const target = join(destination, "assets");
  const existingTarget = await readOptional(target, lstat);
  if (existingTarget && !existingTarget.isDirectory()) throw new Error(`The deployment asset path is not a directory: ${target}`);
  const current = await readLocalDeployment(destination);
  const previous = await Promise.all(previousRoots.map(readLocalDeployment));
  const candidates = [
    ...previous.map(({ root, active }) => ({ root, names: active })),
    ...previous.flatMap(({ root, history }) => history.map(names => ({ root, names })))
  ];
  const active = new Set(current.active);
  const alreadyRetained = new Set(current.retained);
  const sizes = new Map(await Promise.all(current.retained.map(async name => [name, (await stat(join(target, name))).size])));
  const oldBytes = [...sizes.values()].reduce((sum, bytes) => sum + bytes, 0) + Buffer.byteLength(current.raw ?? "");
  let bytes = await directoryBytes(destination) - oldBytes;
  let text = manifestText(current.active, [], []);
  if (bytes + Buffer.byteLength(text) > maxBytes) throw new Error(`Current deployment exceeds its ${maxBytes} byte limit`);

  const history = [];
  const selected = new Map();
  const seen = new Set([JSON.stringify(current.active)]);
  for (const { root, names } of candidates) {
    const key = JSON.stringify(names);
    if (!names.length || seen.has(key)) continue;
    seen.add(key);
    const additions = names.filter(name => !active.has(name) && !selected.has(name));
    const groupSizes = await Promise.all(additions.map(async name => sizes.get(name) ?? (await stat(join(root, "assets", name))).size));
    const addedBytes = groupSizes.reduce((sum, value) => sum + value, 0);
    const proposed = manifestText(current.active, [...history, names], [...selected.keys(), ...additions].sort());
    if (bytes + addedBytes + Buffer.byteLength(proposed) > maxBytes) {
      if (!history.length) throw new Error(`Cannot retain the most recent deployment within the ${maxBytes} byte limit`);
      console.warn(`Skipping an older deployment of ${names.length} assets to stay within the ${maxBytes} byte limit.`);
      break;
    }
    additions.forEach(name => selected.set(name, root));
    bytes += addedBytes;
    text = proposed;
    history.push(names);
    if (history.length === historyLimit) break;
  }

  const added = [...selected.keys()].filter(name => !alreadyRetained.has(name));
  const expired = current.retained.filter(name => !selected.has(name));
  if (!added.length && !expired.length && text === current.raw) return [];
  const temporary = await mkdtemp(join(destination, ".retain-"));
  let preserveBackup = false;
  try {
    const report = join(temporary, manifestName);
    await writeFile(report, text);
    if (added.length || expired.length) {
      const staged = join(temporary, "assets");
      const original = join(temporary, "original");
      await mkdir(target, { recursive: true });
      await cp(target, staged, { recursive: true, verbatimSymlinks: true });
      for (const name of expired) await rm(join(staged, name));
      for (const name of added) await copyFile(join(selected.get(name), "assets", name), join(staged, name), constants.COPYFILE_EXCL);
      await rename(target, original);
      try {
        await rename(staged, target);
        await rename(report, join(destination, manifestName));
      } catch (error) {
        try {
          await rm(target, { recursive: true, force: true });
          await rename(original, target);
        } catch (restoreError) {
          preserveBackup = true;
          throw new AggregateError([error, restoreError], `Could not restore the asset directory. The original is at ${original}`);
        }
        throw error;
      }
    } else {
      await rename(report, join(destination, manifestName));
    }
  } finally {
    if (!preserveBackup) await rm(temporary, { recursive: true, force: true });
  }
  return added.map(assetPath);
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
  if (!destination || (previous[0] === "--published" && !previous[1])) {
    throw new Error("Usage: retain-deployment-assets.mjs <current-dist> [--published <site-url>] [<previous-dist> ...]");
  }
  let snapshot;
  try {
    let previousRoots = previous.map(path => resolve(path));
    if (previous[0] === "--published") {
      snapshot = await mkdtemp(join(tmpdir(), "fpp-published-assets-"));
      const current = await readLocalDeployment(resolve(destination));
      const downloaded = await snapshotPublishedDeployment(previous[1], snapshot, fetch, { currentAssets: current.active });
      console.log(`Read ${downloaded.length} immutable assets from the current public site.`);
      previousRoots = [snapshot, ...previous.slice(2).map(path => resolve(path))];
    }
    const retained = await retainDeploymentAssets(resolve(destination), previousRoots);
    await refreshDeploymentCacheIdentity(resolve(destination));
    console.log(`Copied ${retained.length} prior immutable assets. See ${manifestName} for the complete retention list.`);
  } finally {
    if (snapshot) await rm(snapshot, { recursive: true, force: true });
  }
}
