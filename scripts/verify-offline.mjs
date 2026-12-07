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

import { readFile, readdir } from "node:fs/promises";
import { basename, resolve, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { unpackLookupPackScript } from "./lookup-pack-script.mjs";
import { describeOfflineWorkers, offlineCsp } from "./offline-distribution.mjs";
import { heicSources, lookupSources, matchesSource } from "./offline-inputs.mjs";

const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));
const cyberChef = await readJson(new URL("../src/config/cyberchef.json", import.meta.url));
const memberPath = (root, path) => relative(root, path).split(sep).join("/");
const launchers = new Set(["start_server.py", "start-forensicspp.command", "start-forensicspp.bat"]);
const requiredFiles = [
  "index.html", "legal.html", cyberChef.entry, cyberChef.frameBridge, "cyberchef/assets/main.js", "cyberchef/assets/main.css",
  "cyberchef/LICENSE.txt", "cyberchef/UPSTREAM.txt", "cyberchef/assets/main.js.LICENSE.txt",
  "OFFLINE-README.txt", "LICENSE.txt", "THIRD_PARTY_NOTICES.txt", "licenses/DEPENDENCIES.json",
  "lookup/SOURCES.json", "sources/heic-sources.tar.gz", "sources/PORTABLE-BUILD.txt"
];

async function collectFiles(root, folder = root, files = new Set()) {
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) await collectFiles(root, path, files);
    else if (entry.isFile()) files.add(memberPath(root, path));
    else throw new Error(`Unexpected non-regular offline path: ${memberPath(root, path)}`);
  }
  return files;
}

function verifyHtml(text, filename, files, root, version) {
  let inlineModule = false;
  const markup = text.replace(/<!--[\s\S]*?-->|(<(script|style)\b([^>]*)>)([\s\S]*?)<\/\2\s*>/gi, (_, opening, tag, attributes, body) => {
    if (filename === "index.html" && tag?.toLowerCase() === "script" && body.trim()) {
      const attrs = htmlAttributes(attributes);
      if (attrs.type === "module" && !("src" in attrs)) inlineModule = true;
    }
    return opening ?? "";
  });
  const head = /<head\b[^>]*>([\s\S]*?)<\/head\s*>/i.exec(markup)?.[1] ?? "";
  let policyPosition = -1;
  let offlineMarker = false;
  let versionMarker;
  for (const match of head.matchAll(/<meta\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi)) {
    const attrs = htmlAttributes(match[1]);
    if (policyPosition === -1 && attrs["http-equiv"]?.toLowerCase() === "content-security-policy" && attrs.content === offlineCsp) policyPosition = match.index;
    if (attrs.name === "distribution" && attrs.content === "offline") offlineMarker = true;
    if (attrs.name === "version") versionMarker = attrs.content;
    if (attrs.name === "asset-cdn" || attrs.name === "vendor-cdn") throw new Error(`CDN metadata present in ${filename}`);
  }
  const firstScript = head.search(/<script\b/i);
  if (policyPosition === -1 || !offlineMarker || (firstScript !== -1 && firstScript < policyPosition)) throw new Error(`Offline policy missing, invalid or declared after code in ${filename}`);
  if (filename === "index.html" && versionMarker !== version) throw new Error("Offline manifest and index.html versions do not match");

  const base = pathToFileURL(join(root, filename));
  for (const [, tag, attributes] of markup.matchAll(/<(script|link|iframe|img|source)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi)) {
    const attrs = htmlAttributes(attributes);
    if (tag.toLowerCase() === "link" && /^(?:canonical|alternate)$/i.test(attrs.rel ?? "")) continue;
    const reference = (attrs.src ?? attrs.href)?.trim();
    if (reference == null || /^(?:data|blob):/i.test(reference)) continue;
    if (!reference || /^(?:[a-z][a-z\d+.-]*:|[/\\])/i.test(reference)) throw new Error(`Non-portable resource in ${filename}: ${reference}`);
    const target = memberPath(root, fileURLToPath(new URL(reference, base)));
    if (!files.has(target)) throw new Error(`Missing local resource in ${filename}: ${reference}`);
  }
  if (filename === "index.html" && !inlineModule) throw new Error("Offline index.html is missing its inline application module");
}

function htmlAttributes(text) {
  return Object.fromEntries(Array.from(text.matchAll(/([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g),
    ([, name, doubleQuoted, singleQuoted, bare]) => [name.toLowerCase(), doubleQuoted ?? singleQuoted ?? bare ?? ""]));
}

export async function verifyOfflineDistribution(root, { expectedVersion } = {}) {
  const manifest = await readJson(join(root, "OFFLINE_MANIFEST.json"));
  if (manifest.distribution !== "offline" || manifest.externalRuntimeResources !== false) throw new Error("Not a verified offline distribution");
  if (manifest.launch !== "file" || manifest.requiresLocalServer !== false) throw new Error("Offline package must support direct file:// launch");
  if (typeof manifest.version !== "string" || !manifest.version || (expectedVersion && expectedVersion !== manifest.version)) throw new Error("Offline manifest version does not match the release");
  if (manifest.contentSecurityPolicy !== offlineCsp) throw new Error("Offline manifest policy does not match the build policy");

  const files = await collectFiles(root);
  for (const path of requiredFiles) if (!files.has(path)) throw new Error(`Missing required offline file: ${path}`);
  let checked = 0;
  for (const filename of files) {
    if (launchers.has(basename(filename).toLowerCase())) throw new Error(`Unexpected server launcher: ${filename}`);
    if (!/\.(html|css|js)$/i.test(filename)) continue;
    const text = await readFile(join(root, filename), "utf8");
    checked++;
    if (/\.html$/i.test(filename)) verifyHtml(text, filename, files, root, manifest.version);
    if (/\.css$/i.test(filename) && /(?:url\(\s*["']?(?:https?:)?\/\/|@import\s+["'](?:https?:)?\/\/)/i.test(text)) throw new Error(`Remote stylesheet resource: ${filename}`);
    if (/\.js$/i.test(filename) && /\bimport\s*\(\s*["'](?:https?:)?\/\//i.test(text)) throw new Error(`Remote JS import: ${filename}`);
  }

  const workers = await describeOfflineWorkers(root, await readFile(join(root, "index.html"), "utf8"));
  if (workers || manifest.workers !== undefined) {
    if (!workers || !Array.isArray(manifest.workers) || workers.length !== manifest.workers.length || !workers.every((worker) =>
      manifest.workers.some((entry) => entry?.path === worker.path && entry.bytes === worker.bytes && entry.sha256 === worker.sha256))) {
      throw new Error("Deferred offline worker manifest or checksum mismatch.");
    }
  }

  const declaredSources = await readJson(join(root, "lookup/SOURCES.json"));
  const sources = Object.entries(lookupSources);
  if (!Array.isArray(manifest.lookup) || manifest.lookup.length !== sources.length || Object.keys(declaredSources).length !== sources.length) {
    throw new Error(`Offline manifest must include all ${sources.length} pinned lookup packs`);
  }
  for (const [id, source] of sources) {
    const matches = manifest.lookup.filter((pack) => pack?.path === source.path);
    const metadata = declaredSources[id];
    const portablePath = `${source.path}.js`;
    if (matches.length !== 1 || ![matches[0], metadata].every((pack) =>
      pack?.path === source.path && pack.portablePath === portablePath && pack.bytes === source.bytes && pack.sha256 === source.sha256)) {
      throw new Error(`Offline lookup metadata does not match pinned ${id} input`);
    }
    const payload = await readFile(join(root, portablePath));
    const bytes = unpackLookupPackScript(payload, source.bytes);
    if (!matchesSource(bytes, source)) throw new Error(`Offline data checksum mismatch: ${source.path}`);
  }
  const codec = await readFile(join(root, "sources/heic-sources.tar.gz"));
  if (manifest.heicSourcesSha256 !== heicSources.sha256 || !matchesSource(codec, heicSources)) throw new Error("Pinned HEIC source archive checksum mismatch");
  console.log(`Offline distribution verified: ${checked} code/style documents; ${sources.length} checksum-verified local data packs; local licenses and HEIC sources.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const expectedVersion = process.argv[2] ? undefined : (await readJson(new URL("../package.json", import.meta.url))).version;
  await verifyOfflineDistribution(resolve(process.argv[2] || "dist"), { expectedVersion });
}
