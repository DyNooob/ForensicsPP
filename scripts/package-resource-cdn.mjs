#!/usr/bin/env node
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

import { readFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { packageCdn, parseCdnBase, readCdnFiles } from "./cdn-package.mjs";

const root = resolve(process.env.CDN_DIST_DIR || "dist");
const output = resolve(process.env.CDN_RELEASE_DIR || "release");
const config = JSON.parse(await readFile(join(root, "resource-cdn.json"), "utf8"));
const { base, prefix } = parseCdnBase(config.base);
const versioned = /^(.*\/)?releases\/[\w.-]+$/.exec(prefix);
if (!versioned) throw new Error("Full resource CDN base is missing its releases directory");
const shared = versioned[1] ?? "";
const html = await readFile(join(root, "index.html"), "utf8");
const entry = /<script\b[^>]*\bsrc="(https:[^"\s]+\.js)"/i.exec(html)?.[1];
const entryPath = entry && new URL(entry).pathname.slice(1);
if (!entry || new URL(entry).origin !== base.origin || !entryPath.startsWith(`${prefix}/assets/`)) {
  throw new Error("Build with ASSET_CDN_URL before packaging full CDN resources");
}

const files = new Map();
for (const directory of ["assets", "cyberchef", "lookup", "licenses"]) {
  for (const [name, bytes] of await readCdnFiles(join(root, directory))) {
    const sharedData = directory === "lookup" && name !== "SOURCES.json";
    files.set(`${sharedData ? shared : `${prefix}/`}${directory}/${name}`, bytes);
  }
}
const lookupSources = JSON.parse(await readFile(new URL("../src/features/lookup/dataSources.json", import.meta.url), "utf8"));
const publishedLookup = JSON.parse(await readFile(join(root, "lookup/SOURCES.json"), "utf8"));
for (const [id, source] of Object.entries(lookupSources)) {
  const expected = `${source.path}.pack`;
  const declared = publishedLookup[id];
  if (declared?.compressedPath !== expected || declared.sha256 !== source.sha256 || !files.has(`${shared}${expected}`)) {
    throw new Error(`Missing or mismatched ${id} lookup pack`);
  }
}
const chef = JSON.parse(await readFile(new URL("../src/config/cyberchef.json", import.meta.url), "utf8"));
for (const path of [entryPath, `${prefix}/${chef.entry}`, `${prefix}/${chef.frameBridge}`, `${prefix}/cyberchef/assets/main.js`, `${prefix}/cyberchef/assets/main.css`]) {
  if (!files.has(path)) throw new Error(`Build is missing CDN resource: ${path}`);
}
const result = await packageCdn({
  root, output, archiveName: "resource-cdn-assets", variant: "resource", baseUrl: config.base, current: files,
  legal: await readFile(join(root, "legal.html")), license: await readFile("LICENSE"),
});
console.log(`Resource CDN package ${result.path} (${result.files} resources, including ${result.retained} retained, ${(result.zipBytes / 1048576).toFixed(1)} MiB)`);
