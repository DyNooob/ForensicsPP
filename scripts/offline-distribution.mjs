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

import { cp, mkdir, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { prepareLookupData } from "./prepare-lookup-data.mjs";
import { heicInputFile, heicSources, matchesSource, offlineInputRoot } from "./offline-inputs.mjs";
import deferredWorkerNames from "./portable-workers.json" with { type: "json" };

export const offlineCsp = "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline'; connect-src 'self' data: blob:; img-src 'self' data: blob:; font-src 'self' data:; worker-src 'self' blob:; frame-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'none'";

export async function describeOfflineWorkers(root, html) {
  const declaration = /<meta name="offline-workers" content="([^"]+)">/.exec(html)?.[1];
  if (!declaration) return null;
  const paths = declaration.split(",");
  const engines = paths.map((path) => /^(?:assets\/)?([a-z-]+)\.worker-[\w-]+\.js$/.exec(path)?.[1]);
  const matches = (names) => names.length === engines.length && names.every((name) => engines.includes(name));
  const legacy = matches(["heic", "yara"]);
  const previous = matches(["heic", "yara", "chinese", "browser-artifacts", "pdfjs"]);
  if (!legacy && !previous && !matches(deferredWorkerNames)) {
    throw new Error("Invalid deferred offline worker declarations.");
  }
  const prefix = legacy ? 'document.currentScript.dataset.fppWorkerPayload = "' : 'document.currentScript.dataset.fppWorkerGzip = "';
  return Promise.all(paths.map(async (path) => {
    const payload = await readFile(join(root, path));
    if (payload.subarray(0, prefix.length).toString() !== prefix || !payload.toString("ascii", payload.length - 3).endsWith('";\n')) {
      throw new Error(`Invalid deferred offline worker: ${path}`);
    }
    if (!legacy) {
      const packed = Buffer.from(payload.toString("ascii", prefix.length, payload.length - 3), "base64");
      try {
        if (!gunzipSync(packed, { maxOutputLength: 20 * 1024 * 1024 }).length) throw new Error("Empty worker");
      } catch (error) {
        throw new Error(`Corrupt deferred offline worker: ${path}`, { cause: error });
      }
    }
    return { path, bytes: payload.length, sha256: createHash("sha256").update(payload).digest("hex") };
  }));
}

export async function prepareOfflineDistribution(root, projectRoot) {
  const workers = await describeOfflineWorkers(root, await readFile(join(root, "index.html"), "utf8"));
  if (!workers) throw new Error("Missing deferred offline worker declarations.");
  const inputRoot = offlineInputRoot(projectRoot);
  const sourceArchive = join(inputRoot, heicInputFile);
  const sourceInfo = await stat(sourceArchive).catch(error => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  const sources = sourceInfo?.isFile() && sourceInfo.size === heicSources.bytes ? await readFile(sourceArchive) : null;
  if (!matchesSource(sources, heicSources)) {
    throw new Error(`Pinned HEIC source archive is missing or corrupt: ${sourceArchive}. Run npm run prepare:offline with a verified ZIP.`);
  }
  const lock = JSON.parse(await readFile(join(projectRoot, "package-lock.json"), "utf8"));
  const installedHeic = JSON.parse(await readFile(join(projectRoot, "node_modules/heic-to/package.json"), "utf8"));
  const expectedHeic = heicSources.versions["heic-to"];
  if (lock.packages["node_modules/heic-to"]?.version !== expectedHeic || installedHeic.version !== expectedHeic) {
    throw new Error(`Pinned HEIC sources require heic-to ${expectedHeic}`);
  }

  await prepareLookupData(root, { allowDownload: false, format: "script", inputRoot });
  await cp(join(projectRoot, "packaging/portable/OFFLINE-README.txt"), join(root, "OFFLINE-README.txt"));
  await cp(join(projectRoot, "LICENSE"), join(root, "LICENSE.txt"));
  await mkdir(join(root, "licenses"), { recursive: true });
  const inventory = [];
  for (const [location, entry] of Object.entries(lock.packages)) {
    if (!location.startsWith("node_modules/") || entry.dev) continue;
    const packageRoot = join(projectRoot, location);
    let manifest;
    try { manifest = JSON.parse(await readFile(join(packageRoot, "package.json"), "utf8")); }
    catch (error) { if (error.code === "ENOENT" && entry.optional) continue; throw error; }
    const id = `${manifest.name.replaceAll("/", "__")}@${manifest.version}`;
    const files = (await readdir(packageRoot)).filter((name) => /^(licen[sc]e|copying|notice|third.party.licen[sc]es)(\..*)?$/i.test(name));
    const copies = [];
    for (const name of files) {
      const destination = `licenses/${id}/${name}`;
      try {
        const text = await readFile(join(packageRoot, name));
        await mkdir(dirname(join(root, destination)), { recursive: true });
        await writeFile(join(root, destination), text);
        copies.push(destination);
      } catch (error) { if (error.code !== "EISDIR") throw error; }
    }
    inventory.push({ name: manifest.name, version: manifest.version, license: manifest.license ?? entry.license ?? "See upstream notices", repository: manifest.repository, files: copies });
  }
  await writeFile(join(root, "licenses/DEPENDENCIES.json"), JSON.stringify(inventory, null, 2));
  await writeFile(join(root, "THIRD_PARTY_NOTICES.txt"), [
    "Forensics++ — third-party software and data notices", "",
    "The application is MIT licensed. Third-party components retain their own licenses.",
    "Full license texts and the dependency inventory are under licenses/.",
    "CyberChef source/version and Apache-2.0 notices: cyberchef/UPSTREAM.txt, cyberchef/LICENSE.txt and cyberchef/assets/main.js.LICENSE.txt.",
    "OpenCC JS: MIT; bundled OpenCC dictionary data: Apache-2.0 (licenses/opencc-js-THIRD_PARTY_LICENSES.txt).",
    `${Object.entries(heicSources.versions).map(([name, version]) => `${name} ${version}`).join(", ")}: LGPL-3.0-or-later. Corresponding source and build instructions: sources/heic-sources.tar.gz. The packaged HEIC worker can be rebuilt with the provided source and the project build instructions.`,
    "Lookup data versions, authors, hashes and original source URLs: lookup/SOURCES.json; upstream license texts: licenses/lookup/.", "",
    ...inventory.map((item) => `${item.name}@${item.version} — ${typeof item.license === "string" ? item.license : JSON.stringify(item.license)} — ${item.files.join(", ") || "see package metadata/upstream"}`)
  ].join("\n") + "\n");
  await mkdir(join(root, "sources"), { recursive: true });
  await writeFile(join(root, "sources/heic-sources.tar.gz"), sources);
  await writeFile(join(root, "sources/PORTABLE-BUILD.txt"), "Portable packaging: the decoder sources and versions in heic-sources.tar.gz are unchanged. scripts/standalone-plugin.ts bundles src/features/image/heic.worker.ts as a local script beside index.html. The application loads its code into a Blob worker when decoding is required. Rebuild with the tagged ForensicsPP source, locked dependencies and local inputs, then run npm run build:offline. Replacing the HEIC sources and rebuilding replaces the packaged decoder. No application build inputs are downloaded by that command.\n");
  // Every HTML entry carries the same restriction, including the independently opened CyberChef.
  const secureHtml = async (folder) => {
    for (const entry of await readdir(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name);
      if (entry.isDirectory()) await secureHtml(path);
      else if (entry.name.endsWith(".html")) {
        let html = await readFile(path, "utf8");
        html = html.replace(/<link\b[^>]*rel=["'](?:preconnect|dns-prefetch)["'][^>]*>/gi, "");
        html = html.replace(/<head([^>]*)>/i, `<head$1>\n<meta http-equiv="Content-Security-Policy" content="${offlineCsp}">\n<meta name="distribution" content="offline">`);
        await writeFile(path, html);
      }
    }
  };
  await secureHtml(root);
  await writeFile(join(root, "cyberchef/FPP-OFFLINE-CHANGES.txt"), "Forensics++ offline distribution adds a Content-Security-Policy and distribution marker to the bundled CyberChef HTML. The upstream engine, modules, styles, fonts and data remain unchanged. Network operations are restricted to this local origin. Original license and provenance remain in LICENSE.txt and UPSTREAM.txt.\n");
  await writeFile(join(root, "README.md"), await readFile(join(root, "OFFLINE-README.txt")));
  const packs = JSON.parse(await readFile(join(root, "lookup/SOURCES.json"), "utf8"));
  await writeFile(join(root, "OFFLINE_MANIFEST.json"), JSON.stringify({
    version: lock.version, distribution: "offline", launch: "file", requiresLocalServer: false, externalRuntimeResources: false, contentSecurityPolicy: offlineCsp,
    lookup: Object.values(packs).map((pack) => ({ path: pack.path, portablePath: pack.portablePath, sha256: pack.sha256, bytes: pack.bytes })),
    workers,
    heicSourcesSha256: heicSources.sha256
  }, null, 2));
}
