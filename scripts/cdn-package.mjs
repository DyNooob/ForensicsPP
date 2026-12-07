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

import { createHash } from "node:crypto";
import { link, lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { zipSync } from "fflate";

const vendorPath = /^(.*\/)?assets\/vendor-[\w-]+\.(?:js|css)$/;
const sharedLookupPath = /^(.*\/)?lookup\/[\w.-]+\.(?:pack|xdb|dat|json)$/;
const releasePath = /^(.*\/)?releases\/[\w.-]+\/(?:assets|cyberchef|lookup|licenses)\/.+$/;
const headers = [
  { key: "Access-Control-Allow-Origin", value: "*" },
  { key: "Cache-Control", value: "public, max-age=31536000, immutable" },
  { key: "Cross-Origin-Resource-Policy", value: "cross-origin" },
];

export function safeCdnPath(path) {
  return typeof path === "string" && path.split("/").every(segment => /^[\w@-][\w.@-]*$/.test(segment));
}

export function parseCdnBase(value) {
  const base = new URL(value);
  const prefix = base.pathname.replace(/^\/|\/$/g, "");
  if (base.protocol !== "https:" || base.username || base.password || base.search || base.hash || (prefix && !safeCdnPath(prefix))) {
    throw new Error("CDN base must be an HTTPS URL with a portable path and no credentials, query or fragment");
  }
  return { base, prefix };
}

export function isVendorCdnPath(path) {
  return safeCdnPath(path) && vendorPath.test(path);
}

function resourceRule(path) {
  if (!safeCdnPath(path)) return null;
  for (const [pattern, directory] of [[releasePath, "releases"], [sharedLookupPath, "lookup"], [vendorPath, "assets"]]) {
    const match = pattern.exec(path);
    if (match) return `/${match[1] ?? ""}${directory}/*`;
  }
  return null;
}

export async function readCdnFiles(root, { optional = false, include = () => true } = {}) {
  const info = await lstat(root).catch(error => {
    if (optional && error.code === "ENOENT") return null;
    throw error;
  });
  if (!info) return new Map();
  if (!info.isDirectory()) throw new Error(`CDN input is not a regular directory: ${root}`);
  const files = new Map();
  const visit = async (directory, prefix) => {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (entry.name.startsWith(".")) continue;
      const path = prefix + entry.name;
      const source = join(directory, entry.name);
      if (!entry.isFile() && !entry.isDirectory()) throw new Error(`Unexpected non-regular CDN resource: ${source}`);
      if (entry.isDirectory()) await visit(source, `${path}/`);
      else if (include(path)) files.set(path, await readFile(source));
    }
  };
  await visit(root, "");
  return files;
}

function isInside(parent, path) {
  const part = relative(parent, path);
  return part !== ".." && !part.startsWith(`..${sep}`) && !isAbsolute(part);
}

function addImmutable(files, candidates) {
  for (const [path, bytes] of candidates) {
    if (!resourceRule(path)) throw new Error(`Unsupported CDN resource path: ${path}`);
    const existing = files.get(path);
    if (existing && !existing.equals(bytes)) throw new Error(`Immutable CDN path already has different bytes: ${path}`);
    files.set(path, bytes);
  }
}

async function writeCdnOutput(output, archive, files, existing, metadata, zipName, manifestName) {
  const temporary = await mkdtemp(join(output, ".cdn-package-"));
  const created = [];
  const backups = new Map();
  const installed = [];
  let preserveBackups = false;
  try {
    const zip = zipSync(Object.fromEntries([...files, ...metadata].sort(([first], [second]) => first < second ? -1 : first > second ? 1 : 0)), {
      level: 6,
      mtime: new Date(1980, 0, 1),
    });
    await writeFile(join(temporary, zipName), zip);
    await writeFile(join(temporary, manifestName), metadata.get("manifest.json"));

    for (const [path, bytes] of files) {
      if (existing.has(path)) continue;
      const target = join(archive, path);
      await mkdir(dirname(target), { recursive: true });
      const payload = join(temporary, "payload");
      await writeFile(payload, bytes);
      await link(payload, target);
      created.push(target);
      await rm(payload);
    }
    for (const name of [zipName, manifestName]) {
      const target = join(output, name);
      const previous = await lstat(target).catch(error => {
        if (error.code === "ENOENT") return null;
        throw error;
      });
      if (previous && !previous.isFile()) throw new Error(`Cannot replace a non-regular CDN output: ${target}`);
      if (previous) {
        const backup = join(temporary, `${name}.backup`);
        await rename(target, backup);
        backups.set(target, backup);
      }
      await rename(join(temporary, name), target);
      installed.push(target);
    }
    return zip.length;
  } catch (error) {
    const recovery = await Promise.allSettled([...created, ...installed].map(path => rm(path, { force: true })));
    recovery.push(...await Promise.allSettled([...backups].map(([target, backup]) => rename(backup, target))));
    const failures = recovery.filter(result => result.status === "rejected");
    if (failures.length) {
      preserveBackups = true;
      throw new AggregateError([error, ...failures.map(result => result.reason)], `Could not restore CDN outputs. Backups remain in ${temporary}`);
    }
    throw error;
  } finally {
    if (!preserveBackups) await rm(temporary, { recursive: true, force: true });
  }
}

export async function packageCdn({ root, output, archiveName, variant, baseUrl, current, legal, license }) {
  if (isInside(root, output)) throw new Error("CDN output must be outside the distribution directory");
  if (!current.size) throw new Error("No current CDN resources to package");
  const { base } = parseCdnBase(baseUrl);
  const archive = join(output, archiveName);
  const manifestName = `${variant}-cdn-manifest.json`;
  const zipName = `ForensicsPP-${variant}-cdn.zip`;
  await mkdir(output, { recursive: true });
  const lock = join(output, ".cdn-package-lock");
  await mkdir(lock).catch(error => {
    if (error.code === "EEXIST") throw new Error(`Another CDN package is writing to ${output}`, { cause: error });
    throw error;
  });
  try {
    const existingOrigin = async (name) => {
      const previous = await readFile(join(output, name), "utf8").catch(error => {
        if (error.code === "ENOENT") return null;
        throw error;
      });
      return previous ? parseCdnBase(JSON.parse(previous).base).base.origin : null;
    };
    const oldOrigin = await existingOrigin(manifestName);
    if (oldOrigin && oldOrigin !== base.origin) {
      throw new Error("Existing CDN assets target a different origin; use a separate CDN_RELEASE_DIR");
    }
    const include = variant === "vendor" ? isVendorCdnPath : path => Boolean(resourceRule(path));
    const existing = await readCdnFiles(archive, { optional: true, include });
    const files = new Map(existing);
    if (variant === "resource") {
      const vendorOrigin = await existingOrigin("vendor-cdn-manifest.json");
      if (!vendorOrigin || vendorOrigin === base.origin) {
        addImmutable(files, await readCdnFiles(join(output, "vendor-cdn-assets"), { optional: true, include: isVendorCdnPath }));
      }
    }
    addImmutable(files, current);
    const paths = [...files.keys()].sort();
    const resources = paths.map(path => {
      const bytes = files.get(path);
      return { path, url: new URL(`/${path}`, base.origin).href, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
    });
    const manifest = { schemaVersion: 2, base: base.href, files: resources };
    const rules = [...new Set(paths.map(resourceRule))].sort();
    const metadata = new Map([
      ["edgeone.json", Buffer.from(JSON.stringify({ headers: rules.map(source => ({ source, headers })) }, null, 2))],
      ["manifest.json", Buffer.from(JSON.stringify(manifest, null, 2) + "\n")],
      ["index.html", Buffer.from('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="robots" content="noindex"><title>Forensics++ Resources</title><h1>Forensics++ Resources</h1><p><a href="manifest.json">Resource manifest</a> · <a href="legal.html">Open-source notices</a></p></html>')],
      ["legal.html", legal],
      ["LICENSE", license],
    ]);
    const zipBytes = await writeCdnOutput(output, archive, files, existing, metadata, zipName, manifestName);
    return { path: join(output, zipName), zipBytes, files: files.size, retained: files.size - current.size };
  } finally {
    await rm(lock, { recursive: true, force: true });
  }
}
