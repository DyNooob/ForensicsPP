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
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseCdnBase, safeCdnPath } from "./cdn-package.mjs";

const siteOrigin = "https://www.forensicspp.com";
const sharedLookupPack = /(?:^|\/)lookup\/[\w.-]+\.pack$/;
const gzipPlatformByte = 9;
const mimeRules = {
  js: /^(?:application\/(?:x-)?(?:javascript|ecmascript)|text\/(?:x-)?(?:ecmascript|javascript(?:1\.[0-5])?)|text\/(?:jscript|livescript))$/,
  css: /^text\/css$/,
  wasm: /^application\/wasm$/,
};

function checkManifest(manifest) {
  if (!Array.isArray(manifest?.files) || !manifest.files.length) throw new Error("CDN manifest has no resources");
  if (manifest.schemaVersion != null && manifest.schemaVersion !== 2) throw new Error("Unsupported CDN manifest version");
  const { base } = parseCdnBase(manifest.base);
  const legacyBase = `${base.href.replace(/\/$/, "")}/`;
  const paths = new Set();
  const urls = new Set();
  for (const file of manifest.files) {
    if (!safeCdnPath(file?.path) || !Number.isSafeInteger(file.bytes) || file.bytes < 0 || !/^[a-f0-9]{64}$/.test(file.sha256 ?? "")) {
      throw new Error("Invalid CDN manifest resource");
    }
    const expected = new URL(`/${file.path}`, base.origin).href;
    const legacy = manifest.schemaVersion == null && file.url === new URL(file.path, legacyBase).href;
    if (file.url !== expected && !legacy) throw new Error(`CDN manifest URL does not match its resource path: ${file.path}`);
    if (paths.has(file.path) || urls.has(file.url)) throw new Error(`Duplicate CDN manifest resource: ${file.path}`);
    paths.add(file.path);
    urls.add(file.url);
  }
}

async function verifyResource(file, fetchResource) {
  const response = await fetchResource(file.url, { redirect: "error", signal: AbortSignal.timeout(15000), headers: { Origin: siteOrigin } })
    .catch(error => { throw new Error(`${file.url}: ${error.cause?.code || error.message}`, { cause: error }); });
  const hash = createHash("sha256");
  const platformHash = sharedLookupPack.test(file.path) ? createHash("sha256") : null;
  let size = 0;
  try {
    if (response.status !== 200) throw new Error(`HTTP ${response.status}`);
    const cors = response.headers.get("access-control-allow-origin");
    if (cors !== "*" && cors !== siteOrigin) throw new Error("missing resource CORS header");
    const mime = (response.headers.get("content-type") ?? "").split(";", 1)[0].trim().toLowerCase();
    const extension = file.path.split(".").at(-1);
    const expectedMime = Object.hasOwn(mimeRules, extension) ? mimeRules[extension] : null;
    if (expectedMime && !expectedMime.test(mime)) throw new Error(`invalid MIME type ${mime}`);
    if (response.body) {
      for await (const chunk of response.body) {
        const platformOffset = gzipPlatformByte - size;
        size += chunk.length;
        if (size > file.bytes) throw new Error(`expected ${file.bytes} bytes, received more`);
        hash.update(chunk);
        // zlib writes 3 (Unix) on Linux and 19 (macOS) in the same gzip header.
        // The alternate digest still checks every other byte of the pinned pack.
        if (platformHash) {
          const platform = chunk[platformOffset];
          if (platform === 3 || platform === 19) {
            platformHash.update(chunk.subarray(0, platformOffset));
            platformHash.update(Uint8Array.of(platform === 3 ? 19 : 3));
            platformHash.update(chunk.subarray(platformOffset + 1));
          } else {
            platformHash.update(chunk);
          }
        }
      }
    }
    if (size !== file.bytes) throw new Error(`expected ${file.bytes} bytes, received ${size}`);
    if (hash.digest("hex") !== file.sha256 && platformHash?.digest("hex") !== file.sha256) {
      throw new Error("file does not match this build");
    }
  } catch (error) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`${file.url}: ${error.message}`, { cause: error });
  }
}

export async function verifyCdnManifest(manifest, fetchResource = fetch, onVerified = () => {}) {
  checkManifest(manifest);
  for (let offset = 0; offset < manifest.files.length; offset += 4) {
    const results = await Promise.allSettled(manifest.files.slice(offset, offset + 4).map(async file => {
      await verifyResource(file, fetchResource);
      onVerified(file.path);
    }));
    const failed = results.find(result => result.status === "rejected");
    if (failed) throw failed.reason;
  }
  return manifest.files.length;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const variant = process.argv.includes("--resource") ? "resource" : "vendor";
  const path = process.env.CDN_MANIFEST || resolve(process.env.CDN_RELEASE_DIR || "release", `${variant}-cdn-manifest.json`);
  const manifest = JSON.parse(await readFile(path, "utf8"));
  const count = await verifyCdnManifest(manifest, fetch, file => console.log(`OK ${file}`));
  console.log(`Verified ${count} CDN resources.`);
}
