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
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { unzipSync } from "fflate";
import { describe, expect, it, vi } from "vitest";
import { packageCdn } from "../scripts/cdn-package.mjs";
import { verifyCdnManifest } from "../scripts/verify-vendor-cdn.mjs";

const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const origin = "https://assets.example";

describe("CDN archive integrity", () => {
  it("lists the exact bytes of both current and retained resources and preserves a valid zip on conflict", async () => {
    const directory = await mkdtemp(join(tmpdir(), "fpp-cdn-package-"));
    const root = join(directory, "dist");
    const output = join(directory, "release");
    const legal = Buffer.from("Local legal notices");
    const license = Buffer.from("MIT");
    const vendorPath = "static/assets/vendor-react-ABCD1234.js";
    const beforePath = "static/releases/before/assets/entry-11111111.js";
    const currentPath = "static/releases/current/assets/entry-22222222.js";
    try {
      await packageCdn({ root, output, archiveName: "vendor-cdn-assets", variant: "vendor", baseUrl: `${origin}/static`, legal, license,
        current: new Map([[vendorPath, Buffer.from('export const vendor = true')]]) });
      const full = { root, output, archiveName: "resource-cdn-assets", variant: "resource", legal, license };
      await packageCdn({ ...full, baseUrl: `${origin}/static/releases/before`, current: new Map([[beforePath, Buffer.from('export const old = true')]]) });
      const current = { ...full, baseUrl: `${origin}/static/releases/current`, current: new Map([[currentPath, Buffer.from('export const fresh = true')]]) };
      const result = await packageCdn(current);
      expect(result).toMatchObject({ files: 3, retained: 2 });
      const zip = await readFile(result.path);
      const entries = unzipSync(zip);
      const manifest = JSON.parse(Buffer.from(entries["manifest.json"]).toString());
      const metadata = ["LICENSE", "edgeone.json", "index.html", "legal.html", "manifest.json"];
      expect(Object.keys(entries).sort()).toEqual([vendorPath, beforePath, currentPath, ...metadata].sort());
      expect(manifest.files.map(({ path }: { path: string }) => path)).toEqual([vendorPath, beforePath, currentPath].sort());
      expect(await readFile(join(output, "resource-cdn-manifest.json"))).toEqual(Buffer.from(entries["manifest.json"]));
      for (const entry of manifest.files) {
        expect(entry).toMatchObject({ url: `${origin}/${entry.path}`, bytes: entries[entry.path].length, sha256: digest(entries[entry.path]) });
      }
      const rules = JSON.parse(Buffer.from(entries["edgeone.json"]).toString());
      expect(rules.headers.map(({ source }: { source: string }) => source)).toEqual(["/static/assets/*", "/static/releases/*"]);
      await expect(packageCdn({ ...current, current: new Map([[currentPath, Buffer.from('export const fresh = false')]]) })).rejects.toThrow("Immutable CDN path already has different bytes");
      expect(await readFile(result.path)).toEqual(zip);
      await packageCdn(current);
      expect(await readFile(result.path)).toEqual(zip);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects an empty or cross-origin manifest before fetching any resource", async () => {
    const fetchResource = vi.fn();
    const path = "assets/vendor-react-12345678.js";
    const file = { path, url: `https://other.example/${path}`, bytes: 0, sha256: digest(Buffer.alloc(0)) };
    await expect(verifyCdnManifest({ base: origin, files: [] }, fetchResource)).rejects.toThrow("has no resources");
    await expect(verifyCdnManifest({ base: origin, schemaVersion: 2, files: [file] }, fetchResource)).rejects.toThrow("URL does not match");
    await expect(verifyCdnManifest({ base: origin, files: [file, file].map(entry => ({ ...entry, url: `${origin}/${path}` })) }, fetchResource)).rejects.toThrow("Duplicate");
    expect(fetchResource).not.toHaveBeenCalled();
  });

  it("checks CORS, exact MIME, byte length and checksum, and still accepts legacy prefixed manifests", async () => {
    const bytes = Buffer.from('export const valid = true');
    const path = "assets/vendor-react-12345678.js";
    const url = `${origin}/static/${path}`;
    const manifest = { base: `${origin}/static/`, files: [{ path, url, bytes: bytes.length, sha256: digest(bytes) }] };
    const response = (type: string, cors = "*", body = bytes) => new Response(new Uint8Array(body), {
      headers: { "Content-Type": type, "Access-Control-Allow-Origin": cors },
    });
    const fetchResource = vi.fn(async () => response("application/javascript; charset=utf-8"));
    expect(await verifyCdnManifest(manifest, fetchResource)).toBe(1);
    expect(fetchResource).toHaveBeenCalledWith(url, expect.objectContaining({ redirect: "error" }));
    await expect(verifyCdnManifest(manifest, async () => response("text/html; name=javascript"))).rejects.toThrow("invalid MIME");
    await expect(verifyCdnManifest(manifest, async () => response("text/javascript", origin))).rejects.toThrow("missing resource CORS");
    await expect(verifyCdnManifest(manifest, async () => response("text/javascript", "*", bytes.subarray(1)))).rejects.toThrow("expected 25 bytes, received 24");
    await expect(verifyCdnManifest(manifest, async () => response("text/javascript", "*", Buffer.alloc(bytes.length, 1)))).rejects.toThrow("does not match this build");
  });

  it("accepts the gzip platform byte difference only for lookup packs", async () => {
    const linux = gzipSync("Pinned lookup data");
    linux[9] = 3;
    const mac = Buffer.from(linux);
    mac[9] = 19;
    const manifest = (path: string, expected: Buffer) => ({
      base: origin, files: [{ path, url: `${origin}/${path}`, bytes: expected.length, sha256: digest(expected) }],
    });
    const response = (bytes: Buffer) => new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes.subarray(0, 9));
        controller.enqueue(bytes.subarray(9));
        controller.close();
      },
    }), { headers: { "Access-Control-Allow-Origin": "*" } });
    const lookup = "static/lookup/id-123456789abc.json.pack";
    expect(await verifyCdnManifest(manifest(lookup, linux), async () => response(mac))).toBe(1);
    expect(await verifyCdnManifest(manifest(lookup, mac), async () => response(linux))).toBe(1);
    await expect(verifyCdnManifest(manifest("static/releases/current/assets/data.pack", linux), async () => response(mac))).rejects.toThrow("does not match this build");
    mac[10] ^= 1;
    await expect(verifyCdnManifest(manifest(lookup, linux), async () => response(mac))).rejects.toThrow("does not match this build");
  });
});
