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

import { afterEach, describe, expect, it, vi } from "vitest";
import { gzipSync } from "node:zlib";
import { DataPackError, fetchLookupDataPack, inspectLookupDataPacks, lookupDataPackMessage, lookupDataPackUrl, LOOKUP_DATA_CACHE, LOOKUP_DATA_PACKS, readLookupPack } from "../src/features/lookup/dataPacks";

const fixtures = vi.hoisted(() => ({
  id: JSON.stringify({ areas: { "110105": [{ name: "朝阳区" }] } }),
  phone: "Pinned phone fixture",
}));
vi.mock("../src/features/lookup/dataSources.json", async (importOriginal) => {
  const { createHash } = await import("node:crypto");
  const { default: sources } = await importOriginal<typeof import("../src/features/lookup/dataSources.json")>();
  const overrides = Object.fromEntries(Object.entries(fixtures).map(([id, content]) => [id, {
    ...sources[id as keyof typeof sources], bytes: Buffer.byteLength(content),
    sha256: createHash("sha256").update(content).digest("hex"),
  }]));
  return { default: { ...sources, ...overrides } };
});

const originalCaches = Object.getOwnPropertyDescriptor(globalThis, "caches");

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  if (originalCaches) Object.defineProperty(globalThis, "caches", originalCaches);
  else delete (globalThis as { caches?: unknown }).caches;
});

function mockCache(failPut = false) {
  const entries = new Map<string, Response>();
  const key = (request: Request | string) => typeof request === "string" ? request : request.url;
  const match = vi.fn(async (request: Request | string) => entries.get(key(request))?.clone());
  const put = vi.fn(async (request: Request | string, response: Response) => {
    if (failPut) throw new DOMException("Quota", "QuotaExceededError");
    entries.set(key(request), response);
  });
  vi.stubGlobal("caches", { has: async () => entries.size > 0, open: async () => ({ match, put }) });
  return { entries, match, put };
}

describe("proactive lookup localization", () => {
  const areaPack = fixtures.id;

  it("persists a complete download that a later offline lookup reuses", async () => {
    const cache = mockCache();
    const fetch = vi.fn(async () => new Response(areaPack));
    vi.stubGlobal("fetch", fetch);
    const progress = vi.fn();
    await fetchLookupDataPack("id", { requireCache: true, onProgress: progress });
    expect(cache.put).toHaveBeenCalledOnce();
    expect(progress).toHaveBeenLastCalledWith({ received: new TextEncoder().encode(areaPack).length, total: new TextEncoder().encode(areaPack).length });
    expect((await inspectLookupDataPacks()).find((pack) => pack.id === "id")?.cached).toBe(true);
    fetch.mockImplementation(async () => { throw new Error("offline"); });
    expect(new TextDecoder().decode(await fetchLookupDataPack("id"))).toBe(areaPack);
    expect(fetch).toHaveBeenCalledOnce();
  });

  it("refuses localization without storage before requesting network data", async () => {
    vi.stubGlobal("caches", undefined);
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    await expect(fetchLookupDataPack("id", { requireCache: true })).rejects.toMatchObject({ code: "unavailable" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("does not claim success on quota failure but permits a normal lookup", async () => {
    mockCache(true);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(areaPack)));
    await expect(fetchLookupDataPack("id", { requireCache: true })).rejects.toMatchObject({ code: "storage" });
    expect((await inspectLookupDataPacks()).every((pack) => !pack.cached)).toBe(true);
    expect(new TextDecoder().decode(await fetchLookupDataPack("id"))).toBe(areaPack);
  });

  it.each(["<html>CDN error</html>", '{"areas": []}', '{"areas":{}}'])("rejects invalid content without poisoning the cache: %s", async (body) => {
    const cache = mockCache();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(body)));
    await expect(fetchLookupDataPack("id", { requireCache: true })).rejects.toBeInstanceOf(DataPackError);
    expect(cache.put).not.toHaveBeenCalled();
  });

  it("rejects truncated binary packs and unsuccessful HTTP responses", async () => {
    const cache = mockCache();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(new Uint8Array(4))));
    await expect(fetchLookupDataPack("phone", { requireCache: true })).rejects.toMatchObject({ code: "invalid" });
    await expect(fetchLookupDataPack("ip", { requireCache: true })).rejects.toMatchObject({ code: "invalid" });
    vi.stubGlobal("fetch", vi.fn(async () => new Response("error", { status: 503 })));
    await expect(fetchLookupDataPack("id", { requireCache: true })).rejects.toMatchObject({ code: "network" });
    expect(cache.put).not.toHaveBeenCalled();
  });

  it("rejects valid-looking JSON with the correct size and a different digest", async () => {
    const cache = mockCache();
    const modified = areaPack.replace("朝阳区", "海淀区");
    expect(Buffer.byteLength(modified)).toBe(LOOKUP_DATA_PACKS.id.bytes);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(modified)));
    await expect(fetchLookupDataPack("id")).rejects.toMatchObject({ code: "invalid" });
    expect(cache.put).not.toHaveBeenCalled();
  });

  it("does not advertise damaged cache entries and replaces them only after a verified download", async () => {
    const cache = mockCache();
    const idUrl = LOOKUP_DATA_PACKS.id.url;
    cache.entries.set(idUrl, new Response(areaPack.replace("朝阳区", "海淀区")));
    cache.entries.set(LOOKUP_DATA_PACKS.phone.url, new Response(fixtures.phone));
    const fetch = vi.fn().mockRejectedValueOnce(new Error("offline")).mockResolvedValue(new Response(areaPack));
    vi.stubGlobal("fetch", fetch);
    expect((await inspectLookupDataPacks()).filter(pack => pack.cached).map(({ id }) => id)).toEqual(["phone"]);
    await expect(fetchLookupDataPack("id")).rejects.toMatchObject({ code: "invalid" });
    expect(cache.put).not.toHaveBeenCalled();
    expect(new TextDecoder().decode(await fetchLookupDataPack("id"))).toBe(areaPack);
    expect(fetch).toHaveBeenLastCalledWith(expect.any(Request), expect.objectContaining({ cache: "no-store" }));
    expect(await cache.entries.get(idUrl)?.clone().text()).toBe(areaPack);
    expect((await inspectLookupDataPacks()).filter(pack => pack.cached).map(({ id }) => id)).toEqual(["phone", "id"]);
  });

  it("checks the decompressed bytes before accepting a bundled or CDN pack", async () => {
    const compressed = new Uint8Array(gzipSync(areaPack));
    expect(new TextDecoder().decode(await readLookupPack("id", new Response(compressed), { compressed: true }))).toBe(areaPack);
    await expect(readLookupPack("id", new Response(compressed.slice(0, -4)), { compressed: true })).rejects.toMatchObject({ code: "invalid" });
    const tooBig = new Uint8Array(gzipSync(areaPack + " "));
    await expect(readLookupPack("id", new Response(tooBig), { compressed: true })).rejects.toMatchObject({ code: "invalid" });
  });

  it("keeps a verified cache entry usable after a cancelled lookup", async () => {
    const cache = mockCache();
    cache.entries.set(LOOKUP_DATA_PACKS.id.url, new Response(areaPack));
    const controller = new AbortController();
    controller.abort();
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    await expect(fetchLookupDataPack("id", { signal: controller.signal })).rejects.toMatchObject({ name: "AbortError" });
    expect(new TextDecoder().decode(await fetchLookupDataPack("id"))).toBe(areaPack);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("cancels a pending download without saving a partial response", async () => {
    const cache = mockCache();
    vi.stubGlobal("fetch", vi.fn((_request, { signal }) => new Promise((_resolve, reject) => {
      signal.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")));
    })));
    const controller = new AbortController();
    const download = fetchLookupDataPack("id", { requireCache: true, signal: controller.signal });
    const assertion = expect(download).rejects.toMatchObject({ name: "AbortError" });
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
    controller.abort();
    await assertion;
    expect(cache.put).not.toHaveBeenCalled();
  });

  it("bounds an unresponsive download and exposes a timeout for retry", async () => {
    vi.useFakeTimers();
    mockCache();
    vi.stubGlobal("fetch", vi.fn((_request, { signal }) => new Promise((_resolve, reject) => {
      signal.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")));
    })));
    const download = fetchLookupDataPack("id", { requireCache: true });
    const assertion = expect(download).rejects.toMatchObject({ code: "timeout" });
    await vi.advanceTimersByTimeAsync(60_001);
    await assertion;
  });
});

describe("lookup data-pack manifest", () => {
  it("uses bundled data in offline builds even if a CDN is configured", () => {
    for (const pack of Object.values(LOOKUP_DATA_PACKS)) {
      expect(lookupDataPackUrl(pack, "https://external.invalid/releases/build", true)).toBe(`/${pack.path}`);
      expect(lookupDataPackUrl(pack, "", true)).toBe(`/${pack.path}`);
    }
  });
  it("keeps data URLs stable across application releases so the cache survives", () => {
    const pack = LOOKUP_DATA_PACKS.ip;
    const url = lookupDataPackUrl(pack, "https://static.digiforensics.cn/releases/first");
    expect(url).toBe(`https://static.digiforensics.cn/${pack.path}`);
    expect(lookupDataPackUrl(pack, "https://static.digiforensics.cn/releases/second")).toBe(url);
    expect(lookupDataPackUrl(pack, "")).toBe(pack.upstream);
  });

  it("pins every remote pack to an immutable revision", async () => {
    const { default: manifest } = await vi.importActual<typeof import("../src/features/lookup/dataSources.json")>("../src/features/lookup/dataSources.json");
    for (const pack of Object.values(manifest)) {
      expect(pack.upstream).toMatch(/^https:\/\/(?:raw\.githubusercontent\.com\/[^/]+\/[^/]+\/|cdn\.jsdelivr\.net\/gh\/[^/]+\/[^/@]+@)[a-f0-9]{40}\//);
      expect(pack.path).toMatch(/^lookup\/[a-z0-9]+-[a-f0-9]{12}\./);
      expect(pack.sha256).toMatch(/^[a-f0-9]{64}$/);
      expect(pack.path).toContain(pack.sha256.slice(0, 12));
      expect(pack.version).toBeTruthy();
      expect(pack.source).toBeTruthy();
    }
  });

  it("explains download failures without exposing raw protocol errors", () => {
    expect(lookupDataPackMessage("lookup data pack: network", "zh")).toContain("下载失败");
    expect(lookupDataPackMessage("lookup data pack: timeout", "en")).toContain("timed out");
    expect(lookupDataPackMessage("Different error", "zh")).toBe("Different error");
  });

  it("reports current packs as on-demand before the cache exists", async () => {
    const has = vi.fn(async () => false);
    Object.defineProperty(globalThis, "caches", { configurable: true, value: { has } });
    const statuses = await inspectLookupDataPacks();
    expect(has).toHaveBeenCalledWith(LOOKUP_DATA_CACHE);
    expect(statuses.map((pack) => pack.id)).toEqual(["ip", "ip6", "phone", "id"]);
    expect(statuses.every((status) => status.cacheSupported && !status.cached)).toBe(true);
  });

  it("checks cached responses against the current manifest URLs", async () => {
    const match = vi.fn(async (url: string) => url === LOOKUP_DATA_PACKS.phone.url ? new Response(fixtures.phone) : undefined);
    const open = vi.fn(async () => ({ match }));
    Object.defineProperty(globalThis, "caches", { configurable: true, value: { has: async () => true, open } });
    const statuses = await inspectLookupDataPacks();
    expect(open).toHaveBeenCalledWith(LOOKUP_DATA_CACHE);
    expect(statuses.find((status) => status.id === "phone")?.cached).toBe(true);
    expect(statuses.filter((status) => status.id !== "phone").every((status) => !status.cached)).toBe(true);
  });
});
