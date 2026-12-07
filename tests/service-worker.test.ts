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

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { describe, expect, it, vi } from "vitest";
import cyberChef from "../src/config/cyberchef.json";

const projectRoot = join(__dirname, "..");
const serviceWorkerSource = readFileSync(join(projectRoot, "public/sw.js"), "utf8");
const registrationSource = readFileSync(join(projectRoot, "src/app/useServiceWorker.ts"), "utf8");

const SCOPE = "http://127.0.0.1:4173/";

type FetchListener = (event: unknown) => void;

function contentType(url: string): string {
  const path = new URL(url, SCOPE).pathname;
  if (path.endsWith(".js")) return "text/javascript";
  if (path.endsWith(".css")) return "text/css";
  if (path.endsWith(".wasm")) return "application/wasm";
  return /\/$|\.html$/.test(path) ? "text/html" : "text/plain";
}

class FakeCache {
  private readonly entries = new Map<string, Response>();

  private static key(input: unknown): string {
    return typeof input === "string" ? input : String((input as { url: string }).url);
  }

  async match(input: unknown): Promise<Response | undefined> {
    return this.entries.get(FakeCache.key(input))?.clone();
  }

  async put(input: unknown, response: Response): Promise<void> {
    this.entries.set(FakeCache.key(input), response);
  }

  async delete(input: unknown): Promise<boolean> {
    return this.entries.delete(FakeCache.key(input));
  }

  seed(url: string, body: string, mime = contentType(url)): void {
    this.entries.set(new URL(url, SCOPE).href, new Response(body, { headers: { "Content-Type": mime } }));
  }
}

/**
 * Evaluates public/sw.js against a stubbed Service Worker global scope and
 * returns the registered fetch listener plus the cache it writes through, so the
 * offline fallback can be exercised for real instead of pattern-matched.
 */
function loadServiceWorker(options: { online?: boolean; cacheUnavailable?: boolean; writeFailure?: boolean; fetch?: (request: string | { url: string }) => Promise<Response>; bootstrap?: string[] } = {}) {
  const cache = new FakeCache();
  const caches = new Map([["forensicspp-dev", cache]]);
  const openCache = (key: string) => {
    let stored = caches.get(key);
    if (!stored) {
      stored = new FakeCache();
      caches.set(key, stored);
    }
    return stored;
  };
  const listeners = new Map<string, FetchListener>();
  if (options.writeFailure) cache.put = async () => { throw new Error("quota exceeded"); };
  const sandbox = {
    self: {
      addEventListener: (type: string, listener: FetchListener) => listeners.set(type, listener),
      location: { origin: "http://127.0.0.1:4173" },
      registration: { scope: SCOPE },
      skipWaiting: () => undefined,
      clients: { claim: () => undefined }
    },
    caches: {
      open: async (key: string) => { if (options.cacheUnavailable) throw new Error("cache unavailable"); return openCache(key); },
      keys: async () => [...caches.keys()],
      delete: async (key: string) => caches.delete(key)
    },
    // Offline: every network attempt rejects, which is exactly the state that
    // produced the reported synthetic 504 storm.
    fetch: options.fetch ?? (async (input: string | { url: string }) => {
      if (options.online) return new Response("network response", { headers: { "Content-Type": contentType(typeof input === "string" ? input : input.url) } });
      throw new TypeError("Failed to fetch");
    }),
    setTimeout,
    clearTimeout,
    Response,
    URL,
    console
  };
  runInNewContext(serviceWorkerSource.replace("const BUILD_ASSETS = [];", `const BUILD_ASSETS = ${JSON.stringify(options.bootstrap ?? [])};`), sandbox);
  const fetchListener = listeners.get("fetch");
  if (!fetchListener) throw new Error("sw.js registered no fetch listener");
  const runLifecycle = (type: string) => new Promise<void>((resolve, reject) => listeners.get(type)?.({
    waitUntil: (promise: Promise<void>) => promise.then(resolve, reject)
  }));
  return {
    cache, caches, openCache,
    install: () => runLifecycle("install"),
    activate: () => runLifecycle("activate"),
    dispatchFetch: (request: unknown) =>
      new Promise<Response>((resolve, reject) => {
        let settled = false;
        fetchListener({
          request,
          waitUntil: (promise: Promise<unknown>) => { void promise.catch(reject); },
          respondWith: (value: Promise<Response> | Response) => {
            settled = true;
            Promise.resolve(value).then(resolve, reject);
          }
        });
        if (!settled) reject(new Error("sw.js did not respond to the request"));
      })
  };
}

const navigateRequest = {
  method: "GET",
  url: SCOPE,
  mode: "navigate",
  destination: "document"
};

describe("service worker cache version contract", () => {
  it("keeps the marker that scripts/finalize-dist.mjs rewrites at build time", () => {
    expect(/const CACHE_VERSION = "[^"]+";/.test(serviceWorkerSource)).toBe(true);
  });

  it("never hardcodes a release version in the source sentinel", () => {
    const declared = /const CACHE_VERSION = "([^"]+)";/.exec(serviceWorkerSource)?.[1];
    expect(declared).toBeTruthy();
    // A literal release version here would let the source SW share a cache
    // namespace with a shipped build and replay its chunks.
    expect(declared).not.toMatch(/^forensicspp-v\d/);
    // The activate handler purges by this prefix, so the sentinel must keep it.
    expect(declared?.startsWith("forensicspp-")).toBe(true);
  });

  it("preserves versioned data packs when the app-shell cache rotates", () => {
    expect(serviceWorkerSource).toContain('"forensicspp-lookup-data-"');
    expect(serviceWorkerSource).toContain("!PERSISTENT_CACHE_PREFIXES.some");
  });
});

describe("service worker offline shell fallback", () => {
  it("returns a healthy navigation even when reading the fallback cache has stalled", async () => {
    const { cache, dispatchFetch } = loadServiceWorker({ online: true });
    let resumeCache: (() => void) | undefined;
    const waiting = new Promise<undefined>(resolve => { resumeCache = () => resolve(undefined); });
    cache.match = () => waiting;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const navigation = dispatchFetch(navigateRequest);
    try {
      const result = await Promise.race([
        navigation.then(response => response.text()),
        new Promise(resolve => { timer = setTimeout(() => resolve("still waiting"), 200); }),
      ]);
      expect(result).toBe("network response");
    } finally {
      clearTimeout(timer);
      resumeCache?.();
      await navigation;
    }
  });

  it("leaves query-busted clock requests to the network without caching them", async () => {
    const { dispatchFetch } = loadServiceWorker();
    await expect(dispatchFetch({ ...navigateRequest, url: `${SCOPE}clock-probe.json?_=sample`, mode: "same-origin" }))
      .rejects.toThrow("did not respond");
  });

  it("replays an embedded CyberChef document and never substitutes the workbench", async () => {
    const { cache, dispatchFetch } = loadServiceWorker();
    cache.seed("./index.html", "<title>Forensics++</title>");
    const request = { ...navigateRequest, url: new URL(cyberChef.entry, SCOPE).href };
    expect((await dispatchFetch(request)).status).toBe(504);
    cache.seed(cyberChef.entry, "<title>CyberChef</title>");
    expect(await (await dispatchFetch(request)).text()).toBe("<title>CyberChef</title>");
  });
  it("serves the cached shell offline when every asset it references is replayable", async () => {
    const { cache, dispatchFetch } = loadServiceWorker();
    cache.seed(
      "./index.html",
      '<script type="module" src="./assets/index-a-hDq85W.js"></script>' +
        '<link rel="stylesheet" href="./assets/index-BR9Bo5zW.css">'
    );
    cache.seed("./assets/index-a-hDq85W.js", "//entry");
    cache.seed("./assets/index-BR9Bo5zW.css", "/*css*/");

    const response = await dispatchFetch(navigateRequest);
    expect(response.status).toBe(200);
    await expect(response.clone().text()).resolves.toContain("index-a-hDq85W.js");
  });

  it("refuses a cached shell that points at chunks from a build that no longer exists", async () => {
    const { cache, dispatchFetch } = loadServiceWorker();
    // Exactly the reported failure: the shell survives in cache but its entry
    // chunk hash is dead, so booting it only yields synthetic 504s per chunk.
    cache.seed("./index.html", '<script type="module" src="./assets/index-M6rkVCJp.js"></script>');

    const response = await dispatchFetch(navigateRequest);
    expect(response.status).toBe(504);
    expect(response.headers.get("content-type")).toContain("text/plain");
  });

  it("answers a missing asset with a neutral offline response instead of hanging", async () => {
    const { dispatchFetch } = loadServiceWorker();
    const response = await dispatchFetch({
      method: "GET",
      url: `${SCOPE}assets/index-M6rkVCJp.js`,
      mode: "cors",
      destination: "script"
    });
    expect(response.status).toBe(504);
  });

  it("replays the cached legal document and does not replace it with the workbench shell", async () => {
    const { cache, dispatchFetch } = loadServiceWorker();
    cache.seed("./legal.html", "<title>Terms of use</title>");
    const result = await dispatchFetch({ ...navigateRequest, url: `${SCOPE}legal.html?lang=en` });
    expect(await result.text()).toBe("<title>Terms of use</title>");
  });

  it("uses a bootable cached shell during a temporary HTTP outage", async () => {
    const { cache, dispatchFetch } = loadServiceWorker({ fetch: async () => new Response("upstream down", { status: 503 }) });
    cache.seed("./index.html", '<script type="module" src="./assets/index-12345678.js"></script>');
    cache.seed("./assets/index-12345678.js", "// cached entry");
    expect((await dispatchFetch(navigateRequest)).status).toBe(200);
    cache.seed("./assets/index-12345678.js", "<html>Missing file</html>", "text/html");
    expect((await dispatchFetch(navigateRequest)).status).toBe(503);
  });
});

describe("service worker registration gate", () => {
  it("registers only for production bundles", () => {
    expect(registrationSource).toContain("import.meta.env.PROD");
    const registerIndex = registrationSource.indexOf("serviceWorker.register");
    const gateIndex = registrationSource.indexOf("import.meta.env.PROD");
    expect(gateIndex).toBeGreaterThan(-1);
    expect(registerIndex).toBeGreaterThan(gateIndex);
  });

  it("drops leftover dev registrations so a stale cache cannot keep booting", () => {
    expect(registrationSource).toContain("getRegistrations");
    expect(registrationSource).toContain("unregister");
  });
});

describe("service worker degraded storage", () => {
  const assetRequest = { method: "GET", url: `${SCOPE}assets/entry.js`, mode: "cors", destination: "script" };

  it("returns successful network data when CacheStorage is unavailable", async () => {
    const { dispatchFetch } = loadServiceWorker({ online: true, cacheUnavailable: true });
    const response = await dispatchFetch(assetRequest);
    expect(response.status).toBe(200);
    await expect(response.text()).resolves.toBe("network response");
  });

  it("does not discard network data when a cache write exceeds quota", async () => {
    const { dispatchFetch } = loadServiceWorker({ online: true, writeFailure: true });
    const response = await dispatchFetch(assetRequest);
    await expect(response.text()).resolves.toBe("network response");
  });

  it("answers offline navigation even when cache access is blocked", async () => {
    const { dispatchFetch } = loadServiceWorker({ cacheUnavailable: true });
    expect((await dispatchFetch(navigateRequest)).status).toBe(504);
  });

  it("pre-caches the application shell during installation", async () => {
    const { cache, install } = loadServiceWorker({ online: true });
    await install();
    expect(await cache.match(`${SCOPE}index.html`)).toBeTruthy();
    expect(serviceWorkerSource).toContain("...BUILD_ASSETS");
  });
});

describe("service worker runtime asset integrity", () => {
  it("rejects an HTML fallback and can load the real module as soon as it becomes available", async () => {
    const url = `${SCOPE}assets/Tool-12345678.js`;
    const fetch = vi.fn()
      .mockResolvedValueOnce(new Response("<html>SPA fallback</html>", { headers: { "Content-Type": "text/html", "Cache-Control": "no-store" } }))
      .mockResolvedValueOnce(new Response("export const result = 42", { headers: { "Content-Type": "text/javascript; charset=utf-8" } }));
    const { cache, dispatchFetch } = loadServiceWorker({ fetch });
    cache.seed(url, "<html>Leftover fallback from old worker</html>", "text/html");
    const request = { method: "GET", url, mode: "cors" };

    expect((await dispatchFetch(request)).status).toBe(502);
    expect(await cache.match(url)).toBeUndefined();
    expect(await (await dispatchFetch(request)).text()).toBe("export const result = 42");
    expect(await (await dispatchFetch(request)).text()).toBe("export const result = 42");
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("bypasses the HTTP cache when it replays a negative asset response", async () => {
    const url = `${SCOPE}assets/Tool-12345678.js`;
    const fetch = vi.fn()
      .mockResolvedValueOnce(new Response("not found", { status: 404, headers: { "Cache-Control": "public, max-age=3600" } }))
      .mockResolvedValueOnce(new Response("export const restored = true", { headers: { "Content-Type": "application/javascript" } }));
    const { dispatchFetch } = loadServiceWorker({ fetch });
    const request = { method: "GET", url, mode: "cors" };
    expect(await (await dispatchFetch(request)).text()).toBe("export const restored = true");
    expect(fetch.mock.calls).toEqual([[request], [request, { cache: "reload" }]]);
  });

  it("keeps the last build's immutable modules for open tabs without using its shell", async () => {
    const { cache, openCache, caches, activate, dispatchFetch } = loadServiceWorker();
    openCache("forensicspp-v1.0.1-older").seed("./assets/Tool-11111111.js", "// older build");
    const previous = openCache("forensicspp-v1.0.2-previous");
    const oldChunk = `${SCOPE}assets/Tool-22222222.js`;
    previous.seed(oldChunk, "export const version = 'previous'");
    previous.seed("./index.html", '<script type="module" src="./assets/Tool-22222222.js"></script>');
    openCache("forensicspp-lookup-data-test");
    await activate();

    expect([...caches.keys()]).toEqual(["forensicspp-dev", "forensicspp-v1.0.2-previous", "forensicspp-lookup-data-test"]);
    const response = await dispatchFetch({ method: "GET", url: oldChunk, mode: "cors" });
    expect(await response.text()).toBe("export const version = 'previous'");
    expect((await dispatchFetch(navigateRequest)).status).toBe(504);
    cache.seed("./index.html", '<script type="module" src="./assets/Tool-22222222.js"></script>');
    expect((await dispatchFetch(navigateRequest)).status).toBe(200);
  });

  it("loads current same-origin worker bridges even when a previous build cached the same URL", async () => {
    const url = `${SCOPE}assets/image.worker-12345678.js`;
    const fetch = vi.fn(async () => new Response("import 'https://cdn.example/current.js'", { headers: { "Content-Type": "text/javascript" } }));
    const { openCache, dispatchFetch } = loadServiceWorker({ fetch });
    openCache("forensicspp-v1.0.2-previous").seed(url, "// previous local worker");
    const response = await dispatchFetch({ method: "GET", url, mode: "cors" });
    expect(await response.text()).toContain("current.js");
    expect(fetch).toHaveBeenCalledOnce();
  });

  it("does not install an incomplete bootstrap or cache a partial asset response", async () => {
    const path = "./assets/Entry-12345678.js";
    const { caches, dispatchFetch, install } = loadServiceWorker({
      bootstrap: [path],
      fetch: async (request) => new Response("<html>Not an entry module</html>", {
        headers: { "Content-Type": typeof request === "string" ? "text/html" : "text/javascript", "Cache-Control": "no-store" },
        status: typeof request === "string" ? 200 : 206
      })
    });
    caches.delete("forensicspp-dev");
    await expect(install()).rejects.toThrow("Could not cache application resource: /assets/Entry-12345678.js");
    expect(caches.has("forensicspp-dev")).toBe(false);
    await expect(dispatchFetch({ method: "GET", url: new URL(path, SCOPE).href, headers: new Headers({ Range: "bytes=0-3" }) })).rejects.toThrow("did not respond");
    expect((await dispatchFetch({ method: "GET", url: new URL(path, SCOPE).href })).status).toBe(502);
  });
});

describe("service worker slow network", () => {
  it("replays full CDN modules and WASM only inside the declared release", async () => {
    const base = "https://static.digiforensics.cn/releases/build123";
    const fetch = vi.fn(() => new Promise<Response>(() => {}));
    const { cache, dispatchFetch } = loadServiceWorker({ bootstrap: [`${base}/assets/index-aB12_cd3.js`], fetch });
    for (const path of ["ImageTool-aB12_cd3.js", "yara_x-aB12_cd3.wasm"]) {
      const url = `${base}/assets/${path}`;
      cache.seed(url, "cached resource");
      expect(await (await dispatchFetch({ method: "GET", url, mode: "cors" })).text()).toBe("cached resource");
    }
    expect(fetch).not.toHaveBeenCalled();
    await expect(dispatchFetch({ method: "GET", url: "https://static.digiforensics.cn/releases/other/assets/index-aB12_cd3.js", mode: "cors" })).rejects.toThrow("did not respond");
  });

  it("replays lazy vendor modules only from the CDN declared by this build", async () => {
    const base = "https://static.digiforensics.cn";
    const fetch = vi.fn(() => new Promise<Response>(() => {}));
    const { cache, dispatchFetch } = loadServiceWorker({ bootstrap: [`${base}/assets/vendor-react-aB12_cd3.js`], fetch });
    const url = `${base}/assets/vendor-jsqr-aB12_cd3.js`;
    cache.seed(url, "cached CDN module");
    expect(await (await dispatchFetch({ method: "GET", url, mode: "cors" })).text()).toBe("cached CDN module");
    expect(fetch).not.toHaveBeenCalled();
    for (const url of ["https://other.example/assets/vendor-jsqr-aB12_cd3.js", `${base}/data/areas.json`, `${base}/other/assets/vendor-jsqr-aB12_cd3.js`]) {
      await expect(dispatchFetch({ method: "GET", url, mode: "cors" })).rejects.toThrow("did not respond");
    }
  });

  it("uses cached content-hashed assets without waiting for the network", async () => {
    const fetch = vi.fn(() => new Promise<Response>(() => {}));
    const { cache, dispatchFetch } = loadServiceWorker({ fetch });
    cache.seed("./assets/image.worker-aB12_cd3.js", "cached worker");
    const response = await dispatchFetch({ method: "GET", url: `${SCOPE}assets/image.worker-aB12_cd3.js`, mode: "cors" });
    expect(await response.text()).toBe("cached worker");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("still refreshes unversioned assets from the network", async () => {
    const { cache, dispatchFetch } = loadServiceWorker({ online: true });
    cache.seed("./cyberchef/assets/main.js", "old vendor code");
    const response = await dispatchFetch({ method: "GET", url: `${SCOPE}cyberchef/assets/main.js`, mode: "cors" });
    expect(await response.text()).toBe("network response");
  });

  it("boots a complete cached shell after three seconds of stalled networking", async () => {
    vi.useFakeTimers();
    try {
      const { cache, dispatchFetch } = loadServiceWorker({ fetch: () => new Promise<Response>(() => {}) });
      cache.seed("./index.html", '<script src="/assets/index-aB12_cd3.js"></script>');
      cache.seed("./assets/index-aB12_cd3.js", "cached entry");
      const pending = dispatchFetch(navigateRequest);
      await vi.advanceTimersByTimeAsync(3000);
      expect(await (await pending).text()).toContain("index-aB12_cd3.js");
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not interrupt first visits without a complete cached shell", async () => {
    const { dispatchFetch } = loadServiceWorker({ online: true });
    expect(await (await dispatchFetch(navigateRequest)).text()).toBe("network response");
  });
});
