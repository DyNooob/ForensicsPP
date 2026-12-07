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

// Development sentinel only. scripts/finalize-dist.mjs rewrites this at build
// time to `forensicspp-v<package version>-<asset fingerprint>`, and
// scripts/verify-dist.mjs fails the build if it was not rewritten. Never
// hardcode a release version here: a stale literal would make the source SW
// share a cache namespace with a shipped build.
const CACHE_VERSION = "forensicspp-dev";
// Build-time list of the entry JS, modulepreloads and CSS required to boot.
const BUILD_ASSETS = [];
const PERSISTENT_CACHE_PREFIXES = ["forensicspp-data-", "forensicspp-lookup-data-"];
const CORE_ASSETS = [
  "./",
  "./index.html",
  "./legal.html",
  "./404.html",
  "./favicon.svg",
  "./og-image.png",
  "./site.webmanifest",
  "./robots.txt",
  "./sitemap.xml"
];
const JAVASCRIPT_MIME_TYPES = new Set([
  "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript",
  "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
  "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
  "text/x-ecmascript", "text/x-javascript"
]);
// NOTE: The CyberChef static bundle (~12MB+) is intentionally NOT pre-cached here.
// It is loaded on demand (runtime cache) only when the user opens the CyberChef tool,
// keeping first-paint fast. See src/tools/CyberChefTool.tsx.

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const urls = new Set([...CORE_ASSETS, ...BUILD_ASSETS].map(path => new URL(path, self.registration.scope).href));
    const existing = (await caches.keys()).includes(CACHE_VERSION);
    const cache = await caches.open(CACHE_VERSION);
    const results = await Promise.allSettled(Array.from(urls, async (href) => {
      const url = new URL(href);
      const response = await fetch(href, { cache: "reload" });
      const expected = assetType(url) ?? (/\/$|\.html$/i.test(url.pathname) ? "html" : null);
      if (!response.ok || (expected && !matchesType(response, expected))) throw new Error(`Could not cache application resource: ${url.pathname}`);
      await cache.put(href, response);
    }));
    const failure = results.find(result => result.status === "rejected");
    if (failure) {
      if (!existing) await caches.delete(CACHE_VERSION);
      throw failure.reason;
    }
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => {
        const previous = previousBuildCache(keys);
        return Promise.all(keys
          .filter((key) => key.startsWith("forensicspp-") && key !== CACHE_VERSION && key !== previous)
          .filter((key) => !PERSISTENT_CACHE_PREFIXES.some((prefix) => key.startsWith(prefix)))
          .map((key) => caches.delete(key)));
      })
      .then(() => self.clients.claim())
  );
});

function failureResponse(status = 504) {
  return new Response(status === 502 ? "Runtime asset returned an unexpected content type" : "Service temporarily unavailable", {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
  });
}

// A content hash identifies immutable bytes, so a cached build asset never
// needs a network round trip. Unversioned files still use network-first.
function isCdnVendorAsset(url) {
  const allAssets = BUILD_ASSETS.some((asset) => /\/releases\/[^/]+\/assets\//.test(asset));
  const resourcePattern = allAssets ? /\/assets\/[^/]+\.(?:js|css|wasm)$/ : /\/assets\/vendor-[\w-]+\.(?:js|css)$/;
  if (!resourcePattern.test(url.pathname)) return false;
  return BUILD_ASSETS.some((asset) => {
    const bootstrap = new URL(asset, self.registration.scope);
    return bootstrap.origin !== self.location.origin && bootstrap.origin === url.origin &&
      resourcePattern.test(bootstrap.pathname) &&
      bootstrap.pathname.slice(0, bootstrap.pathname.lastIndexOf("/") + 1) === url.pathname.slice(0, url.pathname.lastIndexOf("/") + 1);
  });
}

function assetType(url) {
  const sameOrigin = url.origin === self.location.origin;
  const localAsset = sameOrigin && ["assets/", "cyberchef/"].some(path => url.pathname.startsWith(new URL(path, self.registration.scope).pathname));
  return localAsset || isCdnVendorAsset(url) ? /\.(js|css|wasm)$/i.exec(url.pathname)?.[1].toLowerCase() : null;
}

function matchesType(response, expected) {
  if (response?.status !== 200) return false;
  const mime = response.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase();
  if (expected === "js") return JAVASCRIPT_MIME_TYPES.has(mime);
  return mime === ({ css: "text/css", wasm: "application/wasm", html: "text/html" })[expected];
}

function isImmutableAsset(url, type) {
  return Boolean(type) && /-[\w-]{8}\.(?:js|css|wasm)$/i.test(url.pathname);
}

function shouldRefreshAsset(request, response, type) {
  if (!type || request.cache === "reload" || request.cache === "no-store") return false;
  if (/\bno-store\b/i.test(response.headers.get("Cache-Control") ?? "")) return false;
  return response.status === 404 || response.status === 410 || (response.ok && !matchesType(response, type));
}

function previousBuildCache(keys) {
  return keys.filter(key => key !== CACHE_VERSION && /^forensicspp-v\d/.test(key)).at(-1);
}

async function cachedResponse(cache, request, type) {
  const response = await cache.match(request);
  if (!response || !type || matchesType(response, type)) return response;
  await cache.delete(request).catch(() => undefined);
  return undefined;
}

async function cachedAsset(cache, request, type, immutable) {
  const current = await cachedResponse(cache, request, type);
  if (current || !immutable) return current;
  const url = new URL(typeof request === "string" ? request : request.url);
  // A resource-CDN build can replace a same-origin worker with a bridge at the same URL.
  if (url.origin === self.location.origin && /\.worker-[\w-]{8}\.js$/i.test(url.pathname)) return undefined;
  const previous = previousBuildCache(await caches.keys());
  if (previous) return cachedResponse(await caches.open(previous), request, type);
}

// A cached app shell is only worth serving offline when every build asset it
// references can still be replayed from cache. After a rebuild the shell held in
// cache may point at content hashes that no longer exist on disk or on the
// network; serving it then paints a page that can never boot and answers each
// dead chunk with a synthetic 504. Refusing the unbootable shell surfaces one
// honest offline response instead of a broken app.
async function bootableShell(cache) {
  const shellUrl = new URL("./index.html", self.registration.scope).href;
  const shell = await cachedResponse(cache, shellUrl, "html");
  if (!shell) return undefined;
  let html;
  try {
    html = await shell.clone().text();
  } catch {
    return undefined;
  }
  const pattern = /(?:src|href)="([^"]*assets\/[^"]+\.(?:js|css))"/g;
  const markup = html.replace(/(<script\b[^>]*>)[\s\S]*?<\/script>/gi, "$1</script>");
  const references = new Set(Array.from(markup.matchAll(pattern), match => match[1]));
  if (!references.size && !/<script\b[^>]*\btype="module"[^>]*>\s*[^<\s]/i.test(html)) return undefined;
  for (const reference of references) {
    const url = new URL(reference, shellUrl);
    const type = assetType(url);
    if (!type || !(await cachedAsset(cache, url.href, type, isImmutableAsset(url, type)))) return undefined;
  }
  return shell;
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET" || request.headers?.has("range")) return;

  const url = new URL(request.url);
  const clockProbe = new URL("./clock-probe.json", self.registration.scope);
  if (url.origin === clockProbe.origin && url.pathname === clockProbe.pathname) return;
  // Only the resource CDN directory declared by this build may enter the cache.
  // Lookup data packs and unrelated external requests keep their own handling.
  if (url.origin !== self.location.origin && !isCdnVendorAsset(url)) return;

  const embeddedDocument = url.pathname.startsWith(new URL("./cyberchef/", self.registration.scope).pathname);
  if (request.mode === "navigate" && !embeddedDocument) {
    event.respondWith(
      (async () => {
        let timer;
        const cachedPage = async () => {
          const cache = await caches.open(CACHE_VERSION);
          const document = ["legal.html", "404.html"].map(path => new URL(path, self.registration.scope)).find(path => path.pathname === url.pathname);
          return document ? cachedResponse(cache, document.href, "html") : bootableShell(cache);
        };
        try {
          const network = fetch(request).catch(() => null);
          const response = await Promise.race([
            network,
            new Promise((resolve) => { timer = setTimeout(resolve, 3000); })
          ]);
          // A healthy response must not wait for CacheStorage to read or validate the fallback.
          if (response && response.status < 500 && response.status !== 429 && response.status !== 408) return response;
          const shell = await cachedPage().catch(() => undefined);
          return shell || response || (await network) || failureResponse();
        } catch (networkError) {
          return (await cachedPage().catch(() => undefined)) || failureResponse();
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      })()
    );
    return;
  }

  // Reuse immutable build assets immediately. All other URLs remain
  // network-first with an offline fallback in this build's cache.
  const type = assetType(url);
  const immutable = isImmutableAsset(url, type);
  const cached = async () => {
    try { return await cachedAsset(await caches.open(CACHE_VERSION), request, type, immutable); }
    catch { return undefined; }
  };
  event.respondWith(
    (async () => {
      if (immutable) {
        const response = await cached();
        if (response?.ok) return response;
      }
      let response;
      try {
        response = await fetch(request);
        if (shouldRefreshAsset(request, response, type)) {
          response = await fetch(request, { cache: "reload" }).catch(() => response);
        }
      } catch {
        return (await cached()) || failureResponse();
      }
      if (type && !matchesType(response, type)) {
        const fallback = immutable ? undefined : await cached();
        return fallback || (response.ok ? failureResponse(502) : response);
      }
      if (response.status === 200) {
        const copy = response.clone();
        const save = caches.open(CACHE_VERSION)
          .then((cache) => cache.put(request, copy))
          .catch(() => undefined);
        event.waitUntil(save);
      }
      return response;
    })()
  );
});
