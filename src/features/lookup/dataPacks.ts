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

import dataSources from "./dataSources.json";
import { sha256BytesAsync } from "../../utils/sha256";

/**
 * Static lookup packs have their own cache namespace. App-shell releases can
 * rotate independently without forcing users to download these larger packs
 * again; changing this version deliberately invalidates every lookup pack.
 */
export const LOOKUP_DATA_CACHE = "forensicspp-lookup-data-v1";

const resourceBase = (import.meta.env as { VITE_ASSET_CDN_URL?: string }).VITE_ASSET_CDN_URL;
export const offlineLookupBuild = (import.meta.env as { VITE_OFFLINE?: boolean }).VITE_OFFLINE === true;

export function lookupDataPackUrl(pack: { path: string; upstream: string }, base = resourceBase, offline = offlineLookupBuild): string {
  if (offline) return `/${pack.path}`;
  return base ? `${base.replace(/\/releases\/[^/]+$/, "")}/${pack.path}` : pack.upstream;
}

export const LOOKUP_DATA_PACKS = Object.fromEntries(Object.entries(dataSources).map(([id, pack]) => [id, {
  ...pack,
  // Content-addressed data URLs stay stable across application releases.
  url: lookupDataPackUrl(pack)
}])) as Record<keyof typeof dataSources, (typeof dataSources)[keyof typeof dataSources] & { url: string }>;

export function lookupDataPackMessage(message: string, lang: "zh" | "en"): string {
  const code = /^lookup data pack: (network|timeout|invalid|storage|unavailable|local)$/.exec(message)?.[1];
  if (!code) return message;
  const messages: Record<string, [string, string]> = {
    network: ["查询数据包下载失败，请重试；也可在设置中预先下载数据包。", "Could not download the lookup data. Retry, or download the data pack in Settings."],
    timeout: ["查询数据包下载超时，请重试。", "Lookup data download timed out. Please retry."],
    local: ["无法读取随包的数据，请完整解压离线包后重试。", "Could not read the bundled lookup data. Extract the complete offline ZIP and try again."],
    invalid: ["查询数据包未通过完整性校验，请联网重试下载。", "Lookup data failed its integrity check. Reconnect and retry the download."],
    storage: ["数据包无法保存，请检查浏览器存储空间。", "Could not save the data pack. Check browser storage space."],
    unavailable: ["浏览器暂不支持保存数据包，请直接查询或更换浏览器。", "Data-pack storage is unavailable. Run the lookup directly or use another browser."]
  };
  return messages[code][lang === "zh" ? 0 : 1];
}

export type LookupDataPackId = keyof typeof LOOKUP_DATA_PACKS;

export type LookupDataPackStatus = {
  id: LookupDataPackId;
  version: string;
  source: string;
  cached: boolean;
  cacheSupported: boolean;
  bundled?: boolean;
};

export async function inspectLookupDataPacks(): Promise<LookupDataPackStatus[]> {
  const packs = Object.entries(LOOKUP_DATA_PACKS) as Array<[LookupDataPackId, (typeof LOOKUP_DATA_PACKS)[LookupDataPackId]]>;
  if (offlineLookupBuild) {
    return packs.map(([id, pack]) => ({ id, version: pack.version, source: pack.source, cached: false, cacheSupported: false, bundled: true }));
  }
  if (typeof caches === "undefined") {
    return packs.map(([id, pack]) => ({ id, version: pack.version, source: pack.source, cached: false, cacheSupported: false }));
  }
  try {
    const cacheExists = await caches.has(LOOKUP_DATA_CACHE);
    if (!cacheExists) {
      return packs.map(([id, pack]) => ({ id, version: pack.version, source: pack.source, cached: false, cacheSupported: true }));
    }
    const cache = await caches.open(LOOKUP_DATA_CACHE);
    const statuses: LookupDataPackStatus[] = [];
    // Verify one pack at a time, so opening Settings never buffers all databases at once.
    for (const [id, pack] of packs) {
      const cached = await readCachedLookupPack(id, await cache.match(pack.url));
      statuses.push({ id, version: pack.version, source: pack.source, cached: cached !== null, cacheSupported: true });
    }
    return statuses;
  } catch {
    return packs.map(([id, pack]) => ({ id, version: pack.version, source: pack.source, cached: false, cacheSupported: false }));
  }
}

export type PackDownloadProgress = { received: number; total: number };
export class DataPackError extends Error {
  constructor(public code: "unavailable" | "network" | "invalid" | "storage" | "timeout" | "local") {
    super(`lookup data pack: ${code}`);
  }
}

/** Classic scripts can load sibling files under file:// in Chrome and Edge. */
export function loadOfflineLookupPayload(id: LookupDataPackId, signal: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(new DataPackError("local"));
    const script = document.createElement("script");
    const cleanup = () => {
      signal.removeEventListener("abort", fail);
      script.remove();
    };
    const fail = () => {
      cleanup();
      reject(new DataPackError("local"));
    };
    script.onload = () => {
      const payload = script.dataset.lookupPack;
      if (!payload) return fail();
      cleanup();
      resolve(payload);
    };
    script.onerror = fail;
    script.src = new URL(`${LOOKUP_DATA_PACKS[id].path}.js`, document.baseURI).href;
    signal.addEventListener("abort", fail, { once: true });
    document.head.append(script);
  });
}

/** Read the decoded data once and verify its pinned size and digest before use. */
export async function readLookupPack(id: LookupDataPackId, response: Response, options: {
  compressed?: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: PackDownloadProgress) => void;
} = {}) {
  const { signal, compressed, onProgress } = options;
  signal?.throwIfAborted();
  if (!response.ok || !response.body) throw new DataPackError("invalid");
  const pack = LOOKUP_DATA_PACKS[id];
  const bytes = new Uint8Array(pack.bytes);
  const stream = compressed ? response.body.pipeThrough(new DecompressionStream("gzip")) : response.body;
  const reader = stream.getReader();
  const cancel = () => { void reader.cancel().catch(() => undefined); };
  signal?.addEventListener("abort", cancel, { once: true });
  let received = 0;
  let lastProgress = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.byteLength > bytes.byteLength - received) throw new DataPackError("invalid");
      bytes.set(value, received);
      received += value.byteLength;
      const now = Date.now();
      if (received < bytes.byteLength && now - lastProgress > 100) {
        onProgress?.({ received, total: bytes.byteLength });
        lastProgress = now;
      }
    }
  } catch (caught) {
    signal?.throwIfAborted();
    if (caught instanceof DataPackError) throw caught;
    throw new DataPackError(compressed ? "invalid" : "network");
  } finally {
    signal?.removeEventListener("abort", cancel);
    cancel();
  }
  signal?.throwIfAborted();
  if (received !== bytes.byteLength) throw new DataPackError("invalid");
  const digest = await sha256BytesAsync(bytes);
  signal?.throwIfAborted();
  if (digest !== pack.sha256) throw new DataPackError("invalid");
  return bytes;
}

async function readCachedLookupPack(id: LookupDataPackId, response?: Response, signal?: AbortSignal) {
  if (!response) return null;
  try { return await readLookupPack(id, response, { signal }); }
  catch {
    signal?.throwIfAborted();
    return null;
  }
}

/** Settings and the worker share the same verified bytes and cache keys. */
export async function fetchLookupDataPack(id: LookupDataPackId, options: {
  requireCache?: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: PackDownloadProgress) => void;
} = {}) {
  options.signal?.throwIfAborted();
  if (offlineLookupBuild) throw new DataPackError("local");
  const pack = LOOKUP_DATA_PACKS[id];
  const request = new Request(pack.url, { mode: "cors", credentials: "omit" });
  let cache: Cache | null = null;
  const controller = new AbortController();
  let timedOut = false;
  const abort = () => controller.abort();
  options.signal?.addEventListener("abort", abort, { once: true });
  if (options.signal?.aborted) abort();
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, 60_000);
  let invalidCache = false;
  try {
    let cached: Response | undefined;
    try {
      if (typeof caches !== "undefined") cache = await caches.open(LOOKUP_DATA_CACHE);
      cached = await cache?.match(request);
    } catch { cache = null; }
    controller.signal.throwIfAborted();
    if (options.requireCache && !cache) throw new DataPackError("unavailable");
    const verified = await readCachedLookupPack(id, cached, controller.signal);
    if (verified) return verified;
    invalidCache = cached !== undefined;

    // Replace an invalid entry only after the new bytes have passed verification.
    const download = resourceBase ? new Request(`${request.url}.pack`, request) : request;
    const response = await fetch(download, { cache: "no-store", signal: controller.signal });
    if (!response.ok) throw new DataPackError("network");
    const bytes = await readLookupPack(id, response, {
      compressed: Boolean(resourceBase), signal: controller.signal, onProgress: options.onProgress,
    });
    if (cache) {
      try {
        await cache.put(request, new Response(bytes));
      } catch { if (options.requireCache) throw new DataPackError("storage"); }
    }
    controller.signal.throwIfAborted();
    options.onProgress?.({ received: pack.bytes, total: pack.bytes });
    return bytes;
  } catch (caught) {
    options.signal?.throwIfAborted();
    if (timedOut) throw new DataPackError("timeout");
    if (caught instanceof DataPackError && caught.code !== "network") throw caught;
    throw new DataPackError(invalidCache ? "invalid" : "network");
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", abort);
  }
}
