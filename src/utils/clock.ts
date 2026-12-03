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

/** HTTP Date is an estimate, usable only with a fresh and reasonably fast sample. */
export function estimateClockOffset(headers: Pick<Headers, "get">, startedAt: number, endedAt: number, elapsed: number) {
  const date = headers.get("date");
  const serverTime = date ? Date.parse(date) : NaN;
  const age = headers.get("age");
  const cached = (age !== null && !/^0+$/.test(age.trim()))
    || /;\s*hit(?:\s*=\s*\?1)?\s*(?=[;,]|$)/i.test(headers.get("cache-status") ?? "")
    || ["cf-cache-status", "x-cache", "x-cache-status", "x-vercel-cache"].some((name) =>
      /\b(?:hit|stale|updating)\b/i.test(headers.get(name) ?? ""));
  if (!Number.isFinite(serverTime) || !Number.isFinite(elapsed) || elapsed < 0 || elapsed > 2_000
    || Math.abs(endedAt - startedAt - elapsed) > 1_000 || cached) {
    throw new Error("Server time sample is unavailable or unreliable");
  }
  return serverTime + elapsed / 2 - endedAt;
}

export type SiteClockSample = { offsetMs: number; checkedAt: number; checkedTick: number };

export async function probeSiteClock(url: URL, signal: AbortSignal): Promise<SiteClockSample | null> {
  for (const method of ["HEAD", "GET"]) {
    signal.throwIfAborted();
    const target = new URL(url);
    const startedAt = Date.now();
    const startedTick = performance.now();
    target.searchParams.set("_", `${startedAt}-${startedTick.toFixed(2)}-${method}`);
    try {
      const response = await fetch(target, {
        method, cache: "no-store", credentials: "same-origin", redirect: "error",
        signal: AbortSignal.any([signal, AbortSignal.timeout(2_500)]),
      });
      const checkedAt = Date.now();
      const checkedTick = performance.now();
      try {
        if (!response.ok || !/^application\/json\b/i.test(response.headers.get("content-type") ?? "")) continue;
        const offsetMs = estimateClockOffset(response.headers, startedAt, checkedAt, checkedTick - startedTick);
        return { offsetMs, checkedAt, checkedTick };
      } finally {
        void response.body?.cancel().catch(() => {});
      }
    } catch {
      signal.throwIfAborted();
    }
  }
  return null;
}
