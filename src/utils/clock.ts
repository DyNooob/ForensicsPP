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

export type ClockSample = { offsetMs: number; roundTripMs: number; checkedAt: number; checkedTick: number };
export type ClockProbe = (signal: AbortSignal) => Promise<ClockSample>;

export function currentClockEstimate(sample: ClockSample, now: { wall: number; tick: number }, maxAge: number) {
  const elapsed = now.tick - sample.checkedTick;
  const wallElapsed = now.wall - sample.checkedAt;
  if (elapsed < 0 || elapsed >= maxAge || wallElapsed < 0 || Math.abs(wallElapsed - elapsed) > 1_000) return null;
  return sample.checkedAt + elapsed + sample.offsetMs;
}

export async function probeSiteClock(url: URL, signal: AbortSignal): Promise<ClockSample | null> {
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
        const roundTripMs = checkedTick - startedTick;
        const offsetMs = estimateClockOffset(response.headers, startedAt, checkedAt, roundTripMs);
        return { offsetMs, roundTripMs, checkedAt, checkedTick };
      } finally {
        void response.body?.cancel().catch(() => {});
      }
    } catch {
      signal.throwIfAborted();
    }
  }
  return null;
}

// HTTPS JSON service used by NICT's official JST Clock.
const nictClockUrl = "https://3fe5a5f690efc790d4764f1c528a4ebb89fa4168.nict.go.jp/cgi-bin/json";

function fetchClockResponse(url: string, signal: AbortSignal) {
  return fetch(url, {
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    signal: AbortSignal.any([signal, AbortSignal.timeout(2_500)]),
  });
}

function sampleRemoteTime(sentAt: number, startedAt: number, startedTick: number): ClockSample {
  const checkedAt = Date.now();
  const checkedTick = performance.now();
  const roundTripMs = checkedTick - startedTick;
  if (!Number.isFinite(sentAt) || sentAt <= 0 || sentAt > 8.64e15 - 2_000
    || roundTripMs < 0 || roundTripMs > 2_000 || Math.abs(checkedAt - startedAt - roundTripMs) > 1_000) {
    throw new Error("Web clock sample is unreliable");
  }
  return { offsetMs: sentAt + roundTripMs / 2 - checkedAt, roundTripMs, checkedAt, checkedTick };
}

export async function probeNictClock(signal: AbortSignal): Promise<ClockSample> {
  const startedAt = Date.now();
  const startedTick = performance.now();
  const response = await fetchClockResponse(`${nictClockUrl}?${(startedAt / 1_000).toFixed(3)}`, signal);
  if (!response.ok || !/^application\/json\b/i.test(response.headers.get("content-type") ?? "")) {
    void response.body?.cancel().catch(() => {});
    throw new Error("NICT time response is unavailable");
  }

  const data: { it?: unknown; st?: unknown } | null = await response.json();
  // The service echoes the client's send time so stale responses can be rejected.
  if (typeof data?.it !== "number" || !Number.isFinite(data.it) || Math.abs(data.it * 1_000 - startedAt) > 1) {
    throw new Error("NICT time sample is unreliable");
  }
  return sampleRemoteTime(typeof data?.st === "number" ? data.st * 1_000 : NaN, startedAt, startedTick);
}

// The Paris Observatory's official web clock responds with the echoed timer,
// UTC epoch milliseconds, a time zone offset, a transition time, and a version.
export async function probeParisClock(signal: AbortSignal): Promise<ClockSample> {
  const startedAt = Date.now();
  const startedTick = performance.now();
  const response = await fetchClockResponse(`https://heurelegalefrancaise.fr/gettime.php?timer=${startedAt}`, signal);
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new Error("Paris Observatory time response is unavailable");
  }

  // The official endpoint labels its response as text/html. Validate the full
  // record as numbers and use the UTC timestamp without France's time zone offset.
  const record = /^(-?\d+)\s+(\d+(?:\.\d+)?)\s+-?\d+\s+\d+\s+\d+(?:\.\d+)*$/.exec((await response.text()).trim());
  if (!record || Number(record[1]) !== startedAt) throw new Error("Paris Observatory time sample is unreliable");
  return sampleRemoteTime(Number(record[2]), startedAt, startedTick);
}

// The NMISA public web clock returns UTC epoch seconds with fractional precision.
export async function probeNmisaClock(signal: AbortSignal): Promise<ClockSample> {
  const startedAt = Date.now();
  const startedTick = performance.now();
  const response = await fetchClockResponse(`https://time.nmisa.org/time/time.cgi?_=${Math.random()}`, signal);
  if (!response.ok || !/^text\/plain\b/i.test(response.headers.get("content-type") ?? "")) {
    void response.body?.cancel().catch(() => {});
    throw new Error("NMISA time response is unavailable");
  }

  const seconds = (await response.text()).trim();
  if (!/^\d{1,13}(?:\.\d{1,9})?$/.test(seconds)) throw new Error("NMISA time sample is unreliable");
  return sampleRemoteTime(Number(seconds) * 1_000, startedAt, startedTick);
}

// NMIM's Malaysian Standard Time web clock returns UTC epoch milliseconds.
export async function probeNmimClock(signal: AbortSignal): Promise<ClockSample> {
  const startedAt = Date.now();
  const startedTick = performance.now();
  const response = await fetchClockResponse(`https://mst.sirim.my/timestamp.php?_=${startedAt}-${startedTick.toFixed(2)}`, signal);
  if (!response.ok || !/^application\/json\b/i.test(response.headers.get("content-type") ?? "")) {
    void response.body?.cancel().catch(() => {});
    throw new Error("NMIM time response is unavailable");
  }
  const data: { ms?: unknown } | null = await response.json();
  const milliseconds = typeof data?.ms === "number" && data.ms >= Date.UTC(2000, 0, 1) ? data.ms : NaN;
  return sampleRemoteTime(milliseconds, startedAt, startedTick);
}

// These official web clocks echo the client tick and return UTC in epoch milliseconds.
async function probeWebClock(url: string, signal: AbortSignal, protocol?: string): Promise<ClockSample> {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(2_500)]);
  deadline.throwIfAborted();

  return new Promise((resolve, reject) => {
    const socket = new WebSocket(url, protocol);
    let started: { wall: number; tick: number } | undefined;
    const finish = (result: ClockSample | Error) => {
      deadline.removeEventListener("abort", abort);
      socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null;
      socket.close();
      if (result instanceof Error) reject(result);
      else resolve(result);
    };
    const abort = () => finish(new Error("Web clock request canceled or timed out"));
    const unavailable = () => finish(new Error("Web clock response is unavailable"));
    deadline.addEventListener("abort", abort, { once: true });
    socket.onerror = socket.onclose = unavailable;
    socket.onopen = () => {
      started = { wall: Date.now(), tick: performance.now() };
      try {
        socket.send(JSON.stringify({ c: started.tick }));
      } catch {
        unavailable();
      }
    };
    socket.onmessage = ({ data }) => {
      const checkedAt = Date.now();
      const checkedTick = performance.now();
      try {
        if (!started || typeof data !== "string" || data.length > 1024) throw new Error();
        const reply: { c?: unknown; s?: unknown } | null = JSON.parse(data);
        const elapsed = checkedTick - started.tick;
        if (reply?.c !== started.tick || typeof reply.s !== "number" || !Number.isFinite(reply.s)
          || reply.s <= 0 || reply.s > 8.64e15 - 2_000 || elapsed < 0 || elapsed > 2_000
          || Math.abs(checkedAt - started.wall - elapsed) > 1_000) throw new Error();
        finish({ offsetMs: reply.s + elapsed / 2 - checkedAt, roundTripMs: elapsed, checkedAt, checkedTick });
      } catch {
        finish(new Error("Web clock sample is unreliable"));
      }
    };
  });
}

export const probePtbClock: ClockProbe = signal => probeWebClock("wss://uhr.ptb.de/time", signal, "time");
export const probeVslClock: ClockProbe = signal => probeWebClock("wss://tijd.vsl.nl:8125/time", signal);
export const probeDfmClock: ClockProbe = signal => probeWebClock("wss://time.dfm.dk:8443/", signal);
