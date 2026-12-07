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
import { currentClockEstimate, estimateClockOffset, probeDfmClock, probeNictClock, probeNmimClock, probeNmisaClock, probeParisClock, probePtbClock, probeSiteClock, probeVslClock } from "../src/utils/clock";

const serverTime = Date.parse("2026-10-12T12:00:00Z");
const headers = new Headers({ date: new Date(serverTime).toUTCString() });

describe("advancing a clock reference", () => {
  const sample = { checkedAt: serverTime, checkedTick: 500, offsetMs: 3_000, roundTripMs: 60 };
  const maxAge = 12 * 60 * 1_000;

  it("advances a fresh remote sample using elapsed monotonic time", () => {
    expect(currentClockEstimate(sample, { wall: serverTime + 2_100, tick: 2_500 }, maxAge)).toBe(serverTime + 5_000);
  });

  it.each([
    { wall: serverTime + maxAge, tick: 500 + maxAge },
    { wall: serverTime + 61_000, tick: 1_500 },
    { wall: serverTime - 5, tick: 1_500 },
    { wall: serverTime, tick: 400 },
  ])("invalidates expired samples and clock jumps (%j)", now => {
    expect(currentClockEstimate(sample, now, maxAge)).toBeNull();
  });
});

describe("HTTP clock estimate", () => {
  it("accounts for round-trip latency when estimating clock skew", () => {
    expect(estimateClockOffset(headers, serverTime - 5_000, serverTime - 4_800, 200)).toBe(4_900);
  });
  it("rejects slow responses and computer clock jumps", () => {
    expect(() => estimateClockOffset(headers, serverTime, serverTime + 3_000, 3_000)).toThrow("unreliable");
    expect(() => estimateClockOffset(headers, serverTime, serverTime + 60_000, 200)).toThrow("unreliable");
  });
  it("rejects cached dates and missing/invalid date headers", () => {
    expect(() => estimateClockOffset(new Headers({ date: headers.get("date")!, age: "30" }), serverTime, serverTime + 100, 100)).toThrow();
    expect(() => estimateClockOffset(new Headers(), serverTime, serverTime + 100, 100)).toThrow();
    expect(() => estimateClockOffset(new Headers({ date: "invalid" }), serverTime, serverTime + 100, 100)).toThrow();
  });

  it("rejects zero-age cache hits while accepting a fresh response", () => {
    const fresh = { date: headers.get("date")!, age: "0" };
    for (const marker of [{ "cache-status": "Edge; hit; ttl=30" }, { "cf-cache-status": "HIT" }, { "x-cache": "Hit from cloudfront" }]) {
      expect(() => estimateClockOffset(new Headers({ ...fresh, ...marker }), serverTime, serverTime, 0)).toThrow();
    }
    expect(estimateClockOffset(new Headers({ ...fresh, "cache-status": "Edge; fwd=uri-miss" }), serverTime, serverTime, 0)).toBe(0);
  });
});

describe("static site clock probe", () => {
  afterEach(() => vi.unstubAllGlobals());
  const url = new URL("https://static.example/bench/clock-probe.json");

  it("tries GET at the same fixed asset when HEAD is unsupported", async () => {
    const fetchMock = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 405 }))
      .mockResolvedValueOnce(new Response('{"clock":"http-date"}', { headers: { date: new Date().toUTCString(), "content-type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    expect(await probeSiteClock(url, new AbortController().signal)).toEqual(expect.objectContaining({ checkedAt: expect.any(Number) }));
    expect(fetchMock.mock.calls.map(([target, options]) => [new URL(String(target)).pathname, options?.method, options?.cache])).toEqual([
      [url.pathname, "HEAD", "no-store"], [url.pathname, "GET", "no-store"],
    ]);
    expect(fetchMock.mock.calls[0][0]).not.toEqual(fetchMock.mock.calls[1][0]);
    expect(url.search).toBe("");
  });

  it("rejects cached headers and an HTML fallback even when both respond with a Date", async () => {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { headers: { date: new Date().toUTCString(), age: "3", "content-type": "application/json" } }))
      .mockResolvedValueOnce(new Response("<html></html>", { headers: { date: new Date().toUTCString(), "content-type": "text/html" } })));
    expect(await probeSiteClock(url, new AbortController().signal)).toBeNull();
  });
});

describe("NICT clock probe", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("uses the echoed request time and the remote clock without sending credentials", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async target => {
      const sent = Number(new URL(String(target)).search.slice(1));
      return Response.json({ it: sent, st: sent + 3 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const sample = await probeNictClock(new AbortController().signal);
    expect(sample.offsetMs).toBeGreaterThan(2_500);
    expect(sample.offsetMs).toBeLessThan(3_500);
    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining(".nict.go.jp/cgi-bin/json?"), expect.objectContaining({
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    }));
  });

  it("rejects a stale echo and responses without a valid server timestamp", async () => {
    const fetchMock = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ it: 5, st: 6 }))
      .mockImplementationOnce(async target => Response.json({ it: Number(new URL(String(target)).search.slice(1)), st: "NaN" }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(probeNictClock(new AbortController().signal)).rejects.toThrow("unreliable");
    await expect(probeNictClock(new AbortController().signal)).rejects.toThrow("unreliable");
  });
});

describe("Paris Observatory clock probe", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reads UTC epoch milliseconds without applying France's time zone", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async target => {
      const url = new URL(String(target));
      const sent = Number(url.searchParams.get("timer"));
      return new Response(`${sent} ${sent + 4_000}.5 -3600 0 3.01`, { headers: { "content-type": "text/html; charset=UTF-8" } });
    });
    vi.stubGlobal("fetch", fetchMock);

    const sample = await probeParisClock(new AbortController().signal);
    expect(sample.offsetMs).toBeGreaterThan(3_500);
    expect(sample.offsetMs).toBeLessThan(4_500);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock).toHaveBeenCalledWith(expect.stringMatching(/^https:\/\/heurelegalefrancaise\.fr\/gettime\.php\?timer=\d+$/), expect.objectContaining({
      cache: "no-store", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
    }));
  });

  it.each(["NTP:KO", "5 6 -3600 0 3.01", "<html>Unavailable</html>", "{timer} 8640000000000000 -3600 0 3.01"])(
    "rejects unreliable response %s", async body => {
      vi.stubGlobal("fetch", vi.fn<typeof fetch>().mockImplementation(async target => {
        const timer = new URL(String(target)).searchParams.get("timer") ?? "";
        return new Response(body.replace("{timer}", timer));
      }));
      await expect(probeParisClock(new AbortController().signal)).rejects.toThrow("unreliable");
    },
  );

  it("cancels the request when the caller aborts", async () => {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>().mockImplementation((_, options) => new Promise((_, reject) => {
      const signal = options!.signal!;
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    })));
    const controller = new AbortController();
    const pending = probeParisClock(controller.signal);
    controller.abort();
    await expect(pending).rejects.toHaveProperty("name", "AbortError");
  });
});

describe("NMISA clock probe", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("compares the reported UTC seconds without using South Africa's local offset", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () =>
      new Response(((Date.now() + 3_250) / 1_000).toFixed(6)));
    vi.stubGlobal("fetch", fetchMock);

    const sample = await probeNmisaClock(new AbortController().signal);
    expect(sample.offsetMs).toBeGreaterThan(2_750);
    expect(sample.offsetMs).toBeLessThan(3_750);
    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("https://time.nmisa.org/time/time.cgi?_="),
      expect.objectContaining({ cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }));
  });

  it.each([
    ["<html>Unavailable</html>", "text/html", 200],
    ["", "text/plain", 200],
    ["1.7e9", "text/plain", 200],
    ["0", "text/plain", 200],
    ["8640000000000", "text/plain", 200],
    ["1796431679.696367", "text/plain", 503],
  ])("rejects an unavailable or malformed response (%s, %s, %s)", async (body, type, status) => {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>().mockResolvedValue(new Response(body, {
      status, headers: { "content-type": type },
    })));

    await expect(probeNmisaClock(new AbortController().signal)).rejects.toThrow(/NMISA time|Web clock sample/);
  });
});

describe("NMIM clock probe", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reads UTC epoch milliseconds from the official Malaysian web clock", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => Response.json({ ms: Date.now() + 8_000 }));
    vi.stubGlobal("fetch", fetchMock);

    const sample = await probeNmimClock(new AbortController().signal);

    expect(sample.offsetMs).toBeGreaterThan(7_700);
    expect(sample.offsetMs).toBeLessThan(8_300);
    expect(fetchMock).toHaveBeenCalledWith(expect.stringMatching(/^https:\/\/mst\.sirim\.my\/timestamp\.php\?_=/),
      expect.objectContaining({ cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }));
  });

  it.each([null, {}, { ms: "1796435613689" }, { ms: 1796435613 }, { ms: -1 }, { ms: 8.64e15 }])("rejects malformed clock values (%j)", async payload => {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>().mockResolvedValue(Response.json(payload)));

    await expect(probeNmimClock(new AbortController().signal)).rejects.toThrow("Web clock sample is unreliable");
  });
});

describe("official WebSocket clock probes", () => {
  afterEach(() => vi.unstubAllGlobals());

  function mockClockSocket() {
    const socket = {
      onopen: null as (() => void) | null,
      onmessage: null as ((message: { data: string }) => void) | null,
      close: vi.fn(),
      send: vi.fn<(message: string) => void>(),
    };
    const connect = vi.fn(function () { return socket; });
    vi.stubGlobal("WebSocket", connect);
    return { socket, connect };
  }

  it.each([
    ["PTB", probePtbClock, "wss://uhr.ptb.de/time", "time"],
    ["VSL", probeVslClock, "wss://tijd.vsl.nl:8125/time", undefined],
    ["DFM", probeDfmClock, "wss://time.dfm.dk:8443/", undefined],
  ] as const)("%s uses its official clock, estimates the offset and closes after the sample", async (_, probe, url, protocol) => {
    const { socket, connect } = mockClockSocket();
    const pending = probe(new AbortController().signal);
    expect(connect).toHaveBeenCalledWith(url, protocol);
    socket.onopen?.();
    const { c } = JSON.parse(socket.send.mock.calls[0][0]);
    socket.onmessage?.({ data: JSON.stringify({ c, s: Date.now() + 4_000 }) });
    const sample = await pending;
    expect(sample.offsetMs).toBeGreaterThan(3_500);
    expect(sample.offsetMs).toBeLessThan(4_500);
    expect(sample.roundTripMs).toBeGreaterThanOrEqual(0);
    expect(socket.close).toHaveBeenCalledOnce();
  });

  it("rejects a mismatch in the echoed tick", async () => {
    const { socket } = mockClockSocket();
    const pending = probePtbClock(new AbortController().signal);
    socket.onopen?.();
    const { c } = JSON.parse(socket.send.mock.calls[0][0]);
    socket.onmessage?.({ data: JSON.stringify({ c: c - 1, s: Date.now() }) });
    await expect(pending).rejects.toThrow("unreliable");
    expect(socket.close).toHaveBeenCalledOnce();
  });

  it("closes the connection when the check is canceled", async () => {
    const { socket } = mockClockSocket();
    const controller = new AbortController();
    const pending = probePtbClock(controller.signal);
    controller.abort();
    await expect(pending).rejects.toThrow("canceled");
    expect(socket.onmessage).toBeNull();
    expect(socket.close).toHaveBeenCalledOnce();
  });
});
