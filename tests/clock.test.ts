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
import { estimateClockOffset, probeSiteClock } from "../src/utils/clock";

const serverTime = Date.parse("2026-10-12T12:00:00Z");
const headers = new Headers({ date: new Date(serverTime).toUTCString() });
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
