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

import { describe, expect, it } from "vitest";
import { findIpv6SpecialUse, parseIpv6Address } from "../src/utils/ipv6";
import { createXdbSearch } from "../src/features/lookup/xdb";
import { launchTarget } from "../src/core/launchTarget";

describe("IPv6 lookup", () => {
  it("normalizes IPv6 hosts and recommends lookup for single or mixed addresses", () => {
    const input = "[2001:0DB8:0:0:0:0:0:0001]";
    expect(parseIpv6Address(input)?.address).toBe("2001:db8::1");
    expect(Array.from(parseIpv6Address("::ffff:192.0.2.7")!.bytes.subarray(10))).toEqual([255, 255, 192, 0, 2, 7]);
    expect(parseIpv6Address("2001::db8::1")).toBeNull();
    expect(parseIpv6Address("[::1]:80")).toBeNull();
    expect(launchTarget(input)).toBe("lookup");
    expect(launchTarget(`8.8.8.8\n${input}\n13800138000`)).toBe("lookup");
  });

  it("classifies special prefixes without treating global anycast as private", () => {
    const classify = (address: string) => findIpv6SpecialUse(parseIpv6Address(address)!.bytes);
    expect(classify("2001:1::3")).toMatchObject({ name: expect.stringContaining("Anycast"), globallyReachable: true });
    expect(classify("2001:1::ffff")).toMatchObject({ name: "IETF protocol assignments", globallyReachable: false });
    expect(classify("3fff:fff:ffff::1")?.name).toContain("RFC 9637");
    expect(classify("3fff:1000::1")).toBeUndefined();
    expect(classify("ff02::1")?.name).toBe("Multicast");
  });

  it("searches 16-byte range boundaries and rejects invalid XDB metadata", () => {
    const start = parseIpv6Address("2001:4860::4")!.bytes;
    const end = parseIpv6Address("2001:4860::8")!.bytes;
    const payload = new TextEncoder().encode("Fixture|Province|City|ISP|AA");
    const dataOffset = 256 + 65536 * 8;
    const segmentOffset = dataOffset + payload.length;
    const data = new Uint8Array(segmentOffset + 38);
    const view = new DataView(data.buffer);
    view.setUint16(0, 3, true);
    view.setUint32(8, segmentOffset, true);
    view.setUint32(12, segmentOffset, true);
    view.setUint16(16, 6, true);
    const vector = 256 + 0x2001 * 8;
    view.setUint32(vector, segmentOffset, true);
    view.setUint32(vector + 4, segmentOffset, true);
    data.set(payload, dataOffset);
    data.set(start, segmentOffset);
    data.set(end, segmentOffset + 16);
    view.setUint16(segmentOffset + 32, payload.length, true);
    view.setUint32(segmentOffset + 34, dataOffset, true);
    const search = createXdbSearch(data, 6);
    expect(search(start)).toBe("Fixture|Province|City|ISP|AA");
    expect(search(end)).toBe("Fixture|Province|City|ISP|AA");
    expect(search(parseIpv6Address("2001:4860::3")!.bytes)).toBe("");
    expect(search(parseIpv6Address("2001:4860::9")!.bytes)).toBe("");
    expect(() => createXdbSearch(data, 4)).toThrow("lookup data pack: invalid");
    view.setUint32(segmentOffset + 34, data.length, true);
    expect(() => search(start)).toThrow("lookup data pack: invalid");
  });
});
