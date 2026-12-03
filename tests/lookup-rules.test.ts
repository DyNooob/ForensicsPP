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
import {
  calculateChineseIdCheckCode,
  cardNetwork,
  detectLookupKind,
  luhnCheck,
  parseIpv4,
  splitLookupInput,
  validateChineseId,
  validatePhone
} from "../src/features/lookup/rules";
import { findIpv4SpecialUse } from "../src/utils/ipv4";

describe("lookup rules", () => {
  it("validates GB 11643 checksums and dates", () => {
    const valid = validateChineseId("11010519491231002X");
    expect(valid.valid).toBe(true);
    expect(valid.birthDate).toBe("1949-12-31");
    expect(valid.gender).toBe("female");
    expect(calculateChineseIdCheckCode("11010519491231002")).toBe("X");
    expect(validateChineseId("11010519490231002X").reason).toBe("invalid-birth-date");
    expect(validateChineseId("110105194912310021").reason).toBe("invalid-checksum");
  });

  it("converts valid legacy 15-digit IDs", () => {
    const result = validateChineseId("130503670401001");
    expect(result.valid).toBe(true);
    expect(result.legacy).toBe(true);
    expect(result.normalized).toMatch(/^13050319670401001[\dX]$/);
  });

  it("validates mobile and card-number rules", () => {
    expect(validatePhone("+86 138-0013-8000")).toEqual({ normalized: "13800138000", valid: true });
    expect(luhnCheck("4111 1111 1111 1111").valid).toBe(true);
    expect(luhnCheck("4111 1111 1111 1112").valid).toBe(false);
    expect(cardNetwork("6222021001116240533")).toBe("UnionPay");
    expect(cardNetwork("4111111111111111")).toBe("Visa");
  });

  it("detects lookup kinds and special IPv4 ranges", () => {
    expect(detectLookupKind("192.168.1.1").kind).toBe("ip");
    expect(detectLookupKind("13800138000").kind).toBe("phone");
    expect(detectLookupKind("11010519491231002X").kind).toBe("id");
    expect(detectLookupKind("4111111111111111").kind).toBe("bank");
    const privateIp = parseIpv4("192.168.1.1");
    expect(privateIp && findIpv4SpecialUse(privateIp)?.name).toContain("Private");
    const anycast = parseIpv4(" \u200B192.0.0.9 ");
    expect(anycast && findIpv4SpecialUse(anycast)).toEqual({ name: "Port Control Protocol Anycast", globallyReachable: true });
    const documentation = parseIpv4("203.0.113.8");
    expect(documentation && findIpv4SpecialUse(documentation)).toEqual({ name: "Documentation (TEST-NET-3)", globallyReachable: false });
    expect(parseIpv4("01.2.3.4")).toBeNull();
  });

  it("recognizes card numbers that share an ID length", () => {
    expect(detectLookupKind(" \u200B378282246310005 ")).toEqual({ kind: "bank", reason: "card-checksum" });
    expect(detectLookupKind("3782 822463 10005")).toEqual({ kind: "bank" });
    expect(detectLookupKind("620000000000000005")).toEqual({ kind: "bank", reason: "card-checksum" });
    expect(detectLookupKind("622305000000000004")).toEqual({ kind: "id", reason: "check-card-bin" });
    expect(cardNetwork("8100000000000000")).toBe("UnionPay");
  });

  it("keeps ID diagnostics and reports ambiguous card evidence", () => {
    for (const value of ["130503670401001", "11010519491231002x", "110105194912310021", "130503673301001"]) {
      expect(detectLookupKind(value)).toEqual({ kind: "id" });
    }
    // Synthetic overlap with an unassigned division code.
    const overlapping = "379999670401013";
    expect(validateChineseId(overlapping).valid).toBe(true);
    expect(luhnCheck(overlapping).valid).toBe(true);
    expect(detectLookupKind(overlapping)).toEqual({ kind: "id", reason: "both-rules" });
  });

  it("deduplicates batch input", () => {
    expect(splitLookupInput("8.8.8.8\n8.8.8.8, 1.1.1.1")).toEqual(["8.8.8.8", "1.1.1.1"]);
  });
});
