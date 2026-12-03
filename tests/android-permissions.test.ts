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
import { readFileSync } from "node:fs";
import { strToU8, zipSync } from "fflate";
import { PERM_CATEGORY_META, resolveAndroidPermission } from "../src/features/android/permissionCatalog";
import { formatAndroidPermissionApiRange } from "../src/features/android/permissionReview";
import { decodeAndroidManifestBytes, inspectAndroidArchive } from "../src/features/android/analyzer";

describe("android permission catalog", () => {
  it("resolves catalogued dangerous permissions with Chinese labels", () => {
    const { shortName, info, known } = resolveAndroidPermission("android.permission.READ_SMS");
    expect(shortName).toBe("READ_SMS");
    expect(known).toBe(true);
    expect(info.category).toBe("sms");
    expect(info.severity).toBe("dangerous");
    expect(info.zh).toBe("读取短信");
    expect(info.descZh.length).toBeGreaterThan(0);
  });

  it("flags high-risk special-access permissions", () => {
    const accessibility = resolveAndroidPermission("android.permission.BIND_ACCESSIBILITY_SERVICE");
    expect(accessibility.info.category).toBe("special");
    expect(accessibility.info.severity).toBe("signature");

    const overlay = resolveAndroidPermission("android.permission.SYSTEM_ALERT_WINDOW");
    expect(overlay.info.category).toBe("special");
    expect(overlay.info.severity).toBe("special");
  });

  it("infers a category for an uncatalogued name and leaves its protection level unknown", () => {
    const result = resolveAndroidPermission("android.permission.ACCESS_LOCATION_FUTURE_FIXTURE");
    expect(result.known).toBe(false);
    expect(result.info.category).toBe("location");
    expect(result.info.severity).toBe("unknown");
  });

  it.each([
    ["android.permission.ACCESS_LOCATION_EXTRA_COMMANDS", "normal"],
    ["android.permission.SCHEDULE_EXACT_ALARM", "special"],
    ["android.permission.USE_EXACT_ALARM", "normal"],
    ["android.permission.BIND_VPN_SERVICE", "signature"],
    ["android.permission.MANAGE_MEDIA", "special"],
    ["com.android.voicemail.permission.ADD_VOICEMAIL", "dangerous"],
  ])("uses the catalog classification for %s", (name, severity) => {
    expect(resolveAndroidPermission(name)).toMatchObject({ known: true, info: { severity } });
  });

  it.each([
    "com.example.permission.CAMERA", "android.permission.vendor.CAMERA", "android.permission.constructor",
    "android.permission.ADD_VOICEMAIL", "android.permission.RECEIVE_USER_PRESENT",
  ])("keeps unverified full names separate from platform entries: %s", name => {
    expect(resolveAndroidPermission(name)).toMatchObject({ known: false, info: { severity: "unknown" } });
  });

  it("treats third-party permissions as custom with unknown severity", () => {
    const result = resolveAndroidPermission("com.example.app.CUSTOM_ACCESS");
    expect(result.known).toBe(false);
    expect(result.info.category).toBe("other");
    expect(result.info.severity).toBe("unknown");
    expect(result.info.zh).toContain("自定义");
  });

  it("humanises the short name for unknown permissions", () => {
    const result = resolveAndroidPermission("android.permission.FOO_BAR_BAZ");
    expect(result.info.en).toBe("Foo Bar Baz");
  });

  it("keeps every catalogued category present in the metadata map", () => {
    const categories = new Set(Object.values(PERM_CATEGORY_META).map((meta) => meta.en));
    expect(categories.size).toBeGreaterThan(10);
    expect(PERM_CATEGORY_META.sms.zh).toBe("短信 / 彩信");
  });
});

describe("Android text manifests", () => {
  it("decodes Unicode text as UTF-8, UTF-16LE and UTF-16BE", () => {
    const xml = '<?xml version="1.0"?><manifest package="test.示例"/>';
    const littleEndian = Buffer.from(xml, "utf16le");
    const bigEndian = Buffer.from(littleEndian).swap16();
    const encodings = [
      Buffer.from(xml, "utf8"),
      littleEndian,
      Buffer.concat([Buffer.from([0xff, 0xfe]), littleEndian]),
      bigEndian,
      Buffer.concat([Buffer.from([0xfe, 0xff]), bigEndian]),
    ];
    for (const encoded of encodings) expect(decodeAndroidManifestBytes(encoded)).toBe(xml);
  });
});

describe("Android archive candidate recovery", () => {
  it("reads only ranked candidates until a readable manifest is found", async () => {
    const xml = '<manifest package="test.selected"/>';
    const selectedApk = zipSync({ "AndroidManifest.xml": strToU8(xml) });
    const bundle = zipSync({
      "universal.apk": selectedApk,
      "second/base.apk": strToU8("Unreadable archive"),
      "first/base.apk": zipSync({ "assets/test.txt": strToU8("Missing manifest") }),
      "split_config.en.apk": zipSync({ "AndroidManifest.xml": strToU8("<manifest/>") }),
    });
    const checked: string[] = [];
    const result = await inspectAndroidArchive(bundle, async (candidate) => {
      checked.push(candidate);
      return candidate === xml;
    });
    expect(result.nestedApkPath).toBe("universal.apk");
    expect(result.verificationBytes).toEqual(selectedApk);
    expect(result.skippedApks).toEqual({ count: 2, entries: [
      { name: "first/base.apk", reason: "missing-manifest" },
      { name: "second/base.apk", reason: "unreadable-apk" },
    ] });
    expect(checked).toEqual([xml]);
  });

  it("retains the attempt total when only the first twelve skipped candidates are listed", async () => {
    const invalid = zipSync({ "AndroidManifest.xml": strToU8("<wrong/>") });
    const apk = zipSync({ "AndroidManifest.xml": strToU8("<manifest/>") });
    const entries = Object.fromEntries(Array.from({ length: 13 }, (_, i) => [`split-${i}/base.apk`, invalid]));
    const result = await inspectAndroidArchive(zipSync({ ...entries, "universal.apk": apk }), async (xml) => xml === "<manifest/>");
    expect(result.skippedApks?.count).toBe(13);
    expect(result.skippedApks?.entries).toHaveLength(12);
    expect(result.findings.find(finding => finding.title === "Skipped nested APK candidates")?.detail).toContain("(+1 more)");
  });
});

describe("Android permission API range display", () => {
  it.each([
    [undefined, "API 23+"],
    ["0", "API 23+"],
    ["23", "API 23"],
    ["0x20", "API 23–32"],
    ["22", "API ≥23, ≤22"],
    ["@integer/limit", "API ≥23 · maxSdkVersion=@integer/limit"],
  ])("formats an SDK-23 declaration with upper bound %s", (maxSdkVersion, expected) => {
    expect(formatAndroidPermissionApiRange({ tag: "uses-permission-sdk-23", minSdk: 23, maxSdkVersion })).toBe(expected);
  });

  it("decodes typed SDK bounds from Android binary XML attribute extensions", () => {
    const bytes = readFileSync(new URL("./fixtures/android-permission-api.axml", import.meta.url));
    const xml = decodeAndroidManifestBytes(bytes);
    expect(xml).toContain('package="test.forensics.axml"');
    expect(xml).toContain('<uses-permission android:name="android.permission.CAMERA" android:maxSdkVersion="22">');
    expect(xml).toContain('<uses-permission-sdk-23 android:name="android.permission.READ_CONTACTS" android:maxSdkVersion="32">');
  });
});
