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
import { buildAndroidEnvelope } from "../src/features/android/envelope";
import { componentExportedEffective, reconcileAndroidComponentExposure } from "../src/features/android/componentExposure";
import { reconcileAndroidPermissionReview } from "../src/features/android/permissionReview";
import type { AndroidComponent, AndroidManifestInfo, AndroidSigningInfo } from "../src/models";
import { clearAnalysisResults, currentAnalysisResult, publishAnalysisResult } from "../src/features/analysis/resultStore";

function makeInfo(overrides: Partial<AndroidManifestInfo> = {}): AndroidManifestInfo {
  return {
    name: "app.apk",
    size: 2048,
    sourceFormat: "apk",
    packageName: "com.example.app",
    versionCode: "1",
    versionName: "1.0",
    minSdk: "21",
    targetSdk: "33",
    compileSdk: "33",
    appLabel: "Example",
    appIcon: "",
    appTheme: "",
    debuggable: "false",
    allowBackup: "false",
    cleartextTraffic: "false",
    networkSecurityConfig: "",
    launcherActivity: ".Main",
    permissions: [],
    permissionRows: [],
    features: [],
    libraries: [],
    queries: [],
    componentRows: [],
    axmlRows: [],
    components: [],
    apkRows: [],
    apkEntries: [],
    findings: [],
    ...overrides
  };
}

describe("buildAndroidEnvelope", () => {
  it("summarizes a benign manifest", () => {
    const envelope = buildAndroidEnvelope(makeInfo());
    expect(envelope.schemaVersion).toBe("1");
    expect(envelope.analyzer.id).toBe("android");
    expect(envelope.source[0].name).toBe("app.apk");
    expect(envelope.indicators.some((indicator) => indicator.type === "package" && indicator.value === "com.example.app")).toBe(true);
    expect(envelope.findings.some((finding) => finding.category === "android-config")).toBe(false);
  });

  it("types manifest evidence using the parsed source instead of the filename", () => {
    const info = makeInfo({
      name: "manifest.apk",
      sourceFormat: "Binary AXML / decoded XML",
      axmlRows: [["AXML format", "plain XML / not binary AXML"]],
    });
    const envelope = buildAndroidEnvelope(info);
    expect(envelope.source[0].type).toBe("application/xml");
    expect(envelope.run.parameters?.sourceFormat).toBe("XML manifest");
    expect(envelope.data?.manifestSource).toEqual({ kind: "manifest", manifestEncoding: "xml" });
  });

  it("preserves the outer evidence type and nested APK path in old workspaces", () => {
    const envelope = buildAndroidEnvelope(makeInfo({
      name: "bundle.apk",
      sourceFormat: "APK archive / binary manifest",
      apkRows: [["Selected nested APK", "split/base.apk"]],
      axmlRows: [["AXML declared size", "1 KiB"]],
    }));
    expect(envelope.source[0].type).toBe("application/zip");
    expect(envelope.data?.manifestSource).toEqual({
      kind: "apk-container", manifestEncoding: "axml", nestedApkPath: "split/base.apk",
    });
    expect(envelope.summary.metrics).toContainEqual({ label: "Selected nested APK", value: "split/base.apk" });
  });

  it("leaves the encoding unknown when an older APK record lacks manifest diagnostics", () => {
    const envelope = buildAndroidEnvelope(makeInfo({ sourceFormat: "APK archive / binary manifest" }));
    expect(envelope.source[0].type).toBe("application/vnd.android.package-archive");
    expect(envelope.data?.manifestSource).toEqual({ kind: "apk", manifestEncoding: "unknown" });
  });

  it("flags risky manifest settings", () => {
    const envelope = buildAndroidEnvelope(makeInfo({ debuggable: "true", allowBackup: "true", cleartextTraffic: "true" }));
    expect(envelope.findings.some((finding) => finding.title === "Debuggable")).toBe(true);
    expect(envelope.findings.some((finding) => finding.title === "Allow backup")).toBe(true);
    expect(envelope.findings.some((finding) => finding.title === "Cleartext traffic")).toBe(true);
  });

  it("assigns machine-readable finding codes and review flags (5.6)", () => {
    const envelope = buildAndroidEnvelope(makeInfo({ debuggable: "true", cleartextTraffic: "true" }));
    // Every finding must carry a stable code (not derived from the title text).
    expect(envelope.findings.every((finding) => typeof finding.code === "string" && finding.code.length > 0)).toBe(true);
    const debuggable = envelope.findings.find((finding) => finding.title === "Debuggable");
    expect(debuggable?.code).toBe("android-config");
    expect(debuggable?.review).toBe(true);
    const cleartext = envelope.findings.find((finding) => finding.title === "Cleartext traffic");
    expect(cleartext?.code).toBe("android-config");
    expect(cleartext?.review).toBe(true);
  });

  it("reports a failed signature check as an error", () => {
    const envelope = buildAndroidEnvelope(makeInfo({ signing: makeSigning({
      present: true, schemes: ["v2"],
      verification: { status: "failed", verified: false, checkedSchemes: ["v2"], durationMs: 1, signerResults: [], errors: ["Content digest mismatch"], warnings: [] },
    }) }));
    expect(envelope.findings.some((finding) => finding.title === "Signature not verified" && finding.level === "error")).toBe(true);
    expect(envelope.findings.find(finding => finding.title === "Signature not verified")?.detail).toBe("Content digest mismatch");
  });

  it("shows a verified V1-only APK consistently in the summary, metrics and data", () => {
    const envelope = buildAndroidEnvelope(makeInfo({ signing: makeSigning({
      verification: { status: "verified", verified: true, checkedSchemes: ["v1"], durationMs: 1, signerResults: [], errors: [], warnings: [],
        jarV1: { present: true, verified: true, signerBase: "FIXTURE", manifestEntries: 1, verifiedEntries: 1,
          sfManifestDigestVerified: true, cmsSignatureVerified: true, signerCertificateSha256: "", errors: [], warnings: [] },
      },
    }) }));
    expect(envelope.summary.text).toMatch(/signing v1 · Verified$/);
    expect(envelope.summary.metrics).toEqual(expect.arrayContaining([
      { label: "Signing", value: "v1" }, { label: "Signing verification", value: "Verified" },
    ]));
    expect(envelope.data).toMatchObject({ signingSchemes: ["v1"], checkedSigningSchemes: ["v1"], signingStatus: "verified", verified: true });
    expect(envelope.findings.some(finding => finding.category === "android-signing")).toBe(false);
  });

  it("distinguishes an unsigned APK from an unexamined manifest and a parsed block", () => {
    const manifest = buildAndroidEnvelope(makeInfo());
    const parsed = buildAndroidEnvelope(makeInfo({ signing: makeSigning({ present: true, schemes: ["v3"] }) }));
    const unsigned = buildAndroidEnvelope(makeInfo({ signing: makeSigning({
      verification: { status: "not-signed", verified: false, checkedSchemes: [], durationMs: 1, signerResults: [], errors: [], warnings: [] },
    }) }));
    expect(manifest.data?.signingStatus).toBe("not-examined");
    expect(parsed.data).toMatchObject({ signingSchemes: ["v3"], signingStatus: "not-run", verified: false });
    expect(parsed.findings.some(finding => finding.category === "android-signing")).toBe(false);
    expect(unsigned.data?.signingStatus).toBe("not-signed");
    expect(unsigned.findings.some(finding => finding.title === "No supported APK signature found")).toBe(true);
  });

  it("maps risky APK entries to artifacts", () => {
    const envelope = buildAndroidEnvelope(makeInfo({
      apkEntries: [
        { name: "classes.dex", directory: "", extension: "dex", size: 1024, signature: "", role: "code", risk: ["high"], preview: "" },
        { name: "res/icon.png", directory: "res", extension: "png", size: 256, signature: "", role: "resource", risk: [], preview: "" }
      ]
    }));
    expect(envelope.artifacts.filter((artifact) => artifact.kind === "apk-entry")).toHaveLength(1);
  });
});

function makeSigning(overrides: Partial<AndroidSigningInfo> = {}): AndroidSigningInfo {
  return { present: false, blockOffset: null, blockSize: 0, centralDirectoryOffset: null, schemes: [], signers: [],
    unknownPairIds: [], warnings: [], verified: false, ...overrides };
}

describe("android envelope result store integration", () => {
  it("publishes under the android tool key", () => {
    clearAnalysisResults();
    publishAnalysisResult("android", buildAndroidEnvelope(makeInfo({ name: "a.apk", size: 3 })));
    expect(currentAnalysisResult("android")).not.toBeNull();
    clearAnalysisResults();
  });
});

describe("Android permission reports", () => {
  it("publishes the shared permission counts and a dedicated dangerous-permissions finding", () => {
    const info = reconcileAndroidPermissionReview(makeInfo({
      permissions: [
        "android.permission.CAMERA", "android.permission.READ_CONTACTS", "android.permission.INTERNET",
        "android.permission.CAMERA", "android.permission.SCHEDULE_EXACT_ALARM",
        "android.permission.BIND_VPN_SERVICE", "test.fixture.permission.CAMERA",
      ],
      findings: [{ level: "warn", title: "Permission worth review", detail: "old classified CAMERA" }],
    }));
    expect(info.permissions).toHaveLength(6);
    expect(info.findings.some(finding => finding.detail === "old classified CAMERA")).toBe(false);
    expect(reconcileAndroidPermissionReview(info)).toEqual(info);
    const report = buildAndroidEnvelope(info);
    expect(report.data?.permissionCounts).toEqual({ dangerous: 2, special: 1, signature: 1, normal: 1, unknown: 1 });
    expect(report.data?.dangerousPermissionNames).toEqual(["android.permission.CAMERA", "android.permission.READ_CONTACTS"]);
    expect(report.findings.filter(finding => finding.code === "android.permission.dangerous")).toEqual([
      expect.objectContaining({ detail: "2 dangerous permission(s) declared: android.permission.CAMERA, android.permission.READ_CONTACTS.", review: true }),
    ]);
    expect(report.limitations.some(item => item.code === "ANDROID_PERMISSION_DECLARATIONS")).toBe(true);
  });

  it("recovers old permission rows from their full names and retains unknown protection", () => {
    const baseline = reconcileAndroidPermissionReview(makeInfo({
      permissions: ["android.permission.CAMERA", "android.permission.ACCESS_LOCATION_FUTURE_FIXTURE"],
    }));
    const previous = makeInfo({
      permissionRows: baseline.permissionRows.map(row => ({ ...row, severity: "dangerous", known: true })),
      findings: baseline.findings,
    });
    const recovered = reconcileAndroidPermissionReview(previous);
    expect(recovered).toEqual(baseline);
    expect(buildAndroidEnvelope(recovered).data?.permissionCounts).toEqual({
      dangerous: 1, special: 0, signature: 0, normal: 0, unknown: 1,
    });
  });

  it("retains multiple permission declarations without counting a name twice in the report", () => {
    const name = "android.permission.READ_CONTACTS";
    const declarations = [
      { tag: "uses-permission", minSdk: 1, maxSdkVersion: "22" },
      { tag: "uses-permission-sdk-23", minSdk: 23, maxSdkVersion: "32" },
    ] as const;
    const info = reconcileAndroidPermissionReview(makeInfo({ permissions: [name, name, "android.permission.INTERNET"] }),
      new Map([[name, [...declarations]]]));
    const restored = reconcileAndroidPermissionReview(info);
    expect(restored.permissionRows[0].declarations).toEqual(declarations);
    const report = buildAndroidEnvelope(restored);
    expect(report.data?.permissionCounts).toMatchObject({ dangerous: 1, normal: 1 });
    expect(report.data?.permissionApiRanges).toEqual([
      { permission: name, declarations },
      { permission: "android.permission.INTERNET", declarations: null },
    ]);
    expect(report.findings.find(finding => finding.code === "android.permission.api_range")?.detail)
      .toBe(`${name}: API 1–22 / API 23–32`);
  });
});

function makeComponent(overrides: Partial<AndroidComponent> = {}): AndroidComponent {
  return { type: "provider", name: "test.fixture.Provider", exported: "--", enabled: "--", permission: "--",
    actions: [], categories: [], data: [], risk: [], ...overrides };
}

describe("Android component export defaults", () => {
  it.each([
    ["16", "1", "implicit-true"],
    ["17", "1", "false"],
    ["--", "16", "implicit-true"],
    ["--", "17", "false"],
    ["--", "--", "implicit-true"],
    ["Preview", "16", "unknown"],
  ] as const)("resolves a provider declared for target %s and minimum %s", (target, minimum, expected) => {
    expect(componentExportedEffective(makeComponent(), target, minimum)).toBe(expected);
  });

  it("respects a declared override and preserves unresolved resource references", () => {
    expect(componentExportedEffective(makeComponent({ exported: "false" }), "16")).toBe("false");
    expect(componentExportedEffective(makeComponent({ exported: "true" }), "34")).toBe("true");
    expect(componentExportedEffective(makeComponent({ exported: "@bool/exported" }), "34")).toBe("unknown");
  });

  it("keeps a required declaration separate from known public exposure", () => {
    const service = makeComponent({ type: "service", hasIntentFilters: true });
    expect(componentExportedEffective(service, "30")).toBe("implicit-true");
    expect(componentExportedEffective(service, "31")).toBe("implicit/invalid-on-31+");
    expect(componentExportedEffective(service, "--", "31")).toBe("implicit/invalid-on-31+");
    expect(componentExportedEffective(makeComponent({ type: "activity", hasIntentFilters: false }), "34")).toBe("false");
  });

  it("reconciles stored results and preserves the distinction between missing and unknown permissions", () => {
    const badFinding = { level: "warn", title: "Exported component without permission", detail: "old evidence" };
    const before = makeInfo({
      targetSdk: "16",
      componentRows: [["Exported / implicit exported", "0"], ["Exported without permission", "7"]],
      findings: [badFinding],
      components: [
        makeComponent({ risk: ["exported provider without permission", "disabled"] }),
        makeComponent({ name: "test.fixture.Protected", effectivePermissions: { read: "test.fixture.READ", write: "test.fixture.WRITE" } }),
        makeComponent({ name: "test.fixture.Partial", effectivePermissions: { read: "test.fixture.READ", write: null } }),
      ],
    });
    const result = reconcileAndroidComponentExposure(before);
    expect(result.components[0].risk).toEqual(["disabled", "exported provider by default", "unresolved access permissions"]);
    expect(Object.fromEntries(result.componentRows)).toMatchObject({
      "Exported / implicit exported": "3", "Exported without permission": "1", "Exported with unresolved permissions": "1",
    });
    expect(result.findings.find(finding => finding.title === badFinding.title)?.detail).toBe("provider:test.fixture.Partial");
    const report = buildAndroidEnvelope(result);
    expect(report.data?.componentExposure).toEqual({
      exported: 3, unprotected: 1, unresolvedPermissions: 1, missingDeclaration: 0, unresolvedExport: 0,
    });
    expect(reconcileAndroidComponentExposure(result)).toEqual(result);
    expect(before.findings[0].detail).toBe("old evidence");
  });

  it("does not treat an unresolved permission resource as missing or confirmed protection", () => {
    const info = reconcileAndroidComponentExposure(makeInfo({
      components: [makeComponent({ exported: "true", effectivePermissions: { read: "@string/access", write: "test.fixture.WRITE" } })],
    }));
    expect(Object.fromEntries(info.componentRows)).toMatchObject({
      "Exported / implicit exported": "1", "Exported without permission": "0", "Exported with unresolved permissions": "1",
    });
    expect(info.components[0].risk).toEqual(["unresolved access permissions"]);
  });
});
