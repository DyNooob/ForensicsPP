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

import { appVersion } from "../../config/app";
import type { CaseEvidenceFile } from "../../models";
import type { AnalysisArtifact, AnalysisEnvelope, AnalysisFinding, AnalysisIndicator, AnalysisLimitation } from "../analysis/result";
import type { AndroidManifestInfo, AndroidSigningVerification } from "../../models";
import { androidTargetApi, summarizeAndroidComponentExposure } from "./componentExposure";
import { androidManifestSourceLabel, androidManifestSourceMediaType, resolveAndroidManifestSource } from "./manifestSource";
import { androidPermissionApiRanges, androidPermissionSeverity, hasAndroidPermissionApiBounds, summarizeAndroidPermissions } from "./permissionReview";

export type AndroidEnvelopeMeta = {
  startedAt?: string;
  completedAt?: string;
};

const APK_ENTRY_CAP = 300;
const SIGNING_STATUS_LABELS = {
  verified: "Verified",
  failed: "Failed",
  "not-signed": "Unsigned",
  "not-run": "Not run",
  "not-examined": "Not examined",
};

function isAffirmative(value: string | undefined): boolean {
  return value === "true" || value === "yes" || value === "1";
}

/**
 * Map an Android APK/manifest analysis to a unified AnalysisEnvelope (beta.6 P0-2).
 *
 * Surfaces signing state, risky manifest flags (debuggable / allowBackup /
 * cleartextTraffic), dangerous permissions, and risky APK entries.
 */
export function buildAndroidEnvelope(info: AndroidManifestInfo, meta: AndroidEnvelopeMeta = {}): AnalysisEnvelope {
  const startedAt = meta.startedAt ?? new Date().toISOString();
  const completedAt = meta.completedAt ?? new Date().toISOString();
  const findings: AnalysisFinding[] = [];

  for (const finding of info.findings ?? []) {
    findings.push({ level: finding.level as AnalysisFinding["level"], title: finding.title, detail: finding.detail, category: "android-manifest", confidence: "high" });
  }

  const signing = info.signing;
  const verification = signing?.verification;
  const signingSchemes: AndroidSigningVerification["checkedSchemes"] = [
    ...(verification?.jarV1?.present ? ["v1" as const] : []),
    ...(signing?.schemes ?? []),
  ];
  const signingStatus = verification?.status ?? (signing ? signing.verified ? "verified" : "not-run" : "not-examined");
  const signingStatusLabel = SIGNING_STATUS_LABELS[signingStatus];
  const signingLabel = signingSchemes.join("/") || (signing?.present ? "APK signing block" : signingStatus === "not-signed" ? "none" : "Unknown");
  const signingSummary = signingSchemes.length || signing?.present ? `signing ${signingLabel} · ${signingStatusLabel}` : signingStatusLabel;
  if (signing) {
    for (const warning of signing.warnings) {
      findings.push({ level: "warn", title: "Signing warning", detail: warning, category: "android-signing", confidence: "high" });
    }
    if (signingStatus === "failed") {
      const errors = verification?.errors ?? [];
      const detail = errors.slice(0, 3).join(" · ");
      findings.push({
        level: "error", title: "Signature not verified",
        detail: detail ? `${detail}${errors.length > 3 ? ` (+${errors.length - 3} more)` : ""}` : "APK signature verification failed.",
        category: "android-signing", confidence: "high",
      });
    } else if (signingStatus === "not-signed") {
      findings.push({ level: "warn", title: "No supported APK signature found", detail: "The APK signature checks found no V1, V2, V3 or V3.1 signature.", category: "android-signing", confidence: "high" });
    }
  }

  if (isAffirmative(info.debuggable)) {
    findings.push({ level: "warn", title: "Debuggable", detail: "android:debuggable=\"true\" — the app can be attached by a debugger; common in malware/sample builds.", category: "android-config", confidence: "high", review: true });
  }
  if (isAffirmative(info.allowBackup)) {
    findings.push({ level: "warn", title: "Allow backup", detail: "android:allowBackup=\"true\" — application data may be extracted via adb backup.", category: "android-config", confidence: "high", review: true });
  }
  if (isAffirmative(info.cleartextTraffic)) {
    findings.push({ level: "warn", title: "Cleartext traffic", detail: "android:usesCleartextTraffic=\"true\" — plaintext network traffic is permitted.", category: "android-config", confidence: "high", review: true });
  }

  const permissions = info.permissionRows ?? [];
  const permissionCounts = summarizeAndroidPermissions(permissions);
  const apiRestrictedPermissions = permissions.filter(hasAndroidPermissionApiBounds);
  if (apiRestrictedPermissions.length) {
    const details = apiRestrictedPermissions.slice(0, 12).map(row => `${row.permission}: ${androidPermissionApiRanges(row)}`);
    findings.push({
      code: "android.permission.api_range", level: "info", title: "Permission API ranges",
      detail: details.join("; ") + (apiRestrictedPermissions.length > 12 ? ` (+${apiRestrictedPermissions.length - 12} more)` : ""),
      category: "android-permission", confidence: "high",
    });
  }
  const dangerousPermissions = permissions.filter(row => androidPermissionSeverity(row) === "dangerous");
  if (dangerousPermissions.length > 0) {
    const names = dangerousPermissions.slice(0, 12).map(row => row.permission).join(", ");
    const omitted = dangerousPermissions.length - 12;
    findings.push({
      code: "android.permission.dangerous",
      level: "warn",
      title: "Dangerous permissions",
      detail: `${permissionCounts.dangerous} dangerous permission(s) declared: ${names}${omitted > 0 ? ` (+${omitted} more)` : ""}.`,
      category: "android-permission",
      confidence: "high",
      review: true,
    });
  }

  const declaredPackage = typeof info.packageName === "string" ? info.packageName.trim() : "";
  const packageName = declaredPackage === "--" ? "" : declaredPackage;
  const version = [info.versionName, info.versionCode].find(value => value && value !== "--") ?? "--";
  const indicators: AnalysisIndicator[] = packageName
    ? [{
        type: "package",
        value: packageName,
        normalized: packageName.toLowerCase(),
        source: "AndroidManifest",
        context: version === "--" ? undefined : version
      }]
    : [];

  const apkEntries = info.apkEntries ?? [];
  const entriesForReview = apkEntries.filter((entry) => entry.risk.length > 0);
  const artifacts: AnalysisArtifact[] = entriesForReview.slice(0, APK_ENTRY_CAP).map((entry, index) => ({
    id: `apk-entry-${index}`,
    label: `${entry.name}${entry.directory ? ` (${entry.directory})` : ""}`,
    kind: "apk-entry",
    path: entry.name,
    size: entry.size,
    confidence: entry.risk.includes("high") || entry.risk.includes("critical") ? "high" : "medium"
  }));

  const limitations: AnalysisLimitation[] = [
    { code: "ANDROID_TRIAGE_SCOPE", detail: "Manifest analysis covers signing, permissions, components, and APK entries; it does not decompile code or perform behavioral analysis." }
  ];
  if (permissions.length) {
    limitations.push({ code: "ANDROID_PERMISSION_DECLARATIONS", detail: "Permission counts describe names declared in the analyzed manifest. Device availability and grant state depend on the Android installation." });
  }

  if (entriesForReview.length > artifacts.length) {
    limitations.push({
      code: "ANDROID_APK_ENTRIES_ARTIFACT_LIMIT",
      detail: `The case report includes ${artifacts.length} of ${entriesForReview.length} entries flagged for review. Export the APK Entries CSV for the complete list.`
    });
  }

  const manifestSource = resolveAndroidManifestSource(info);
  const sourceFormat = androidManifestSourceLabel(manifestSource);
  const source: CaseEvidenceFile = {
    name: info.name,
    size: info.size,
    type: androidManifestSourceMediaType(manifestSource),
    lastModified: ""
  };

  const exposure = summarizeAndroidComponentExposure(info.components ?? []);
  const effectiveTargetSdk = androidTargetApi(info.targetSdk, info.minSdk);

  return {
    schemaVersion: "1",
    id: `android-${startedAt}-${Math.random().toString(36).slice(2, 8)}`,
    analyzer: { id: "android", version: appVersion },
    source: [source],
    run: { startedAt, completedAt, parameters: { sourceFormat, ...manifestSource } },
    summary: {
      title: "Android APK / manifest analysis",
      text: `${packageName || info.name} · ${version} · ${signingSummary}`,
      metrics: [
        { label: "Source format", value: sourceFormat },
        ...(manifestSource.nestedApkPath ? [{ label: "Selected nested APK", value: manifestSource.nestedApkPath }] : []),
        ...(manifestSource.skippedApks ? [{ label: "Skipped nested APKs", value: String(manifestSource.skippedApks.count) }] : []),
        { label: "Package", value: info.packageName || "--" },
        { label: "Version", value: info.versionName || info.versionCode || "--" },
        { label: "Target SDK", value: info.targetSdk || "--" },
        { label: "Effective target SDK", value: String(effectiveTargetSdk ?? "Unknown") },
        { label: "Min SDK", value: info.minSdk || "--" },
        { label: "Permissions", value: String(permissions.length) },
        { label: "Dangerous permissions", value: String(permissionCounts.dangerous) },
        { label: "Special access permissions", value: String(permissionCounts.special) },
        { label: "Signature permissions", value: String(permissionCounts.signature) },
        { label: "Permissions with unknown protection", value: String(permissionCounts.unknown) },
        { label: "Components", value: String((info.components ?? []).length) },
        { label: "Exported components", value: String(exposure.exported.length) },
        { label: "Exported without a base permission", value: String(exposure.unprotected.length) },
        { label: "Exported with unresolved permissions", value: String(exposure.permissionUnknown.length) },
        { label: "Missing exported declaration", value: String(exposure.missingDeclaration.length) },
        { label: "Unresolved export state", value: String(exposure.unresolved.length) },
        { label: "Signing", value: signingLabel },
        { label: "Signing verification", value: signingStatusLabel },
        { label: "APK entries", value: String(apkEntries.length) },
        { label: "Entries to review", value: String(entriesForReview.length) },
        ...(entriesForReview.length > artifacts.length ? [{ label: "Entry artifacts included", value: String(artifacts.length) }] : [])
      ]
    },
    findings: findings.map((f) => ({ ...f, code: f.code ?? f.category ?? "android.finding" })),
    indicators,
    artifacts,
    timeline: [],
    limitations,
    data: {
      manifestSource,
      packageName: info.packageName,
      apkEntryCount: apkEntries.length,
      apkEntriesForReview: entriesForReview.length,
      apkEntryArtifactsIncluded: artifacts.length,
      versionName: info.versionName,
      versionCode: info.versionCode,
      minSdk: info.minSdk,
      targetSdk: info.targetSdk,
      effectiveTargetSdk,
      compileSdk: info.compileSdk,
      permissionCount: permissions.length,
      permissionCounts,
      dangerousPermissionNames: dangerousPermissions.map(row => row.permission),
      permissionApiRanges: permissions.map(row => ({ permission: row.permission, declarations: row.declarations ?? null })),
      componentCount: (info.components ?? []).length,
      componentExposure: {
        exported: exposure.exported.length,
        unprotected: exposure.unprotected.length,
        unresolvedPermissions: exposure.permissionUnknown.length,
        missingDeclaration: exposure.missingDeclaration.length,
        unresolvedExport: exposure.unresolved.length,
      },
      signingSchemes,
      signingStatus,
      checkedSigningSchemes: verification?.checkedSchemes ?? [],
      verified: signingStatus === "verified",
      debuggable: info.debuggable,
      allowBackup: info.allowBackup,
      cleartextTraffic: info.cleartextTraffic
    }
  };
}
