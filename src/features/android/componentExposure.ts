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

import type { AndroidComponent, AndroidExportedState, AndroidManifestInfo } from "../../models";

export function androidTargetApi(targetSdk: string, minSdk: string): number | null {
  const declaredTarget = targetSdk && targetSdk !== "--" ? targetSdk : minSdk;
  if (!declaredTarget || declaredTarget === "--") return 1;
  const api = /^\d+$/.test(declaredTarget) ? Number(declaredTarget) : NaN;
  return Number.isSafeInteger(api) && api >= 1 ? api : null;
}

export function componentExportedEffective(component: AndroidComponent, targetSdk: string, minSdk = "--"): AndroidExportedState {
  if (component.exported === "true" || component.exported === "false") return component.exported;
  if (component.exported && component.exported !== "--") return "unknown";

  const api = androidTargetApi(targetSdk, minSdk);
  if (component.type === "provider") {
    if (api === null) return "unknown";
    return api < 17 ? "implicit-true" : "false";
  }
  const activity = component.type === "activity" || component.type === "activity-alias";
  const hasDeclaredFilters = component.actions.length > 0 || (!activity && (component.categories.length > 0 || component.data.length > 0));
  if (!(component.hasIntentFilters ?? hasDeclaredFilters)) return "false";
  if (api === null) return "unknown";
  return api >= 31 ? "implicit/invalid-on-31+" : "implicit-true";
}

function isExported(component: AndroidComponent) {
  return component.effectiveExported === "true" || component.effectiveExported === "implicit-true";
}

function lacksPermission(component: AndroidComponent) {
  const permissions = component.effectivePermissions;
  if (!permissions) return false;
  return "permission" in permissions ? permissions.permission === null : permissions.read === null || permissions.write === null;
}

export function androidBasePermissionEvidence(component: AndroidComponent) {
  const permissions = component.effectivePermissions;
  if (!permissions) return "unavailable";
  return Object.values(permissions).some(value => typeof value === "string" && /^[@?]/.test(value)) ? "unresolved" : "resolved";
}

export function summarizeAndroidComponentExposure(components: AndroidComponent[]) {
  const exported = components.filter(isExported);
  return {
    exported,
    unprotected: exported.filter(lacksPermission),
    permissionUnknown: exported.filter(component => androidBasePermissionEvidence(component) !== "resolved"),
    missingDeclaration: components.filter(component => component.effectiveExported === "implicit/invalid-on-31+"),
    unresolved: components.filter(component => component.effectiveExported === "unknown"),
  };
}

const LEGACY_RISK = new Set([
  "exported without permission",
  "implicit exported via intent-filter",
  "missing explicit exported on Android 12+",
  "exported provider without permission",
  "exported provider by default",
  "unresolved exported state",
  "unresolved access permissions",
]);

const EXPOSURE_FINDING_TITLES = new Set([
  "Exported component without permission", "Missing exported declaration", "Unresolved component export state",
  "Unresolved exported component permissions", "No obvious manifest review marker",
]);

export function reconcileAndroidComponentExposure(info: AndroidManifestInfo): AndroidManifestInfo {
  const components = info.components.map(component => {
    const effectiveExported = componentExportedEffective(component, info.targetSdk, info.minSdk);
    const resolved = { ...component, effectiveExported };
    const risk = component.risk.filter(label => !LEGACY_RISK.has(label));
    if (effectiveExported === "implicit-true") {
      risk.push(component.type === "provider" ? "exported provider by default" : "implicit exported via intent-filter");
    }
    if (effectiveExported === "implicit/invalid-on-31+") risk.push("missing explicit exported on Android 12+");
    if (effectiveExported === "unknown") risk.push("unresolved exported state");
    if (isExported(resolved)) {
      if (androidBasePermissionEvidence(component) !== "resolved") risk.push("unresolved access permissions");
      if (lacksPermission(resolved)) risk.push(component.type === "provider" ? "exported provider without permission" : "exported without permission");
    }
    return { ...resolved, risk };
  });

  const summary = summarizeAndroidComponentExposure(components);
  const exposureRows: Array<[string, string]> = [
    ["Exported / implicit exported", String(summary.exported.length)],
    ["Exported without permission", String(summary.unprotected.length)],
    ["Exported with unresolved permissions", String(summary.permissionUnknown.length)],
    ["Missing exported declaration", String(summary.missingDeclaration.length)],
    ["Unresolved export state", String(summary.unresolved.length)],
  ];
  const labels = new Set(exposureRows.map(([label]) => label));
  const componentRows = info.componentRows.filter(([label]) => !labels.has(label));
  const firstExposureRow = info.componentRows.findIndex(([label]) => labels.has(label));
  componentRows.splice(firstExposureRow < 0 ? 4 : firstExposureRow, 0, ...exposureRows);

  const findings = info.findings.filter(finding => !EXPOSURE_FINDING_TITLES.has(finding.title));
  function addFinding(title: string, matches: AndroidComponent[]) {
    if (!matches.length) return;
    const detail = matches.slice(0, 12).map(component => `${component.type}:${component.name}`).join(", ");
    findings.push({ level: "warn", title, detail: matches.length > 12 ? `${detail} (+${matches.length - 12})` : detail });
  }
  addFinding("Exported component without permission", summary.unprotected);
  addFinding("Missing exported declaration", summary.missingDeclaration);
  addFinding("Unresolved component export state", summary.unresolved);
  addFinding("Unresolved exported component permissions", summary.permissionUnknown);
  if (!findings.length) {
    findings.push({ level: "info", title: "No obvious manifest review marker", detail: "The manifest checks did not identify an issue in the available declarations." });
  }

  return { ...info, components, componentRows, findings };
}
