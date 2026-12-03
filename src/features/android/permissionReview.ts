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

import type { AndroidManifestInfo, AndroidPermissionDeclaration } from "../../models";
import { PERM_CATEGORY_META, PERM_SEVERITY_META, resolveAndroidPermission, type PermSeverity } from "./permissionCatalog";

type PermissionRow = AndroidManifestInfo["permissionRows"][number];

const REVIEW_TITLE = "Permission worth review";

export function hasAndroidPermissionApiBounds(row: PermissionRow) {
  return row.declarations?.some(declaration => declaration.minSdk > 1 || declaration.maxSdkVersion !== undefined) ?? false;
}

export function formatAndroidPermissionApiRange({ minSdk, maxSdkVersion }: AndroidPermissionDeclaration) {
  if (maxSdkVersion === undefined) return `API ${minSdk}+`;
  const maxSdk = /^(?:\d+|0x[\da-f]+)$/i.test(maxSdkVersion) ? Number(maxSdkVersion) : NaN;
  if (!Number.isSafeInteger(maxSdk)) return `API ≥${minSdk} · maxSdkVersion=${maxSdkVersion || '""'}`;
  if (maxSdk === 0) return `API ${minSdk}+`;
  if (maxSdk < minSdk) return `API ≥${minSdk}, ≤${maxSdk}`;
  return maxSdk === minSdk ? `API ${minSdk}` : `API ${minSdk}–${maxSdk}`;
}

export function androidPermissionApiRanges(row: PermissionRow) {
  return [...new Set(row.declarations?.map(formatAndroidPermissionApiRange))].join(" / ");
}

export function androidPermissionSeverity(row: PermissionRow): PermSeverity {
  return row.known && Object.prototype.hasOwnProperty.call(PERM_SEVERITY_META, row.severity) ? row.severity as PermSeverity : "unknown";
}

export function summarizeAndroidPermissions(rows: readonly PermissionRow[]) {
  const counts: Record<PermSeverity, number> = { dangerous: 0, special: 0, signature: 0, normal: 0, unknown: 0 };
  for (const row of rows) counts[androidPermissionSeverity(row)]++;
  return counts;
}

function analyzePermission(permission: string): PermissionRow {
  const { shortName, info, known } = resolveAndroidPermission(permission);
  const category = PERM_CATEGORY_META[info.category];
  const risk = [
    info.severity === "dangerous" ? "dangerous permission" : "",
    info.severity === "special" ? "special capability" : "",
    info.severity === "signature" ? "system/signature permission" : "",
    !known ? "protection level unresolved" : "",
  ].filter(Boolean);
  return {
    permission, shortName, labelZh: info.zh, labelEn: info.en, descZh: info.descZh, descEn: info.descEn,
    category: category.en, categoryKey: info.category, categoryZh: category.zh, categoryEn: category.en,
    severity: info.severity, known, risk,
  };
}

export function reconcileAndroidPermissionReview(
  info: AndroidManifestInfo,
  declarationMap?: ReadonlyMap<string, AndroidPermissionDeclaration[]>,
): AndroidManifestInfo {
  const previousRows = info.permissionRows ?? [];
  const names = info.permissions?.length ? info.permissions : previousRows.map(row => row.permission);
  const permissions = [...new Set(names.filter(name => name && name !== "--"))];
  const preserved = declarationMap ?? new Map(previousRows.map(row => [row.permission, row.declarations]));
  const permissionRows = permissions.map(name => {
    const row = analyzePermission(name);
    const declarations = preserved.get(name);
    return declarations?.length ? { ...row, declarations } : row;
  });
  const review = permissionRows.filter(row => row.risk.length)
    .sort((a, b) => PERM_SEVERITY_META[androidPermissionSeverity(a)].order - PERM_SEVERITY_META[androidPermissionSeverity(b)].order)
    .slice(0, 12)
    .map(row => ({
      level: row.known ? "warn" : "info",
      title: REVIEW_TITLE,
      detail: `${row.permission}: ${row.risk.join(", ")}`,
    }));

  return { ...info, permissions, permissionRows, findings: [...review, ...info.findings.filter(finding => finding.title !== REVIEW_TITLE)] };
}
