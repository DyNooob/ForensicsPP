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

import { copyText } from "../utils/clipboard";
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { zipSync } from "fflate";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { useStaleRunGuard } from "../core/runtime";
import { AButton, ALinearProgress, ASegmentedButton, ASegmentedGroup, InfoTable, ToolPanelHeader } from "../components/ui";
import { copy } from "../i18n";
import type { AndroidApkEntry, AndroidComponent, AndroidManifestInfo } from "../models";
import { PERM_CATEGORY_META, PERM_SEVERITY_META, type PermCategory, type PermSeverity } from "../features/android/permissionCatalog";
import { androidPermissionApiRanges, androidPermissionSeverity, hasAndroidPermissionApiBounds, reconcileAndroidPermissionReview, summarizeAndroidPermissions } from "../features/android/permissionReview";
import { hexPreview } from "../utils/binary";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes } from "../utils/files";
import { createTemporaryRepairIdentity, importRepairIdentity, resignApkV2 } from "../features/android/signingRepair";
import { verifyAndroidV4Idsig, type AndroidV4Verification } from "../features/android/v4Verify";
import { runWorkerTask } from "../utils/workerTask";
import { useStoredState } from "../utils/storage";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildAndroidEnvelope } from "../features/android/envelope";
import { AndroidSigningDetails } from "../features/android/AndroidSigningDetails";
import { AndroidApkEntries, type AndroidEntryDirectory } from "../features/android/AndroidApkEntries";
import { AndroidComponentsDirectory, defaultComponentDirectory } from "../features/android/AndroidComponentsDirectory";
import { androidTargetApi, reconcileAndroidComponentExposure, summarizeAndroidComponentExposure } from "../features/android/componentExposure";
import { CopyableValue } from "../components/CertificateDetails";
import {
  androidManifestXmlForUtf8Download,
  reconcileAndroidManifestSource,
  type AndroidManifestSourceInfo,
  type AndroidManifestWorkerRequest,
  type AndroidManifestWorkerResult
} from "../features/android/manifestSource";

type AndroidWorkspace = {
  info: AndroidManifestInfo;
  xml?: string;
};

export type AndroidManifestToolServices = {
  readAndroidManifestDocument: (xml: string) => Document;
  parseAndroidManifest: (xml: string, name: string, size: number, sourceInfo?: AndroidManifestSourceInfo) => AndroidManifestInfo;
  androidComponentsToCsv: (components: AndroidComponent[]) => string;
  androidPermissionsToCsv: (rows: AndroidManifestInfo["permissionRows"]) => string;
  androidApkEntriesToCsv: (entries: AndroidApkEntry[]) => string;
};

type AndroidView = "overview" | "signing" | "permissions" | "components" | "entries";
const MAX_ARCHIVE_SIZE = 256 * 1024 * 1024;

export function AndroidManifestTool({ t, services, active = true }: { t: (typeof copy)["zh"]; services: AndroidManifestToolServices; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [snapshot, setSnapshot] = React.useState<AndroidWorkspace | null>(null);
  const [draftXml, setDraftXml] = useStoredState("android.manifestText.v2", "");
  const info = snapshot?.info ?? null;
  const displayedXml = snapshot ? snapshot.xml ?? "" : draftXml;
  const [view, setView] = React.useState<AndroidView>("overview");
  const [componentDirectory, setComponentDirectory] = React.useState(defaultComponentDirectory);
  const [permissionFilter, setPermissionFilter] = React.useState("");
  const [severityFilter, setSeverityFilter] = React.useState<PermSeverity | "all">("all");
  const [entryDirectory, setEntryDirectory] = React.useState<AndroidEntryDirectory>({ query: "", page: 1 });
  const [dropActive, setDropActive] = React.useState(false);
  const [pendingImport, setPendingImport] = React.useState<File | null>(null);
  const [error, setError] = React.useState("");
  const [sourceFile, setSourceFile] = React.useState<File | null>(null);
  const [repairKeyFile, setRepairKeyFile] = React.useState<File | null>(null);
  const [repairCertFile, setRepairCertFile] = React.useState<File | null>(null);
  const [repairBusy, setRepairBusy] = React.useState(false);
  const [repairStatus, setRepairStatus] = React.useState("");
  const [stripV1OnRepair, setStripV1OnRepair] = React.useState(true);
  const [v4File, setV4File] = React.useState<File | null>(null);
  const [v4Busy, setV4Busy] = React.useState(false);
  const [v4Result, setV4Result] = React.useState<AndroidV4Verification | null>(null);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const permissionSearchRef = React.useRef<HTMLInputElement>(null);
  const abortRef = React.useRef<AbortController | null>(null);
  const guard = useStaleRunGuard(active);
  const hasSource = Boolean(info || draftXml.trim() || error);
  const signing = info?.signing;
  const jarSignerPresent = Boolean(signing?.verification?.jarV1?.present);
  const signingAvailable = Boolean(signing?.present || jarSignerPresent);
  const exposure = React.useMemo(() => info && summarizeAndroidComponentExposure(info.components), [info]);
  const permissionRows = info?.permissionRows ?? [];
  const permissionSeverityCounts = React.useMemo(() => summarizeAndroidPermissions(permissionRows), [permissionRows]);
  const visiblePermissionRows = React.useMemo(() => {
    const query = permissionFilter.trim().toLowerCase();
    return permissionRows.filter((row) => {
      if (severityFilter !== "all" && androidPermissionSeverity(row) !== severityFilter) return false;
      if (!query) return true;
      return [row.permission, row.labelZh, row.labelEn, row.descZh, row.descEn, row.categoryZh, row.categoryEn, androidPermissionApiRanges(row)]
        .join(" ").toLowerCase().includes(query);
    });
  }, [permissionRows, permissionFilter, severityFilter]);
  const permissionGroups = React.useMemo(() => {
    const groups = new Map<string, AndroidManifestInfo["permissionRows"]>();
    for (const row of visiblePermissionRows) {
      const key = row.categoryKey || "other";
      const bucket = groups.get(key);
      if (bucket) bucket.push(row);
      else groups.set(key, [row]);
    }
    const severityRank = (row: AndroidManifestInfo["permissionRows"][number]) => PERM_SEVERITY_META[androidPermissionSeverity(row)].order;
    return Array.from(groups.entries())
      .map(([key, rows]) => ({
        key,
        meta: PERM_CATEGORY_META[key as PermCategory] ?? PERM_CATEGORY_META.other,
        rows: [...rows].sort((a, b) => severityRank(a) - severityRank(b) || a.shortName.localeCompare(b.shortName))
      }))
      .sort((a, b) => a.meta.order - b.meta.order);
  }, [visiblePermissionRows]);
  const resetReview = () => {
    setView("overview");
    setComponentDirectory(defaultComponentDirectory);
    setEntryDirectory({ query: "", page: 1 });
    setPermissionFilter("");
    setSeverityFilter("all");
  };

  const abortImport = React.useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  const resetSigningActions = React.useCallback(() => {
    setRepairBusy(false);
    setRepairStatus("");
    setV4Busy(false);
    setV4File(null);
    setV4Result(null);
  }, []);

  const cancelImport = () => {
    guard.next();
    abortImport();
    setPendingImport(null);
  };

  const workspace = useToolWorkspace<AndroidWorkspace>({
    id: "android-manifest",
    version: 1,
    isValid: (value): value is AndroidWorkspace => Boolean(
      value && typeof value === "object" &&
      (value as AndroidWorkspace).info &&
      Array.isArray((value as AndroidWorkspace).info.components) &&
      ((value as AndroidWorkspace).xml === undefined || typeof (value as AndroidWorkspace).xml === "string")
    ),
    onRestore: (value) => {
      setSourceFile(null);
      resetSigningActions();
      const restored = reconcileAndroidComponentExposure(reconcileAndroidPermissionReview(reconcileAndroidManifestSource(value.info)));
      setSnapshot({ info: restored, xml: value.xml });
      publishAnalysisResult("android", buildAndroidEnvelope(restored));
      resetReview();
    }
  });

  const editManifest = (text: string) => {
    if (abortRef.current) cancelImport();
    workspace.clear();
    setDraftXml(text);
    setError("");
    clearAnalysisResult("android");
  };

  const parseText = () => {
    cancelImport();
    setSourceFile(null);
    resetSigningActions();
    setError("");
    try {
      const next = services.parseAndroidManifest(draftXml, "pasted AndroidManifest.xml", new Blob([draftXml]).size);
      const analyzed = { info: next, xml: draftXml };
      setSnapshot(analyzed);
      publishAnalysisResult("android", buildAndroidEnvelope(next));
      workspace.save(analyzed);
      resetReview();
    } catch (caught) {
      workspace.clear();
      setSnapshot(null);
      clearAnalysisResult("android");
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const handleFile = async (file?: File) => {
    if (!file || !active) return;
    const requestId = guard.next();
    abortImport();
    if (repairBusy) {
      setRepairBusy(false);
      setRepairStatus("");
    }
    if (v4Busy) {
      setV4Busy(false);
      setV4File(null);
      setV4Result(null);
    }
    setDropActive(false);
    setError("");
    const reportImportError = (detail: string) => setError(
      `${t.androidImportFailedForFile.replace("{name}", () => file.name)}\n${detail}`
    );
    if (file.size > MAX_ARCHIVE_SIZE) {
      setPendingImport(null);
      reportImportError(t.files_larger_than_256_mib_are_not_opened_in_the_browser);
      return;
    }
    setPendingImport(file);
    const controller = new AbortController();
    abortRef.current = controller;
    let manifestValidation: MessageChannel | undefined;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (!guard.isCurrent(requestId) || controller.signal.aborted) return;
      const channel = new MessageChannel();
      manifestValidation = channel;
      channel.port1.onmessage = ({ data: xml }: MessageEvent<string>) => {
        if (controller.signal.aborted) return;
        try {
          services.readAndroidManifestDocument(xml);
        } catch {
          channel.port1.postMessage(false);
          return;
        }
        channel.port1.postMessage(true);
      };
      const result = await runWorkerTask<AndroidManifestWorkerRequest, AndroidManifestWorkerResult>({
        createWorker: () => new Worker(new URL("../workers/android.worker.ts", import.meta.url), { type: "module" }),
        request: { bytes, manifestValidation: channel.port2 },
        transfer: [bytes.buffer, channel.port2],
        signal: controller.signal,
        timeoutMs: 180_000
      });
      if (!guard.isCurrent(requestId) || controller.signal.aborted) return;
      const next = services.parseAndroidManifest(result.xml, file.name, file.size, result.sourceInfo);
      guard.commit(requestId, () => {
        setSourceFile(file);
        resetSigningActions();
        const analyzed = { info: next, xml: result.xml };
        setSnapshot(analyzed);
        setDraftXml("");
        publishAnalysisResult("android", buildAndroidEnvelope(next), [file]);
        workspace.save(analyzed);
        resetReview();
      });
    } catch (caught) {
      if (controller.signal.aborted || !guard.isCurrent(requestId)) return;
      reportImportError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      manifestValidation?.port1.close();
      manifestValidation?.port2.close();
      if (abortRef.current === controller) {
        abortRef.current = null;
        setPendingImport(null);
      }
    }
  };

  const handleFileRef = React.useRef(handleFile);
  handleFileRef.current = handleFile;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("android");
      if (handoff) void handleFileRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("android", consume);
  }, [active]);

  const resetWorkspace = (keepDraft = false) => {
    cancelImport();
    workspace.clear();
    if (!keepDraft) setDraftXml("");
    setSnapshot(null);
    clearAnalysisResult("android");
    setSourceFile(null);
    setRepairKeyFile(null);
    setRepairCertFile(null);
    resetSigningActions();
    setError("");
    resetReview();
    if (inputRef.current) inputRef.current.value = "";
  };

  React.useEffect(() => () => {
    guard.next();
    abortImport();
  }, [abortImport, guard]);

  React.useEffect(() => {
    if (active) return;
    guard.next();
    abortImport();
    setPendingImport(null);
    resetSigningActions();
  }, [abortImport, active, guard, resetSigningActions]);

  const exportInfoJson = () => {
    if (!info) return;
    downloadTextFile(`android-manifest-${Date.now()}.json`, JSON.stringify({ generatedAt: new Date().toISOString(), ...info }, null, 2), "application/json;charset=utf-8");
  };

  const inputSource = info?.manifestSource;
  const localizedManifestEncoding = inputSource?.manifestEncoding === "xml" ? t.androidSourceXml
    : inputSource?.manifestEncoding === "axml" ? t.androidSourceAxml : t.androidSourceUnknownManifest;
  const localizedSourceFormat = inputSource?.kind === "apk" ? `APK · ${localizedManifestEncoding}`
    : inputSource?.kind === "apk-container" ? `${t.androidSourceContainer} · ${localizedManifestEncoding}`
    : inputSource?.kind === "manifest" ? localizedManifestEncoding : t.androidSourceUnknown;
  const skippedApks = inputSource?.skippedApks;
  const skippedApkReasons = {
    "unreadable-apk": t.androidSkippedApkUnreadable,
    "missing-manifest": t.androidSkippedApkMissingManifest,
    "invalid-manifest": t.androidSkippedApkInvalidManifest
  };
  const repairableApk = Boolean(sourceFile && inputSource?.kind === "apk");
  const signerAvailable = repairableApk && pendingImport === null;
  const runV4Verification = async (file: File) => {
    if (!sourceFile || !signerAvailable || v4Busy) return;
    setV4File(file);
    setV4Result(null);
    const requestId = guard.current();
    setV4Busy(true);
    try {
      if (file.size > 32 * 1024 * 1024) throw new Error(t.idsig_files_larger_than_32_mib_are_not_opened);
      const [apkBuffer, idsigBuffer] = await Promise.all([sourceFile.arrayBuffer(), file.arrayBuffer()]);
      if (!guard.isCurrent(requestId)) return;
      const result = await verifyAndroidV4Idsig(new Uint8Array(apkBuffer), new Uint8Array(idsigBuffer));
      guard.commit(requestId, () => setV4Result(result));
    } catch (caught) {
      guard.commit(requestId, () => setV4Result({
        present: true, verified: false, version: null, complete: false, signatureAlgorithmId: null, signatureAlgorithm: "--",
        signatureVerified: false, publicKeyMatchesCertificate: false, rootHashVerified: false, treeVerified: null,
        apkDigestMatchesV2V3: false, certificateMatchesV2V3: false, certificateSha256: "", expectedRootHash: "", actualRootHash: "",
        errors: [caught instanceof Error ? caught.message : String(caught)], warnings: []
      }));
    } finally {
      guard.commit(requestId, () => setV4Busy(false));
    }
  };
  const runGeneratedRepair = async () => {
    if (!sourceFile || !signerAvailable || repairBusy) return;
    const requestId = guard.current();
    setRepairBusy(true);
    setRepairStatus(t.generating_a_local_repair_signer_and_rebuilding_the_v2_signature);
    try {
      const input = new Uint8Array(await sourceFile.arrayBuffer());
      if (!guard.isCurrent(requestId)) return;
      const identity = await createTemporaryRepairIdentity();
      if (!guard.isCurrent(requestId)) return;
      const result = await resignApkV2(input, identity, { stripJarSignatures: stripV1OnRepair });
      if (!guard.isCurrent(requestId)) return;
      const base = sourceFile.name.replace(/\.apk$/i, "");
      const readme = new TextEncoder().encode([
        "Forensics++ APK local repair bundle",
        `Source: ${sourceFile.name}`,
        `Generated: ${new Date().toISOString()}`,
        "Scheme: APK Signature Scheme v2 / RSA PKCS#1 v1.5 SHA-256",
        "IMPORTANT: This is a NEW signing identity. It does not restore the original developer signature and cannot update an app installed under the original key.",
        ...result.warnings
      ].join("\n"));
      const files: Record<string, Uint8Array> = {
        [`${base}-resigned.apk`]: result.bytes,
        "repair-cert.x509.der": identity.certificate,
        "README.txt": readme
      };
      if (identity.privateKeyPkcs8) files["repair-key.pk8"] = identity.privateKeyPkcs8;
      const bundle = zipSync(files, { level: 0 });
      downloadBlob(`${base}-repair-bundle.zip`, new Blob([bundle], { type: "application/zip" }));
      setRepairStatus(english
        ? `Re-sign complete and self-verified. ${result.strippedJarSignatures.length} JAR/v1 signature entries removed. A repair bundle containing the APK and new signer material was downloaded.`
        : `重签完成并通过自校验。移除了 ${result.strippedJarSignatures.length} 个 JAR/v1 签名条目；已下载包含 APK 与新签名材料的修复包。`);
    } catch (caught) {
      guard.commit(requestId, () => setRepairStatus(`${t.repair_failed}: ${caught instanceof Error ? caught.message : String(caught)}`));
    } finally {
      guard.commit(requestId, () => setRepairBusy(false));
    }
  };

  const runImportedRepair = async () => {
    if (!sourceFile || !signerAvailable || repairBusy || !repairKeyFile || !repairCertFile) return;
    const requestId = guard.current();
    setRepairBusy(true);
    setRepairStatus(t.importing_signer_and_rebuilding_the_apk_v2_signature);
    try {
      const [apkBuffer, keyBuffer, certBuffer] = await Promise.all([sourceFile.arrayBuffer(), repairKeyFile.arrayBuffer(), repairCertFile.arrayBuffer()]);
      if (!guard.isCurrent(requestId)) return;
      const identity = await importRepairIdentity(new Uint8Array(keyBuffer), new Uint8Array(certBuffer), repairCertFile.name);
      if (!guard.isCurrent(requestId)) return;
      const result = await resignApkV2(new Uint8Array(apkBuffer), identity, { stripJarSignatures: stripV1OnRepair });
      if (!guard.isCurrent(requestId)) return;
      const base = sourceFile.name.replace(/\.apk$/i, "");
      downloadBlob(`${base}-resigned.apk`, new Blob([result.bytes.slice()], { type: "application/vnd.android.package-archive" }));
      setRepairStatus(english
        ? `Re-sign complete and self-verified with the imported identity. ${result.strippedJarSignatures.length} JAR/v1 signature entries removed.`
        : `已使用导入身份完成重签并通过自校验。移除了 ${result.strippedJarSignatures.length} 个 JAR/v1 签名条目。`);
    } catch (caught) {
      guard.commit(requestId, () => setRepairStatus(`${t.repair_failed}: ${caught instanceof Error ? caught.message : String(caught)}`));
    } finally {
      guard.commit(requestId, () => setRepairBusy(false));
    }
  };

  return (
    <div className={`tool-grid android-simple-workbench manifest-grid ${hasSource ? "has-android" : "empty-android"}`}>
      <section className="tool-panel wide-panel android-simple-source-panel manifest-input-panel">
        <ToolPanelHeader
          title={t.open_apk_or_manifest}
          actions={<AButton variant="text" disabled={!draftXml && !info && !error && !pendingImport} onClick={() => resetWorkspace()}>{t.clear}</AButton>}
        />
        <input
          className="hidden-file-input"
          ref={inputRef}
          type="file"
          aria-hidden="true"
          tabIndex={-1}
          onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void handleFile(file); }}
        />
        <div
          className={`desktop-drop-zone manifest-drop-zone ${dropActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }}
          onDragLeave={() => setDropActive(false)}
          onDrop={(event) => { event.preventDefault(); setDropActive(false); void handleFile(event.dataTransfer.files?.[0]); }}
        >
          <strong>{info ? info.name : t.uploadManifest}</strong>
          <span>{info ? `${localizedSourceFormat} · ${formatBytes(info.size)}` : (t.apk_xml_or_binary_axml)}</span>
        </div>
        {pendingImport && (
          <div className="android-import-progress">
            <div>
              <span role="status">{t.androidImportingFile.replace("{name}", () => pendingImport.name)}</span>
              <AButton variant="text" onClick={cancelImport}>{t.androidCancelImport}</AButton>
            </div>
            <ALinearProgress />
          </div>
        )}
        {!snapshot && <AutoTextarea
          className="single-textarea android-simple-editor manifest-textarea"
          aria-label={t.androidmanifest_xml_input}
          value={draftXml}
          onChange={(event) => editManifest(event.target.value)}
          placeholder="<manifest xmlns:android=&quot;http://schemas.android.com/apk/res/android&quot; ...>"
        />}
        {snapshot?.xml !== undefined && <details className="android-xml-details">
          <summary>{t.view_decoded_xml}</summary>
          <AutoTextarea className="single-textarea android-simple-editor manifest-textarea"
            aria-label={t.decoded_androidmanifest_xml} value={displayedXml} readOnly />
        </details>}
        {snapshot && snapshot.xml === undefined && (
          <div className="android-simple-primary-action android-legacy-xml">
            <span>{t.androidLegacyXmlUnavailable}</span>
            {draftXml && <AButton variant="text" onClick={() => resetWorkspace(true)}>{t.androidOpenDraft}</AButton>}
          </div>
        )}
        <div className="android-simple-primary-action">
          {!info && <AButton variant="filled" disabled={!draftXml.trim()} onClick={parseText}>{t.parseManifest}</AButton>}
          <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.uploadManifest}</AButton>
          <AButton variant="text" disabled={!displayedXml} onClick={() => void copyText(displayedXml)}>{t.copy} XML</AButton>
          <AButton variant="text" disabled={!displayedXml} onClick={() => downloadTextFile(`decoded-android-manifest-${Date.now()}.xml`, androidManifestXmlForUtf8Download(displayedXml), "application/xml;charset=utf-8")}>{t.download_xml}</AButton>
        </div>
        {workspace.state === "failed" && <div className="forensic-inline-note" role="status">{t.androidWorkspaceStorageFailed}</div>}
        {error && <pre className="result-box android-simple-error" role="alert">{error}</pre>}
      </section>

      {info && (
        <section className="tool-panel wide-panel android-simple-results-panel manifest-overview-panel">
          <ToolPanelHeader
            title={t.manifestSummary}
            subtitle={info.packageName || info.name}
            actions={<AButton variant="outlined" onClick={exportInfoJson}>{t.exportJson}</AButton>}
          />
          <div className="android-simple-summary">
            <span><small>Package</small><strong>{info.packageName || "--"}</strong></span>
            <span><small>Version</small><strong>{info.versionName || info.versionCode || "--"}</strong></span>
            <span><small>SDK</small><strong>{info.minSdk || "--"} / {info.targetSdk || "--"}</strong></span>
            <span><small>{t.permissions}</small><strong>{info.permissionRows.length}</strong></span>
            <span className={permissionSeverityCounts.dangerous ? "android-summary-danger" : ""}><small>{t.dangerous}</small><strong>{permissionSeverityCounts.dangerous ?? 0}</strong></span>
            <span><small>{t.components}</small><strong>{info.components.length}</strong></span>
          </div>
          <ASegmentedGroup className="android-simple-tabs" value={view} selects="single">
            <ASegmentedButton value="overview" onClick={() => setView("overview")}>{t.overview}</ASegmentedButton>
            <ASegmentedButton value="signing" disabled={!signingAvailable} onClick={() => setView("signing")}>{t.signing} ({(signing?.signers.length ?? 0) + Number(jarSignerPresent)})</ASegmentedButton>
            <ASegmentedButton value="permissions" onClick={() => setView("permissions")}>{t.permissions} ({info.permissionRows.length})</ASegmentedButton>
            <ASegmentedButton value="components" onClick={() => setView("components")}>{t.components} ({info.components.length})</ASegmentedButton>
            <ASegmentedButton value="entries" disabled={!info.apkEntries.length} onClick={() => setView("entries")}>{t.apk_entries} ({info.apkEntries.length})</ASegmentedButton>
          </ASegmentedGroup>

          {view === "overview" && (
            <div className="android-simple-overview">
              <InfoTable rows={[
                [t.appLabel, info.appLabel || "--"],
                [t.androidEffectiveTargetSdk, String(androidTargetApi(info.targetSdk, info.minSdk) ?? t.unknown)],
                [t.launcherActivity, info.launcherActivity || "--"],
                [t.debuggable, info.debuggable || "--"],
                [t.allowBackup, info.allowBackup || "--"],
                [t.cleartextTraffic, info.cleartextTraffic || "--"],
                ["Network Security", info.networkSecurityConfig || "--"],
                ["Source", info.name],
                ["Format", localizedSourceFormat],
                ...(inputSource?.nestedApkPath ? [[t.androidNestedApk, inputSource.nestedApkPath] as [string, string]] : [])
              ]} />
              {skippedApks && (
                <details className="android-xml-details android-skipped-apks">
                  <summary>{t.androidSkippedApks} ({skippedApks.count})</summary>
                  <ul className="android-skipped-apk-list" role="list">
                    {skippedApks.entries.map(({ name, reason }, index) => (
                      <li key={`${name}-${index}`}><code>{name}</code><span>{skippedApkReasons[reason]}</span></li>
                    ))}
                  </ul>
                  {skippedApks.count > skippedApks.entries.length && (
                    <p>{t.androidSkippedApkMore.replace("{count}", String(skippedApks.count - skippedApks.entries.length))}</p>
                  )}
                </details>
              )}
              {exposure && info.components.length > 0 && <InfoTable rows={[
                [t.androidExportedComponents, String(exposure.exported.length)],
                [t.androidUnprotectedComponents, String(exposure.unprotected.length)],
                [t.androidUnresolvedPermissions, String(exposure.permissionUnknown.length)],
                [t.androidExportedRequiresExplicit, String(exposure.missingDeclaration.length)],
                [t.androidExportedUnresolved, String(exposure.unresolved.length)],
              ]} />}
              {(info.features.length || info.libraries.length || info.queries.length) > 0 && (
                <div className="android-simple-declarations">
                  {[...info.features.map((item) => `feature: ${item}`), ...info.libraries.map((item) => `library: ${item}`), ...info.queries.map((item) => `query: ${item}`)].map((item) => <code key={item}>{item}</code>)}
                </div>
              )}
              {info.axmlRows.length > 0 && <InfoTable rows={info.axmlRows} />}
            </div>
          )}

          {view === "signing" && signing && (
            <div className="android-simple-view android-signing-view">
              <AndroidSigningDetails signing={signing} t={t} />
              <div className="tool-panel android-signing-signer">
                <ToolPanelHeader title={t.v4_companion_verification} subtitle={t.apk_signature_scheme_v4_is_stored_in_a_separate_idsig_file_and_requires_a_complementary_v2_v3_signer} />
                {!repairableApk ? <div className="forensic-inline-note">{t.open_a_direct_apk_file_before_selecting_its_idsig_companion}</div> : null}
                <div className="android-simple-filter-actions">
                  <label>{t.companion_idsig}<input type="file" accept=".idsig,application/octet-stream" disabled={!signerAvailable || v4Busy} onChange={event => {
                    const file = event.currentTarget.files?.[0];
                    event.currentTarget.value = "";
                    if (file) void runV4Verification(file);
                  }} /></label>
                  {v4File ? <span className="muted">{v4File.name}</span> : null}
                </div>
                {v4Busy ? <ALinearProgress /> : null}
                {v4Result ? <>
                  <InfoTable rows={[
                    [t.v4_result, v4Result.verified ? (t.verified) : (t.failed)],
                    [t.format, `v${v4Result.version ?? "?"} · ${v4Result.complete ? (t.complete) : (t.stripped)}`],
                    [t.signature, `${v4Result.signatureAlgorithm} · ${v4Result.signatureVerified ? "✓" : "✗"}`],
                    [t.certificate_public_key, v4Result.publicKeyMatchesCertificate ? "✓" : "✗"],
                    [t.merkle_root, v4Result.rootHashVerified ? "✓" : "✗"],
                    [t.merkle_tree, v4Result.treeVerified == null ? (t.recalculated_stripped_idsig) : v4Result.treeVerified ? "✓" : "✗"],
                    [t.apk_digest_v2_v3, v4Result.apkDigestMatchesV2V3 ? "✓" : "✗"],
                    [t.signer_cert_v2_v3, v4Result.certificateMatchesV2V3 ? "✓" : "✗"]
                  ]} />
                  {v4Result.certificateSha256 && <CopyableValue label={t.signer_certificate_sha_256} value={v4Result.certificateSha256}
                    copyLabel={t.copySha256} t={t} />}
                  {v4Result.errors.length ? <ErrorNotice message={v4Result.errors.join(" · ")} /> : null}
                  {v4Result.warnings.length ? <div className="forensic-inline-note">{v4Result.warnings.join(" · ")}</div> : null}
                </> : null}
              </div>
              <div className="tool-panel android-signing-signer">
                <ToolPanelHeader title={t.re_sign_signature_repair} subtitle={t.creates_a_new_valid_v2_signature_it_never_restores_an_unknown_original_private_key} />
                {!repairableApk && <div className="forensic-inline-note">{t.re_open_a_direct_apk_file_to_enable_re_signing_apks_xapk_containers_are_analyzed_but_are_not_rewritten_here}</div>}
                <label className="checkbox-row"><input type="checkbox" disabled={repairBusy} checked={stripV1OnRepair} onChange={(event) => setStripV1OnRepair(event.currentTarget.checked)} /> <span>{t.remove_existing_jar_v1_signature_entries_before_v2_re_signing_recommended_when_changing_signer}</span></label>
                <div className="android-simple-primary-action">
                  <AButton variant="filled" disabled={!signerAvailable || repairBusy} onClick={() => void runGeneratedRepair()}>{t.generate_local_signer_repair}</AButton>
                </div>
                <div className="android-simple-filter-actions">
                  <label>{t.pkcs_8_private_key}<input type="file" accept=".pk8,.der,.pem" disabled={repairBusy} onChange={(event) => setRepairKeyFile(event.currentTarget.files?.[0] ?? null)} /></label>
                  <label>{t.x_509_certificate}<input type="file" accept=".cer,.crt,.der,.pem" disabled={repairBusy} onChange={(event) => setRepairCertFile(event.currentTarget.files?.[0] ?? null)} /></label>
                  <AButton variant="outlined" disabled={!signerAvailable || !repairKeyFile || !repairCertFile || repairBusy} onClick={() => void runImportedRepair()}>{t.re_sign_with_imported_identity}</AButton>
                </div>
                {repairBusy && <ALinearProgress />}
                {repairStatus && <div className="forensic-inline-note">{repairStatus}</div>}
                <div className="forensic-inline-note">{t.generated_repair_keys_are_returned_inside_the_downloaded_repair_bundle_keep_them_only_if_you_intend_to_sign_future_builds_with_the_same_new_identity_zip_rebuilding_used_to_remove_v1_signatures_can_change_entry_alignment_production_release_apks_should_still_be_checked_with_zipalign_apksigner}</div>
              </div>
            </div>
          )}

          {view === "permissions" && (
            <div className="android-simple-view android-perm-view">
              {permissionRows.length ? (
                <>
                  <div className="android-perm-summary">
                    <button
                      type="button"
                      className={`android-perm-chip sev-all ${severityFilter === "all" ? "is-active" : ""}`}
                      aria-pressed={severityFilter === "all"}
                      onClick={() => setSeverityFilter("all")}
                    >
                      <span className="android-perm-chip-count">{permissionRows.length}</span>
                      <span className="android-perm-chip-label">{t.all}</span>
                    </button>
                    {(Object.keys(PERM_SEVERITY_META) as PermSeverity[])
                      .filter((severity) => (permissionSeverityCounts[severity] ?? 0) > 0)
                      .map((severity) => (
                        <button
                          type="button"
                          key={severity}
                          className={`android-perm-chip sev-${severity} ${severityFilter === severity ? "is-active" : ""}`}
                          aria-pressed={severityFilter === severity}
                          onClick={() => setSeverityFilter(severityFilter === severity ? "all" : severity)}
                        >
                          <span className="android-perm-chip-count">{permissionSeverityCounts[severity]}</span>
                          <span className="android-perm-chip-label">{english ? PERM_SEVERITY_META[severity].en : PERM_SEVERITY_META[severity].zh}</span>
                        </button>
                      ))}
                  </div>
                  <div className="android-simple-view-actions android-simple-filter-actions">
                    <input
                      ref={permissionSearchRef}
                      type="search"
                      className="text-input"
                      aria-label={t.filter_by_name_description_or_category}
                      value={permissionFilter}
                      onChange={(event) => setPermissionFilter(event.target.value)}
                      placeholder={t.filter_by_name_description_or_category}
                    />
                    <AButton variant="outlined" disabled={!visiblePermissionRows.length} onClick={() => downloadTextFile(`android-permissions-${Date.now()}.csv`, services.androidPermissionsToCsv(visiblePermissionRows), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
                  </div>
                  {permissionGroups.length ? (
                    <div className="android-perm-groups">
                      {permissionGroups.map((group) => (
                        <div className="android-perm-group" key={group.key}>
                          <div className="android-perm-group-head">
                            <span className="android-perm-group-title">{english ? group.meta.en : group.meta.zh}</span>
                            <span className="android-perm-group-count">{group.rows.length}</span>
                          </div>
                          <div className="android-perm-list">
                            {group.rows.map(row => {
                              const severity = androidPermissionSeverity(row);
                              return (
                                <div className={`android-perm-card sev-${severity}`} key={row.permission}>
                                  <div className="android-perm-card-head">
                                    <span className="android-perm-name">{english ? row.labelEn : row.labelZh}</span>
                                    <span className={`android-perm-badge sev-${severity}`}>{english ? PERM_SEVERITY_META[severity].en : PERM_SEVERITY_META[severity].zh}</span>
                                  </div>
                                  <code className="android-perm-const" title={row.permission}>{row.permission}</code>
                                  {hasAndroidPermissionApiBounds(row) && <small className="android-perm-api-range">{androidPermissionApiRanges(row)}</small>}
                                  {!row.declarations && <small className="android-perm-api-range">{t.androidPermissionApiUnavailable}</small>}
                                  <p className="android-perm-desc">{english ? row.descEn : row.descZh}</p>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="android-directory-empty">
                      <span role="status">{t.no_permissions_match_the_filter}</span>
                      <AButton variant="text" onClick={() => {
                        setPermissionFilter("");
                        setSeverityFilter("all");
                        permissionSearchRef.current?.focus();
                      }}>{t.androidClearFilters}</AButton>
                    </div>
                  )}
                </>
              ) : <div className="empty-state">{t.this_app_declares_no_permissions}</div>}
            </div>
          )}

          {view === "components" && (
            <AndroidComponentsDirectory components={info.components} packageName={info.packageName}
              directory={componentDirectory} onChange={setComponentDirectory}
              toCsv={services.androidComponentsToCsv} t={t} />
          )}

          {view === "entries" && (
            <AndroidApkEntries entries={info.apkEntries} directory={entryDirectory}
              onChange={setEntryDirectory} toCsv={services.androidApkEntriesToCsv} t={t} />
          )}
        </section>
      )}

    </div>
  );
}
