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

/**
 * Forensics++ - MIT License
 * Copyright (c) 2026 DyNooob. All rights reserved.
 */

import { decodeAndroidManifestBytes, inspectAndroidArchive, inspectAndroidBinaryXml } from "../features/android/analyzer";
import { verifyApkSignatures } from "../features/android/signingVerify";
import { isAndroidBinaryXml, type AndroidManifestWorkerRequest, type AndroidManifestWorkerResult } from "../features/android/manifestSource";

self.onmessage = async (event: MessageEvent<AndroidManifestWorkerRequest>) => {
  const { bytes, manifestValidation } = event.data;
  // DOMParser belongs to the window. Ask it to check only the candidate being read.
  const validateManifest = (xml: string) => new Promise<boolean>((resolve) => {
    manifestValidation.onmessage = (reply: MessageEvent<boolean>) => resolve(reply.data === true);
    manifestValidation.postMessage(xml);
  });
  try {
    const archive = bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04 ? await inspectAndroidArchive(bytes, validateManifest) : undefined;
    const manifestBytes = archive?.manifest ?? bytes;
    const nestedApkPath = archive?.nestedApkPath;
    const kind = nestedApkPath ? "apk-container" : archive ? "apk" : "manifest";
    const manifestEncoding = isAndroidBinaryXml(manifestBytes) ? "axml" : "xml";
    const xml = archive?.nestedXml ?? decodeAndroidManifestBytes(manifestBytes);
    const axml = inspectAndroidBinaryXml(manifestBytes);
    const result: AndroidManifestWorkerResult = {
      xml,
      sourceInfo: {
        manifestSource: {
          kind,
          manifestEncoding,
          ...(nestedApkPath ? { nestedApkPath } : {}),
          ...(archive?.skippedApks ? { skippedApks: archive.skippedApks } : {})
        },
        rows: archive?.rows ?? [],
        findings: archive?.findings ?? [],
        entries: archive?.entries,
        signing: archive ? await verifyApkSignatures(archive.verificationBytes, archive.signing) : undefined,
        axmlRows: axml.rows,
        axmlFindings: axml.findings
      }
    };
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  } finally {
    manifestValidation.close();
  }
};
