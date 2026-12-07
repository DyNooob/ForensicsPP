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

import type { ToolId } from "../config/app";
import { sqliteSidecarKind } from "../features/sqlite/inputFiles";

const browserArtifactNames = new Set(["history", "cookies", "login data", "web data", "places.sqlite", "cookies.sqlite", "bookmarks", "preferences", "logins.json"]);

const filenameTargets: ReadonlyArray<readonly [RegExp, ToolId]> = [
  [/\.evtx$/, "evtx"],
  [/\.plist$/, "plist"],
  [/\.(?:eml|msg)$/, "email"],
  [/\.(?:hiv|hive)$|^ntuser\.dat$|^usrclass\.dat$|^(?:software|system|sam|security|default)$/, "registry"],
  [/\.(?:mdmp|dmp|mem)$/, "memory"],
  [/\.(?:sqlite3?|db)$/, "sqlite"],
  [/\.(?:png|jpe?g|gif|webp|bmp|tiff?|heic|heif|avif)$/, "image"],
  [/\.(?:pdf|doc[xm]?|xls[xm]?|ppt[xm]?)$/, "documentforensics"],
  [/\.(?:pcap(?:ng)?|cap)$/, "pcap"],
  [/\.(?:apk|apks|xapk)$|^androidmanifest\.xml$/, "android"],
  [/\.(?:zip|jar|tar|tgz|gz|cpio)$/, "archive"],
  [/\.(?:dd|img|iso)$/, "disk"],
  [/\.(?:lnk|pf|reg|mft)$|^\$mft$|^\$usnjrnl(?::\$j)?$|:zone\.identifier$/, "windows"],
  [/\.(?:fw|rom|trx|ubi|ubifs|squashfs)$/, "firmware"]
];

/** A name suggests a tool. File intake can refine the choice by inspecting bytes. */
export function analyzerForFilename(filename: string): ToolId | undefined {
  const name = filename.toLowerCase();
  if (browserArtifactNames.has(name)) return "browserartifacts";
  if (sqliteSidecarKind(name)) return "sqlite";
  return filenameTargets.find(([pattern]) => pattern.test(name))?.[1];
}
