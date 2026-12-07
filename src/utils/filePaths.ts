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

const droppedPaths = new WeakMap<File, { path: string; folder: object }>();

export function rememberDroppedFilePath(file: File, path: string, folder: object) {
  droppedPaths.set(file, { path, folder });
}

export function relativeFilePath(file: File): string {
  return droppedPaths.get(file)?.path ?? file.webkitRelativePath ?? "";
}

export function fileDisplayPath(file: File): string {
  return relativeFilePath(file) || file.name;
}

/** Two dragged directories can have the same visible name and relative paths. */
export function droppedFileFolder(file: File): object | undefined {
  return droppedPaths.get(file)?.folder;
}
