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

export function archiveEntryPath(name: string) {
  const path = name.endsWith("/") ? name.slice(0, -1) : name;
  const lastSlash = path.lastIndexOf("/");
  return { base: path.slice(lastSlash + 1), parent: path.slice(0, lastSlash + 1) };
}

export type ArchiveFolderOption = { value: string; label: string };

export function indexArchiveFolders(entries: readonly { name: string }[]) {
  const paths = new Set<string>();
  for (const { name } of entries) {
    let folder = name.endsWith("/") ? name : archiveEntryPath(name).parent;
    // Once a path was visited, all of its ancestors are already in the index.
    while (folder && !paths.has(folder)) {
      paths.add(folder);
      folder = archiveEntryPath(folder).parent;
    }
  }
  const all = [...paths].sort((left, right) => left.localeCompare(right));
  const children = new Map<string, ArchiveFolderOption[]>();
  for (const value of all) {
    const { base, parent } = archiveEntryPath(value);
    const option = { value, label: base || "/" };
    const siblings = children.get(parent);
    if (siblings) siblings.push(option);
    else children.set(parent, [option]);
  }
  return { paths, all, children };
}
