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

import { droppedFileFolder, fileDisplayPath } from "../../utils/filePaths";

type SidecarKind = "wal" | "shm";

export type SqliteInputGroup = {
  database: File;
  wal?: File;
  shm?: File;
};

const sidecarSuffix = /[-.](wal|shm)$/i;

export function sqliteSidecarKind(name: string): SidecarKind | undefined {
  return sidecarSuffix.exec(name)?.[1].toLowerCase() as SidecarKind | undefined;
}

/** Link only unique filenames from the same explicit selection and relative directory. */
export function groupSqliteInputFiles(files: Iterable<File>): Map<File, SqliteInputGroup> {
  type FilesByRole = Record<"database" | SidecarKind, File[]>;
  const byFolder = new Map<object | undefined, Map<string, FilesByRole>>();
  for (const file of new Set(files)) {
    const folder = droppedFileFolder(file);
    let byPath = byFolder.get(folder);
    if (!byPath) byFolder.set(folder, byPath = new Map());
    const path = fileDisplayPath(file);
    const kind = sqliteSidecarKind(path) ?? "database";
    const databasePath = path.replace(sidecarSuffix, "");
    const group = byPath.get(databasePath) ?? { database: [], wal: [], shm: [] };
    group[kind].push(file);
    byPath.set(databasePath, group);
  }

  const groups = new Map<File, SqliteInputGroup>();
  for (const byPath of byFolder.values()) {
    for (const { database, wal, shm } of byPath.values()) {
      if (database.length !== 1) continue;
      const group: SqliteInputGroup = { database: database[0] };
      if (wal.length === 1) group.wal = wal[0];
      if (shm.length === 1) group.shm = shm[0];
      if (!group.wal && !group.shm) continue;
      for (const file of filesForSqliteGroup(group)) groups.set(file, group);
    }
  }
  return groups;
}

export function filesForSqliteGroup({ database, wal, shm }: SqliteInputGroup): File[] {
  return [database, ...(wal ? [wal] : []), ...(shm ? [shm] : [])];
}

export function selectSqliteInputFiles(files: readonly File[]): SqliteInputGroup | undefined {
  const groups = groupSqliteInputFiles(files);
  const firstGroup = files[0] && groups.get(files[0]);
  if (firstGroup) return firstGroup;
  const database = files.find((file) => !sqliteSidecarKind(file.name));
  return database ? groups.get(database) ?? { database } : undefined;
}
