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

import React from "react";
import { Dropdown } from "antd";
import { AButton, ASelect } from "../../components/ui";
import type { Translation } from "../../i18n";
import { archiveEntryPath, type ArchiveFolderOption } from "./folders";

function folderBreadcrumbs(folder: string) {
  const crumbs: { label: string; path: string }[] = [];
  let path = folder;
  while (path) {
    const { base, parent } = archiveEntryPath(path);
    crumbs.push({ label: base || "/", path });
    path = parent;
  }
  crumbs.reverse();
  return { crumbs: crumbs.slice(-3), omittedAncestors: crumbs.slice(0, -3) };
}

export function ArchiveFolderNavigation({ t, folder, childFolders, directOnly, currentRef, onBrowse, onToggleDirect }: {
  t: Translation;
  folder: string;
  childFolders: ReadonlyMap<string, ArchiveFolderOption[]>;
  directOnly: boolean;
  currentRef: React.Ref<HTMLSpanElement>;
  onBrowse: (path: string, fromSubfolder?: boolean) => void;
  onToggleDirect: () => void;
}) {
  const children = childFolders.get(folder) ?? [];
  const { crumbs, omittedAncestors } = React.useMemo(() => folderBreadcrumbs(folder), [folder]);
  const parent = archiveEntryPath(folder).parent;
  return <nav className="archive-folder-navigation" aria-label={t.archiveFolderNavigation}>
    <div className="archive-folder-breadcrumbs" title={folder || t.archiveRootFolder}>
      {folder && <button type="button" className="archive-folder-ancestor" onClick={() => onBrowse("")}>{t.archiveRootFolder}</button>}
      {omittedAncestors.length > 0 && <Dropdown autoFocus destroyOnHidden trigger={["click"]} overlayClassName="archive-folder-ancestors-popup"
        align={{ overflow: { shiftX: true, shiftY: true, adjustY: true } }}
        menu={{ items: omittedAncestors.map(({ path, label }) => ({ key: path, label, title: path, "aria-label": path })),
          onClick: ({ key }) => onBrowse(key) }}>
        <button type="button" className="archive-folder-ancestor archive-folder-overflow" aria-label={t.archiveHiddenAncestors}
          title={t.archiveHiddenAncestors} aria-haspopup="menu">…</button>
      </Dropdown>}
      {crumbs.slice(0, -1).map(({ path, label }) => <React.Fragment key={path}>
        <span aria-hidden="true">›</span><button type="button" className="archive-folder-ancestor" title={path} onClick={() => onBrowse(path)}>{label}</button>
      </React.Fragment>)}
      {folder && <span aria-hidden="true">›</span>}
      <span ref={currentRef} className="archive-folder-current" role="group" tabIndex={-1} aria-current="location"
        aria-label={folder || t.archiveRootFolder}>{crumbs.at(-1)?.label ?? t.archiveRootFolder}</span>
    </div>
    <div className="archive-folder-actions">
      {folder && <AButton size="small" variant="text" onClick={() => onBrowse(parent)}>{t.archiveParentFolder}</AButton>}
      {children.length > 0 && <ASelect className="archive-child-folder" aria-label={t.archiveChildFolder} value={null}
        placeholder={t.archiveChildFolder} options={children} showSearch optionFilterProp="label" onChange={path => {
          if (typeof path === "string") onBrowse(path, true);
        }} />}
      <AButton size="small" variant="outlined" aria-pressed={directOnly} onClick={onToggleDirect}>{t.archiveCurrentLevel}</AButton>
    </div>
  </nav>;
}
