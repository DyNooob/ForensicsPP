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
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { AndroidApkEntry } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadTextFile, formatBytes } from "../../utils/files";
import { androidDirectoryPage, AndroidDirectoryPagination } from "./AndroidDirectoryPagination";

export type AndroidEntryDirectory = { query: string; page: number };

export function AndroidApkEntries({ entries, directory, onChange, toCsv, t }: {
  entries: AndroidApkEntry[];
  directory: AndroidEntryDirectory;
  onChange: (value: AndroidEntryDirectory) => void;
  toCsv: (entries: AndroidApkEntry[]) => string;
  t: Translation;
}) {
  const search = React.useRef<HTMLInputElement>(null);
  const scroller = React.useRef<HTMLDivElement>(null);
  const group = React.useId();
  const { query } = directory;
  const indexed = React.useMemo(() => entries.map(entry => ({
    entry,
    text: [entry.name, entry.directory, entry.extension, entry.role, entry.signature].join(" ").toLowerCase(),
  })), [entries]);
  const matches = React.useMemo(() => {
    const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
    return terms.length
      ? indexed.filter(({ text }) => terms.every(term => text.includes(term))).map(({ entry }) => entry)
      : entries;
  }, [entries, indexed, query]);
  const pagination = androidDirectoryPage(matches.length, directory.page);
  const { first, end, page } = pagination;
  const visible = matches.slice(first, end);

  React.useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [query, page]);

  const updateQuery = (value: string) => onChange({ query: value, page: 1 });

  return (
    <div className="android-directory android-entry-directory">
      <div className="android-directory-toolbar">
        <input ref={search} type="search" className="text-input" aria-label={t.filter_path_extension_or_role}
          placeholder={t.filter_path_extension_or_role} value={query}
          onChange={event => updateQuery(event.currentTarget.value)} />
        <AButton variant="outlined" disabled={!matches.length}
          onClick={() => downloadTextFile(`android-apk-entries-${Date.now()}.csv`, toCsv(matches), "text/csv;charset=utf-8")}>
          {t.exportCsv}
        </AButton>
      </div>
      <AndroidDirectoryPagination {...pagination} total={matches.length} label={t.apk_entries} pageLabel={t.androidEntryPage}
        t={t} onChange={value => onChange({ query, page: value })} />
      {visible.length ? (
        <div className="android-directory-scroll" ref={scroller}>
          <ul className="android-directory-list" aria-label={t.apk_entries} role="list">
            {visible.map((entry, index) => (
              <li key={entry.name} aria-setsize={matches.length} aria-posinset={first + index + 1}>
                <details name={group}>
                  <summary>
                    <code className="android-directory-name">{entry.name}</code>
                    <span className="android-directory-meta android-entry-meta">
                      <span>{entry.role}</span>
                      <span>{entry.signature === "Unknown" ? t.unknown : entry.signature}</span>
                      <span>{formatBytes(entry.size)}</span>
                    </span>
                  </summary>
                  <div className="android-directory-details">
                    <div className="android-entry-detail-actions">
                      <AButton variant="outlined" onClick={() => void copyText(entry.name)}>{t.androidCopyEntryPath}</AButton>
                      {entry.extension !== "--" && <span>{t.extension} {entry.extension}</span>}
                    </div>
                    {entry.preview && <pre className="result-box android-entry-preview" aria-label={t.preview}>{entry.preview}</pre>}
                  </div>
                </details>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <div className="android-directory-empty">
          <span>{t.no_matching_entries}</span>
          {query && <AButton variant="text" onClick={() => { updateQuery(""); search.current?.focus(); }}>{t.clearSearch}</AButton>}
        </div>
      )}
    </div>
  );
}
