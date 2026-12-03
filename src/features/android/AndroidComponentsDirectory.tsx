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
import { AButton, ASelect } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { AndroidComponent } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadJsonFile, downloadTextFile } from "../../utils/files";
import { androidDirectoryPage, AndroidDirectoryPagination } from "./AndroidDirectoryPagination";

type ExportedFilter = "all" | "true" | "false" | "other" | "unknown";

export type AndroidComponentDirectoryState = {
  query: string;
  exported: ExportedFilter;
  page: number;
};

export const defaultComponentDirectory: AndroidComponentDirectoryState = { query: "", exported: "all", page: 1 };

export function AndroidComponentsDirectory({ components, packageName, directory, onChange, toCsv, t }: {
  components: AndroidComponent[];
  packageName: string;
  directory: AndroidComponentDirectoryState;
  onChange: (value: AndroidComponentDirectoryState) => void;
  toCsv: (components: AndroidComponent[]) => string;
  t: Translation;
}) {
  const search = React.useRef<HTMLInputElement>(null);
  const scroll = React.useRef<HTMLDivElement>(null);
  const detailsGroup = React.useId();
  const { query, exported } = directory;
  const rows = React.useMemo(() => components.map((component, index) => {
    const effective = component.effectiveExported ?? "unknown";
    const state = effective === "implicit-true" ? "true" : effective === "implicit/invalid-on-31+" ? "other" : effective;
    const permissions = component.effectivePermissions;
    const text = [
      component.type, component.name, component.exported, component.enabled, component.permission,
      ...(permissions ? Object.values(permissions) : []),
      ...component.actions, ...component.categories, ...component.data,
    ].join(" ").toLowerCase();
    return { component, index, effective, state, text, permissions };
  }), [components]);
  const matches = React.useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return rows.filter(({ text, state }) => (exported === "all" || state === exported) && terms.every(term => text.includes(term)));
  }, [rows, query, exported]);
  const pagination = androidDirectoryPage(matches.length, directory.page);
  const { first, end, page } = pagination;
  const visible = matches.slice(first, end);
  React.useLayoutEffect(() => {
    if (scroll.current) scroll.current.scrollTop = 0;
  }, [query, exported, page]);

  const options: Array<{ value: ExportedFilter; label: string }> = [
    { value: "all", label: t.all },
    { value: "true", label: t.androidExportedYes },
    { value: "false", label: t.androidExportedNo },
    { value: "other", label: t.androidExportedRequiresExplicit },
    { value: "unknown", label: t.androidExportedUnresolved },
  ];
  const effectiveLabels: Record<string, string> = {
    "true": t.androidExportedYes,
    "false": t.androidExportedNo,
    "implicit-true": t.androidExportedImplicit,
    "implicit/invalid-on-31+": t.androidExportedRequiresExplicit,
    "unknown": t.androidExportedUnresolved,
  };
  const matchedComponents = () => matches.map(({ component }) => component);

  return (
    <div className="android-directory android-component-directory">
      <div className="android-directory-toolbar">
        <input ref={search} type="search" className="text-input" aria-label={t.filter_component_action_or_permission}
          placeholder={t.filter_component_action_or_permission} value={query}
          onChange={event => onChange({ ...directory, query: event.currentTarget.value, page: 1 })} />
        <ASelect aria-label={t.androidExportedFilter} value={exported} options={options}
          onChange={(value: ExportedFilter) => onChange({ ...directory, exported: value, page: 1 })} />
        <div className="android-component-exports">
          <AButton variant="outlined" disabled={!matches.length}
            onClick={() => downloadJsonFile("android-components.json", { packageName, components: matchedComponents() })}>
            {t.exportJson}
          </AButton>
          <AButton variant="outlined" disabled={!matches.length}
            onClick={() => downloadTextFile(`android-components-${Date.now()}.csv`, toCsv(matchedComponents()), "text/csv;charset=utf-8")}>
            {t.exportCsv}
          </AButton>
        </div>
      </div>
      <AndroidDirectoryPagination {...pagination} total={matches.length} label={t.components} pageLabel={t.androidComponentPage}
        t={t} onChange={value => onChange({ ...directory, page: value })} />
      {visible.length ? (
        <div className="android-directory-scroll" ref={scroll}>
          <ul className="android-directory-list" aria-label={t.components} role="list">
            {visible.map(({ component, effective, state, index, permissions }, row) => (
              <li key={index} aria-setsize={matches.length} aria-posinset={first + row + 1}>
                <details name={detailsGroup}>
                  <summary>
                    <code className="android-directory-name">{component.name}</code>
                    <span className="android-directory-meta android-component-meta">
                      <span>{component.type}</span>
                      <span className="android-component-status" data-state={state}>{effectiveLabels[effective] ?? t.unknown}</span>
                      {component.enabled === "false" && <span>{t.androidComponentDisabled}</span>}
                    </span>
                  </summary>
                  <div className="android-directory-details android-component-details">
                    <AButton variant="outlined" onClick={() => void copyText(component.name)}>{t.androidCopyComponentName}</AButton>
                    <dl className="android-component-fields">
                      {[
                        [t.androidDeclaredExported, component.exported === "--" ? t.androidAttributeUndeclared : component.exported],
                        [t.enabled, component.enabled],
                        [t.androidDeclaredPermission, component.permission],
                        ...(permissions && "read" in permissions ? [
                          [t.androidProviderReadPermission, permissions.read ?? t.androidNoBasePermission],
                          [t.androidProviderWritePermission, permissions.write ?? t.androidNoBasePermission],
                        ] : [[t.androidEffectivePermission, permissions ? permissions.permission ?? t.androidNoBasePermission : t.unknown]]),
                        [t.androidIntentActions, component.actions.join("\n")],
                        [t.androidIntentCategories, component.categories.join("\n")],
                        [t.androidIntentData, component.data.join("\n")],
                      ].filter(([, value]) => value && value !== "--").map(([label, value]) => (
                        <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
                      ))}
                    </dl>
                  </div>
                </details>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <div className="android-directory-empty">
          <span>{components.length ? t.no_matching_entries : t.androidNoComponents}</span>
          {(query || exported !== "all") && (
            <AButton variant="text" onClick={() => { onChange(defaultComponentDirectory); search.current?.focus(); }}>
              {t.androidClearFilters}
            </AButton>
          )}
        </div>
      )}
    </div>
  );
}
