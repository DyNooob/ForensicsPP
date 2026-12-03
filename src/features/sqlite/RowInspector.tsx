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
import { Modal } from "antd";
import { AButton, ATextField } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { SqliteValue } from "../../models";
import { copyText } from "../../utils/clipboard";
import { displaySqliteValue } from "./analyzer";

const FIELD_PREVIEW_LIMIT = 8192;

export function SqliteRowInspector({ t, title, columns, row, onCopy, onClose }: {
  t: Translation;
  title: string;
  columns: string[];
  row: SqliteValue[] | undefined;
  onCopy: () => void;
  onClose: () => void;
}) {
  const [search, setSearch] = React.useState("");
  React.useEffect(() => { setSearch(""); }, [row]);
  const needle = search.trim().toLowerCase();
  const fields = columns.map((name, index) => ({ name, index }))
    .filter(({ name }) => name.toLowerCase().includes(needle));

  return (
    <Modal className="sqlite-row-inspector" open={Boolean(row)} centered width={720} title={title} onCancel={onClose} destroyOnHidden
      footer={<AButton variant="outlined" onClick={onCopy}>{t.copy_row_json}</AButton>}>
      <ATextField type="search" clearable value={search} aria-label={t.sqliteFindField} placeholder={t.sqliteFindField}
        onChange={(event) => setSearch(event.currentTarget.value)} />
      {fields.length ? (
        <dl className="sqlite-inspected-fields">
          {fields.map(({ name, index }) => {
            const value = row?.[index] ?? null;
            const text = displaySqliteValue(value);
            const truncated = text.length > FIELD_PREVIEW_LIMIT;
            return (
              <div key={index}>
                <dt>{name}</dt>
                <dd>
                  <pre>{truncated ? `${text.slice(0, FIELD_PREVIEW_LIMIT)}…` : text || '""'}</pre>
                  {truncated && <AButton size="small" variant="text" onClick={() => void copyText(text)}>{t.sqliteCopyFullField}</AButton>}
                </dd>
              </div>
            );
          })}
        </dl>
      ) : <div className="empty-state">{t.no_matching_entries}</div>}
    </Modal>
  );
}
