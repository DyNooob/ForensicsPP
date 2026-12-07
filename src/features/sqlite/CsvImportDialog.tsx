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
import { Modal, Popconfirm } from "antd";
import { AButton, ACheckbox, ASelect, ResponsiveDataTable } from "../../components/ui";
import { ErrorNotice } from "../../components/AnalysisNotice";
import type { Translation } from "../../i18n";
import { decodeTextWithBom } from "../../utils/textEncoding";
import { parseSqliteCsv, SQLITE_CSV_MAX_BYTES, SqliteCsvError, type SqliteCsvData } from "./csvImport";

export function SqliteCsvImportDialog({ t, hasDraft, onClose, onImport }: {
  t: Translation;
  hasDraft: boolean;
  onClose: () => void;
  onImport: (name: string, data: SqliteCsvData) => void;
}) {
  const english = t.waiting === "Waiting";
  const l = (zh: string, en: string) => english ? en : zh;
  const inputRef = React.useRef<HTMLInputElement>(null);
  const readVersion = React.useRef(0);
  const [file, setFile] = React.useState<{ name: string; text: string } | null>(null);
  const [name, setName] = React.useState("");
  const [delimiter, setDelimiter] = React.useState<"," | "\t">(",");
  const [hasHeader, setHasHeader] = React.useState(true);
  const [reading, setReading] = React.useState(false);
  const [error, setError] = React.useState("");
  React.useEffect(() => () => { readVersion.current++; }, []);
  const preview = React.useMemo(() => {
    if (!file) return null;
    try { return parseSqliteCsv(file.text, delimiter, hasHeader); }
    catch (error) { if (error instanceof SqliteCsvError) return error; throw error; }
  }, [file, delimiter, hasHeader]);

  const read = async (source?: File) => {
    if (!source) return;
    const version = ++readVersion.current;
    setFile(null);
    setError("");
    setReading(true);
    try {
      if (source.size > SQLITE_CSV_MAX_BYTES) throw new Error(l("单个 CSV／TSV 文件上限为 16 MiB。", "CSV/TSV files are limited to 16 MiB."));
      const bytes = new Uint8Array(await source.arrayBuffer());
      if (version !== readVersion.current) return;
      const text = decodeTextWithBom(bytes, false, true);
      if (text.includes("\0")) throw new Error(l("文本包含 NUL 字符。", "The text contains a NUL character."));
      setDelimiter(/\.tsv$/i.test(source.name) ? "\t" : ",");
      setName(source.name.replace(/\.[^.]+$/, "") || "imported");
      setFile({ name: source.name, text });
    } catch (error) {
      if (version === readVersion.current) setError(error instanceof Error ? error.message : String(error));
    } finally {
      if (version === readVersion.current) setReading(false);
    }
  };

  const title = l("从 CSV／TSV 新建表", "Create table from CSV/TSV");
  const issue = preview instanceof SqliteCsvError ? ({
    empty: l("文件没有记录。", "The file has no records."),
    width: l(`第 ${preview.record} 条记录的列数不一致。`, `Record ${preview.record} has a different number of columns.`),
    quotes: l(`第 ${preview.record} 条记录的引号格式无效。`, `Record ${preview.record} has invalid quoting.`),
    limit: l("导入上限为 50,000 行、256 列和 500,000 个单元格。", "Import supports up to 50,000 rows, 256 columns and 500,000 cells."),
    identifier: l("列名包含无效字符。", "A column name contains an invalid character."),
  })[preview.code] : "";
  const parsed = preview && !(preview instanceof SqliteCsvError) ? preview : null;
  const importLabel = l("导入为新表", "Import as new table");
  const canImport = Boolean(parsed && name.trim() && !reading);
  const importTable = () => {
    if (!parsed) return;
    try { onImport(name.trim(), parsed); }
    catch (error) { setError(error instanceof Error ? error.message : String(error)); }
  };
  const importButton = <AButton variant="filled" disabled={!canImport} onClick={hasDraft ? undefined : importTable}>{importLabel}</AButton>;
  return <Modal open width={720} title={title} className="sqlite-csv-import-modal" onCancel={onClose}
    footer={<>
      <AButton variant="text" onClick={onClose}>{t.cancelEdit}</AButton>
      {hasDraft ? <Popconfirm disabled={!canImport} title={t.sqliteDraftDiscardTitle} description={t.sqliteDraftDiscardDetail}
        okText={importLabel} cancelText={t.sqliteKeepDraft} onConfirm={importTable}>{importButton}</Popconfirm> : importButton}
    </>}>
    <input className="hidden-file-input" ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".csv,.tsv,text/csv,text/tab-separated-values"
      onChange={(event) => { const source = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void read(source); }} />
    <div className="button-row"><AButton variant="outlined" loading={reading} onClick={() => inputRef.current?.click()}>{l("选择 CSV／TSV", "Choose CSV/TSV")}</AButton>
      {file && <span className="muted">{file.name}</span>}</div>
    <div className="sqlite-csv-import-fields">
      <label>{l("新表名", "New table name")}
        <input className="text-input" value={name} onChange={(event) => setName(event.currentTarget.value)} />
      </label>
      <label>{l("分隔符", "Delimiter")}
        <ASelect value={delimiter} onChange={(value) => setDelimiter(value === "\t" ? "\t" : ",")}
          options={[{ value: ",", label: l("逗号", "Comma") }, { value: "\t", label: l("制表符", "Tab") }]} />
      </label>
    </div>
    <ACheckbox checked={hasHeader} onChange={(event) => setHasHeader(event.target.checked)}>{l("首条记录为列名", "First record contains column names")}</ACheckbox>
    {error || issue ? <ErrorNotice message={error || issue} /> : null}
    {parsed && <>
      <p className="muted" role="status">{labelPreview(parsed, english)}</p>
      <ResponsiveDataTable headings={parsed.columns.slice(0, 6)}
        rows={parsed.rows.slice(0, 8).map((row, index) => ({ key: index, cells: row.slice(0, 6).map((value) => value.length > 150 ? value.slice(0, 150) + "…" : value) }))} />
      <p className="muted">{l("所有值按文本导入，保留前导零和空字符串。", "Values are imported as text, preserving leading zeros and empty strings.")}</p>
    </>}
  </Modal>;
}

function labelPreview(data: SqliteCsvData, english: boolean) {
  return english
    ? `${data.rows.length.toLocaleString()} rows · ${data.columns.length} columns. Preview shows up to 8 rows and 6 columns.`
    : `${data.rows.length.toLocaleString()} 行 · ${data.columns.length} 列。预览最多显示 8 行、6 列。`;
}
