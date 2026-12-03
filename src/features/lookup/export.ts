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

import { strToU8, zipSync } from "fflate";
import { lookupResultStatus, type LookupResult } from "./rules";

type ExportCell = string | boolean | null | undefined;
type ExportLanguage = "zh" | "en";

const fieldLabels: Record<string, readonly [string, string]> = {
  input: ["原始输入", "Original input"], normalized: ["标准化结果", "Normalized value"], kind: ["类型", "Type"],
  valid: ["规则通过", "Rules pass"], matched: ["数据命中", "Data match"], summary: ["结果摘要", "Summary"],
  notes: ["依据", "Notes"], source: ["数据源", "Source"], dataVersion: ["数据版本", "Data version"],
  status: ["查询状态", "Lookup status"], lookupError: ["查询错误", "Lookup error"],
  ipVersion: ["地址版本", "IP version"], mappedIpv4: ["映射的 IPv4", "Mapped IPv4"],
  country: ["国家/地区", "Country"], countryCode: ["国家/地区代码", "Country code"],
  province: ["省份", "Province"], city: ["城市", "City"], isp: ["运营商", "ISP"],
  carrier: ["运营商", "Carrier"], zipCode: ["邮编", "Postal code"], areaCode: ["区号", "Area code"],
  birthDate: ["出生日期", "Birth date"], gender: ["性别", "Gender"], region: ["行政区划", "Division"],
  regionCode: ["区划代码", "Division code"], regionStatus: ["区划状态", "Division status"],
  regionYears: ["区划记录年份", "Division record years"], newRegionCode: ["接续区划代码", "Successor code"],
  bank: ["发卡行", "Issuer"], bankCode: ["银行代码", "Bank code"], cardType: ["卡种", "Card type"], bin: ["BIN", "BIN"],
  issuerCandidates: ["候选发卡行与卡种", "Issuer and card-type candidates"],
  network: ["卡组织", "Network"], luhn: ["Luhn", "Luhn"], length: ["长度", "Length"], expectedLength: ["登记长度", "Recorded length"],
  checkCode: ["校验位", "Check digit"], expectedCheckCode: ["预期校验位", "Expected digit"],
  reason: ["原因", "Reason"], scope: ["地址范围", "Address scope"],
};

const regionStatuses: Record<string, readonly [string, string]> = {
  active: ["现行", "Active"], retired: ["已停用", "Retired"], 变更: ["曾变更", "Changed"],
};

export function lookupFieldLabel(key: string, lang: ExportLanguage) {
  return fieldLabels[key]?.[lang === "zh" ? 0 : 1] ?? key;
}

export function lookupFieldValue(key: string, value: string, lang: ExportLanguage) {
  if (key === "regionStatus") return regionStatuses[value]?.[lang === "zh" ? 0 : 1] ?? value;
  if (key === "regionYears" && value.endsWith("–now")) {
    return `${value.slice(0, -4)}${lang === "zh" ? " 年至今" : "–present"}`;
  }
  return value;
}

function resultTable(results: readonly LookupResult[]) {
  const fields = Array.from(new Set(results.flatMap((result) => Object.keys(result.fields))));
  const columns = ["input", "normalized", "kind", "valid", "matched", "summary", ...fields, "notes", "source", "dataVersion", "status", "lookupError"];
  const rows: ExportCell[][] = results.map((result) => [
    result.input, result.normalized, result.kind, result.valid, result.matched, result.summary,
    ...fields.map((field) => result.fields[field]),
    result.notes.join(" | "), result.source, result.dataVersion, lookupResultStatus(result), result.lookupError,
  ]);
  return { columns, rows };
}

function csvCell(value: ExportCell) {
  const text = String(value ?? "");
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function lookupResultsToCsv(results: readonly LookupResult[]) {
  const { columns, rows } = resultTable(results);
  return [columns, ...rows].map((row) => row.map(csvCell).join(",")).join("\n");
}

const sheetNs = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const officeRel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const packageRel = "http://schemas.openxmlformats.org/package/2006/relationships";
const sheetContentType = "application/vnd.openxmlformats-officedocument.spreadsheetml";

function cellReference(column: number, row: number) {
  let letters = "";
  for (let index = column + 1; index; index = Math.floor((index - 1) / 26)) {
    letters = String.fromCharCode(65 + ((index - 1) % 26)) + letters;
  }
  return `${letters}${row}`;
}

function spreadsheetText(value: string) {
  return value
    // Keep literal SpreadsheetML escape sequences distinct from escaped characters.
    .replace(/_x(?=[\dA-Fa-f]{4}_)/g, "_x005F_x")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uD800-\uDFFF\uFFFE\uFFFF]/gu, (character) =>
      `_x${character.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}_`)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#13;");
}

export function lookupResultsToXlsx(results: readonly LookupResult[], lang: ExportLanguage) {
  const { columns, rows } = resultTable(results);
  const heading = columns.map((field) => lookupFieldLabel(field, lang));
  const records = [heading, ...rows];
  if (records.some((row) => row.some((value) => typeof value === "string" && (value.length > 32_767 || (value.match(/\n/g)?.length ?? 0) > 253)))) return null;

  const sheetRows = records.map((values, index) => {
    const row = index + 1;
    const cells = values.map((value, column) => {
      if (value == null || value === "") return "";
      const ref = cellReference(column, row);
      if (typeof value === "boolean") return `<c r="${ref}" t="b"><v>${value ? 1 : 0}</v></c>`;
      const text = index ? lookupFieldValue(columns[column], value, lang) : value;
      return `<c r="${ref}" s="${index ? 1 : 2}" t="inlineStr"><is><t xml:space="preserve">${spreadsheetText(text)}</t></is></c>`;
    });
    return `<row r="${row}">${cells.join("")}</row>`;
  });
  const widths: Record<string, number> = { input: 25, normalized: 25, summary: 38, source: 44, notes: 64, lookupError: 42 };
  const columnWidths = columns.map((name, index) => {
    const number = index + 1;
    const width = Math.max(widths[name] ?? 17, heading[index].length + 4);
    return `<col min="${number}" max="${number}" width="${width}" customWidth="1"/>`;
  });
  const dataRange = `A1:${cellReference(columns.length - 1, records.length)}`;
  const sheetName = lang === "zh" ? "归属查询" : "Lookup results";
  const files = {
    "[Content_Types].xml": `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
      <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
      <Default Extension="xml" ContentType="application/xml"/>
      <Override PartName="/xl/workbook.xml" ContentType="${sheetContentType}.sheet.main+xml"/>
      <Override PartName="/xl/worksheets/sheet1.xml" ContentType="${sheetContentType}.worksheet+xml"/>
      <Override PartName="/xl/styles.xml" ContentType="${sheetContentType}.styles+xml"/>
    </Types>`,
    "_rels/.rels": `<Relationships xmlns="${packageRel}"><Relationship Id="rId1" Type="${officeRel}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
    "xl/workbook.xml": `<workbook xmlns="${sheetNs}" xmlns:r="${officeRel}"><sheets><sheet name="${sheetName}" sheetId="1" r:id="rId1"/></sheets></workbook>`,
    "xl/_rels/workbook.xml.rels": `<Relationships xmlns="${packageRel}">
      <Relationship Id="rId1" Type="${officeRel}/worksheet" Target="worksheets/sheet1.xml"/>
      <Relationship Id="rId2" Type="${officeRel}/styles" Target="styles.xml"/>
    </Relationships>`,
    "xl/styles.xml": `<styleSheet xmlns="${sheetNs}">
      <fonts count="2">
        <font><sz val="11"/><name val="Calibri"/></font>
        <font><b/><sz val="11"/><color rgb="FF28345C"/><name val="Calibri"/></font>
      </fonts>
      <fills count="3">
        <fill><patternFill patternType="none"/></fill>
        <fill><patternFill patternType="gray125"/></fill>
        <fill><patternFill patternType="solid"><fgColor rgb="FFEDF0F8"/><bgColor indexed="64"/></patternFill></fill>
      </fills>
      <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
      <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
      <cellXfs count="3">
        <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
        <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>
        <xf numFmtId="49" fontId="1" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1"/>
      </cellXfs>
      <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
    </styleSheet>`,
    "xl/worksheets/sheet1.xml": `<worksheet xmlns="${sheetNs}">
      <dimension ref="${dataRange}"/>
      <sheetViews><sheetView workbookViewId="0"><pane xSplit="1" ySplit="1" topLeftCell="B2" activePane="bottomRight" state="frozen"/></sheetView></sheetViews>
      <cols>${columnWidths.join("")}</cols>
      <sheetData>${sheetRows.join("")}</sheetData>
      <autoFilter ref="${dataRange}"/>
    </worksheet>`,
  };
  return zipSync(Object.fromEntries(Object.entries(files).map(([file, xml]) => [file, strToU8(xml)])), { level: 1 });
}
