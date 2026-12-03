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

import { strFromU8, unzipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { lookupFieldLabel, lookupFieldValue, lookupResultsToCsv, lookupResultsToXlsx } from "../src/features/lookup/export";
import type { LookupResult } from "../src/features/lookup/rules";

const result: LookupResult = {
  input: "110103198001010013", normalized: "000000000123", kind: "id", valid: true, matched: false,
  summary: '北京市/崇文区, "历史"', fields: { regionYears: "1981–2010", regionStatus: "retired", zipCode: "00123" },
  notes: ["Lookup notes"], source: "test pack", dataVersion: "v1",
};

describe("lookup result export", () => {
  it("preserves original CSV headers and identifiers", () => {
    const [heading, row] = lookupResultsToCsv([result]).split("\n");
    expect(heading).toBe("input,normalized,kind,valid,matched,summary,regionYears,regionStatus,zipCode,notes,source,dataVersion,status,lookupError");
    expect(row).toBe('110103198001010013,000000000123,id,true,false,"北京市/崇文区, ""历史""",1981–2010,retired,00123,Lookup notes,test pack,v1,unmatched,');
  });

  it("writes identifiers and arbitrary text as literal cells with separate boolean fields", () => {
    const workbook = lookupResultsToXlsx([{
      ...result, notes: ["  A&B<>\r\n🧪 _x0000_  "], fields: { ...result.fields, regionYears: "1981–now", regionStatus: "active" },
    }], "zh");
    expect(workbook).not.toBeNull();
    const entries = unzipSync(workbook!);
    const sheet = strFromU8(entries["xl/worksheets/sheet1.xml"]);
    expect(sheet).toContain('<c r="A2" s="1" t="inlineStr"><is><t xml:space="preserve">110103198001010013</t>');
    expect(sheet).toContain('<c r="B2" s="1" t="inlineStr"><is><t xml:space="preserve">000000000123</t>');
    expect(strFromU8(entries["xl/styles.xml"])).toContain('numFmtId="49" fontId="0"');
    expect(sheet).toContain('<c r="E2" t="b"><v>0</v></c>');
    expect(sheet).toContain('  A&amp;B&lt;&gt;&#13;\n🧪 _x005F_x0000_  ');
    expect(sheet).toContain('>1981 年至今</t>');
    expect(sheet).toContain('>现行</t>');
    expect(sheet).toContain('<autoFilter ref="A1:N2"/>');
    expect(sheet).toContain('xSplit="1" ySplit="1"');
  });

  it("keeps wide worksheet references and reports over-limit cells", () => {
    const fields = Object.fromEntries(Array.from({ length: 18 }, (_, index) => [`column${index}`, String(index)]));
    const workbook = lookupResultsToXlsx([{ ...result, fields }], "en");
    expect(strFromU8(unzipSync(workbook!)["xl/worksheets/sheet1.xml"])).toContain('<autoFilter ref="A1:AC2"/>');
    const long = { ...result, input: "0".repeat(32_768) };
    expect(lookupResultsToXlsx([long], "en")).toBeNull();
    expect(lookupResultsToCsv([long])).toContain(long.input);
    expect(lookupResultsToXlsx([{ ...result, input: "0".repeat(32_767) }], "en")).not.toBeNull();
  });

  it("localizes selected area records without changing codes or historical years", () => {
    expect(lookupFieldLabel("regionYears", "zh")).toBe("区划记录年份");
    expect(lookupFieldValue("regionYears", "1981–now", "en")).toBe("1981–present");
    expect(lookupFieldValue("regionYears", "1981–2010", "zh")).toBe("1981–2010");
    expect(lookupFieldValue("regionStatus", "变更", "en")).toBe("Changed");
    expect(lookupFieldValue("newRegionCode", "110101", "zh")).toBe("110101");
  });
});
