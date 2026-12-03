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

import { cardNetwork, detectLookupKind, luhnCheck, normalizeLookupValue, parseIpv4, validateChineseId, validatePhone } from "./rules";
import { findIpv4SpecialUse } from "../../utils/ipv4";
import { findIpv6SpecialUse, parseIpv6Address } from "../../utils/ipv6";
import type { LookupKind, LookupResult, ResolvedLookupKind } from "./rules";
import { DataPackError, fetchLookupDataPack, lookupDataPackMessage, LOOKUP_DATA_PACKS, offlineLookupBuild, readLookupPack, type LookupDataPackId } from "./dataPacks";
import { createBankBinLookup } from "./bankBins";
import { createXdbSearch } from "./xdb";

type WorkerRequest = { requestId: number; kind: LookupKind; values: string[]; lang: "zh" | "en" };
type AreaRecord = {
  code: string;
  name: string;
  path: string;
  province: string;
  city: string;
  status: string;
  start_year: string;
  end_year: string;
  new_code: string;
};

const ipSearchers: Partial<Record<"ip" | "ip6", ReturnType<typeof createXdbSearch>>> = {};
let phoneData: Uint8Array | null = null;
let areaData: Record<string, AreaRecord[]> | null = null;
let bankBins: ReturnType<typeof createBankBinLookup> | undefined;

function sendProgress(requestId: number, pack: LookupDataPackId, state: "loading" | "ready" | "error", detail = "") {
  self.postMessage({ type: "progress", requestId, pack, state, detail });
}

async function loadPack<T>(requestId: number, pack: LookupDataPackId, load: () => Promise<T>) {
  sendProgress(requestId, pack, "loading");
  try {
    return await load();
  } catch (caught) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    sendProgress(requestId, pack, "error", detail);
    throw caught;
  }
}

async function loadLookupBytes(requestId: number, pack: LookupDataPackId) {
  if (!offlineLookupBuild) {
    return fetchLookupDataPack(pack);
  }
  try {
    const payload = await new Promise<string>((resolve, reject) => {
      const { port1, port2 } = new MessageChannel();
      const timer = setTimeout(() => {
        port1.close();
        reject(new DataPackError("local"));
      }, 15_000);
      port1.onmessage = ({ data }: MessageEvent<string | null>) => {
        clearTimeout(timer);
        port1.close();
        if (data) resolve(data);
        else reject(new DataPackError("local"));
      };
      self.postMessage({ type: "offline-pack", requestId, pack, port: port2 }, { transfer: [port2] });
    });
    const archive = await fetch(`data:application/octet-stream;base64,${payload}`);
    return await readLookupPack(pack, archive, { compressed: true });
  } catch {
    throw new DataPackError("local");
  }
}

async function loadIp(requestId: number, pack: "ip" | "ip6") {
  const cached = ipSearchers[pack];
  if (cached) return cached;
  const search = await loadPack(requestId, pack, async () =>
    createXdbSearch(await loadLookupBytes(requestId, pack), pack === "ip" ? 4 : 6));
  ipSearchers[pack] = search;
  sendProgress(requestId, pack, "ready", String(LOOKUP_DATA_PACKS[pack].bytes));
  return search;
}

async function loadPhone(requestId: number) {
  if (phoneData) return phoneData;
  phoneData = await loadPack(requestId, "phone", () => loadLookupBytes(requestId, "phone"));
  sendProgress(requestId, "phone", "ready", `${phoneData.byteLength}`);
  return phoneData;
}

async function loadAreas(requestId: number) {
  if (areaData) return areaData;
  areaData = await loadPack(requestId, "id", async () => {
    const bytes = await loadLookupBytes(requestId, "id");
    const payload = JSON.parse(new TextDecoder().decode(bytes)) as { areas?: Record<string, AreaRecord[]> };
    if (!payload.areas || typeof payload.areas !== "object") throw new Error("invalid GB/T 2260 data pack");
    return payload.areas;
  });
  sendProgress(requestId, "id", "ready", `${Object.keys(areaData).length}`);
  return areaData;
}

function readUint32LE(data: Uint8Array, offset: number) {
  return new DataView(data.buffer, data.byteOffset + offset, 4).getUint32(0, true);
}

function phoneCarrier(code: number, lang: "zh" | "en") {
  const zh = ["未知", "中国移动", "中国联通", "中国电信", "中国电信虚拟运营商", "中国联通虚拟运营商", "中国移动虚拟运营商", "中国广电", "中国广电虚拟运营商"];
  const en = ["Unknown", "China Mobile", "China Unicom", "China Telecom", "China Telecom MVNO", "China Unicom MVNO", "China Mobile MVNO", "China Broadnet", "China Broadnet MVNO"];
  return (lang === "zh" ? zh : en)[code] || (lang === "zh" ? "未知" : "Unknown");
}

function searchPhoneDat(data: Uint8Array, phone: string, lang: "zh" | "en") {
  if (data.length < 17) return null;
  const indexStart = readUint32LE(data, 4);
  const count = Math.floor((data.length - indexStart) / 9);
  const prefix = Number(phone.slice(0, 7));
  let low = 0;
  let high = count - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const offset = indexStart + middle * 9;
    const candidate = readUint32LE(data, offset);
    if (prefix < candidate) high = middle - 1;
    else if (prefix > candidate) low = middle + 1;
    else {
      const recordOffset = readUint32LE(data, offset + 4);
      const carrier = phoneCarrier(data[offset + 8], lang);
      let end = recordOffset;
      while (end < data.length && data[end] !== 0) end += 1;
      const [province = "", city = "", zipCode = "", areaCode = ""] = new TextDecoder().decode(data.subarray(recordOffset, end)).split("|");
      return { province, city, zipCode, areaCode, carrier };
    }
  }
  return null;
}

// Share successes and failures within a run. A later run can retry a failed source.
function reuseForBatch<T>(load: () => Promise<T>) {
  let pending: Promise<T> | undefined;
  return () => pending ??= load();
}

function createBatchSources(requestId: number) {
  return {
    ip: reuseForBatch(() => loadIp(requestId, "ip")),
    ip6: reuseForBatch(() => loadIp(requestId, "ip6")),
    phone: reuseForBatch(() => loadPhone(requestId)),
    id: reuseForBatch(() => loadAreas(requestId)),
    bank: reuseForBatch(async () => {
      if (bankBins) return bankBins;
      const { cards } = await import("bankcard");
      return bankBins ??= createBankBinLookup(cards);
    }),
  };
}

type BatchSources = ReturnType<typeof createBatchSources>;
type LookupBasis = Omit<LookupResult, "matched" | "summary" | "notes" | "lookupError">;
type LookupDetails = Pick<LookupResult, "matched" | "summary" | "notes"> & Partial<Pick<LookupResult, "valid" | "fields">>;

async function lookupFromSource(basis: LookupBasis, lang: "zh" | "en", query: () => Promise<LookupDetails>): Promise<LookupResult> {
  try {
    return { ...basis, ...await query() };
  } catch (caught) {
    const lookupError = caught instanceof Error ? caught.message : String(caught);
    return { ...basis, matched: null, summary: lookupDataPackMessage(lookupError, lang), notes: [], lookupError };
  }
}

async function lookupAddress(input: string, normalized: string, bytes: Uint8Array, pack: "ip" | "ip6", sources: BatchSources, lang: "zh" | "en"): Promise<LookupResult> {
  const fields = { ipVersion: pack === "ip" ? "IPv4" : "IPv6" };
  const special = pack === "ip" ? findIpv4SpecialUse(bytes) : findIpv6SpecialUse(bytes);
  if (special) {
    const note = special.globallyReachable
      ? special.name.includes("Anycast")
        ? (lang === "zh" ? "全球可达的任播地址，可能由多个地点提供服务。" : "Globally reachable anycast address, potentially served from several locations.")
        : (lang === "zh" ? "IANA 登记为全球可达的特殊用途地址。" : "IANA lists this special-use address as globally reachable.")
      : pack === "ip"
        ? (lang === "zh" ? "数据属性：特殊用途地址，无公网地理归属。" : "Data type: special-use address with no public geolocation.")
        : (lang === "zh" ? "地址用途来自特殊用途登记规则。" : "The special-purpose address rules describe this address scope.");
    return { input, normalized, kind: "ip", valid: true, matched: true, summary: special.name, fields: { ...fields, scope: special.name }, notes: [note], source: "IANA special-use rules", dataVersion: "built-in" };
  }
  return lookupFromSource({
    input, normalized, kind: "ip", valid: true, fields,
    source: LOOKUP_DATA_PACKS[pack].source, dataVersion: LOOKUP_DATA_PACKS[pack].version,
  }, lang, async () => {
    const search = await sources[pack]();
    const region = search(bytes);
    const [country = "", province = "", city = "", isp = "", countryCode = ""] = region.split("|").map((part) => part === "0" ? "" : part);
    if (country === "Reserved") {
      const summary = lang === "zh" ? "地址库标记为保留地址" : "Reserved in the address database";
      return { matched: true, summary, fields: { ...fields, scope: summary }, notes: [] };
    }
    return {
      matched: Boolean(country || province || city || isp || countryCode),
      summary: [...new Set([country, province, city].filter(Boolean))].join(" / ") || isp || countryCode || (lang === "zh" ? "未命中" : "No match"),
      fields: { ...fields, country, province, city, isp, countryCode },
      notes: [lang === "zh" ? "数据属性：静态网段归属，非实时定位。" : "Data type: static network attribution, not live positioning."],
    };
  });
}

async function lookupIp(input: string, sources: BatchSources, lang: "zh" | "en"): Promise<LookupResult> {
  const normalized = normalizeLookupValue(input);
  const ipv4 = parseIpv4(normalized);
  if (ipv4) return lookupAddress(input, normalized, ipv4, "ip", sources, lang);
  const ipv6 = parseIpv6Address(normalized);
  if (!ipv6) return { input, normalized, kind: "ip", valid: false, matched: false,
    summary: lang === "zh" ? "IP 地址格式无效" : "Invalid IP address", fields: {}, notes: [], source: "Rule validation", dataVersion: "built-in" };

  if (ipv6.bytes.subarray(0, 10).every(byte => byte === 0) && ipv6.bytes[10] === 255 && ipv6.bytes[11] === 255) {
    const mapped = ipv6.bytes.subarray(12);
    const result = await lookupAddress(input, ipv6.address, mapped, "ip", sources, lang);
    result.fields = { ...result.fields, ipVersion: "IPv6", mappedIpv4: mapped.join(".") };
    result.notes.unshift(lang === "zh" ? "此 IPv6 地址映射到 IPv4，归属按映射地址查询。" : "This IPv6 address maps to IPv4. Attribution uses the mapped address.");
    return result;
  }
  return lookupAddress(input, ipv6.address, ipv6.bytes, "ip6", sources, lang);
}

async function lookupPhone(input: string, load: BatchSources["phone"], lang: "zh" | "en"): Promise<LookupResult> {
  const rule = validatePhone(input);
  if (!rule.valid) return { input, normalized: rule.normalized, kind: "phone", valid: false, matched: false, summary: lang === "zh" ? "手机号格式无效" : "Invalid mobile number", fields: {}, notes: [], source: "Rule validation", dataVersion: "built-in" };
  return lookupFromSource({
    input, normalized: rule.normalized, kind: "phone", valid: true, fields: {},
    source: LOOKUP_DATA_PACKS.phone.source, dataVersion: LOOKUP_DATA_PACKS.phone.version,
  }, lang, async () => {
    const match = searchPhoneDat(await load(), rule.normalized, lang);
    return {
      matched: Boolean(match),
      summary: match ? [match.province, match.city, match.carrier].filter(Boolean).join(" / ") : (lang === "zh" ? "号段未命中" : "Prefix not found"),
      fields: match ?? {},
      notes: [lang === "zh" ? "数据属性：原始号段归属；携号转网可能改变当前运营商。" : "Data type: original prefix attribution; number portability may change the current carrier."],
    };
  });
}

const idFailureSummary: Record<string, [string, string]> = {
  "invalid-format": ["请输入 15 位或 18 位身份证号", "Enter a 15- or 18-character ID number"],
  "invalid-birth-date": ["身份证号中的出生日期无效", "Invalid birth date in ID number"],
  "invalid-sequence": ["身份证号中的顺序码不能为 000", "The ID sequence cannot be 000"],
  "invalid-checksum": ["身份证校验位不匹配", "ID check digit does not match"],
};

async function lookupId(input: string, load: BatchSources["id"], lang: "zh" | "en"): Promise<LookupResult> {
  const rule = validateChineseId(input);
  const fields: Record<string, string> = {
    birthDate: rule.birthDate,
    gender: rule.gender === "male" ? (lang === "zh" ? "男" : "Male") : rule.gender === "female" ? (lang === "zh" ? "女" : "Female") : "--",
    regionCode: rule.regionCode,
    checkCode: rule.checkCode,
    expectedCheckCode: rule.expectedCheckCode
  };
  if (!rule.valid) {
    const summary = idFailureSummary[rule.reason]?.[lang === "zh" ? 0 : 1] ?? (lang === "zh" ? "身份证规则校验未通过" : "ID rule validation failed");
    return { input, normalized: rule.normalized, kind: "id", valid: false, matched: false, summary, fields: { ...fields, reason: rule.reason }, notes: [], source: "GB 11643 checksum and date rules", dataVersion: "built-in" };
  }
  return lookupFromSource({
    input, normalized: rule.normalized, kind: "id", valid: true, fields,
    source: LOOKUP_DATA_PACKS.id.source, dataVersion: LOOKUP_DATA_PACKS.id.version,
  }, lang, async () => {
    const areas = await load();
    const history = areas[rule.regionCode] ?? [];
    const area = history.find((record) => record.status === "active") ?? history[history.length - 1];
    if (area) {
      fields.region = area.path || [area.province, area.city, area.name].filter(Boolean).join("/");
      fields.regionStatus = area.status;
      fields.regionYears = [area.start_year, area.end_year || "now"].filter(Boolean).join("–");
      if (area.new_code) fields.newRegionCode = area.new_code;
    }
    return {
      matched: Boolean(area),
      summary: fields.region || (lang === "zh" ? "规则有效，区划代码未命中" : "Valid rules; region code not found"),
      notes: [
        rule.legacy ? (lang === "zh" ? "15 位旧号码已换算为 18 位格式。" : "Legacy 15-digit ID converted to the 18-digit form.") : "",
        lang === "zh" ? "校验范围：号码结构、出生日期、顺序码、校验位、行政区划。" : "Validation scope: structure, birth date, sequence, checksum, and administrative division.",
      ].filter(Boolean),
    };
  });
}

async function lookupBank(input: string, load: BatchSources["bank"], lang: "zh" | "en"): Promise<LookupResult> {
  const luhn = luhnCheck(input);
  const network = cardNetwork(luhn.normalized);
  if (!/^\d{12,19}$/.test(luhn.normalized)) return { input, normalized: luhn.normalized, kind: "bank", valid: false, matched: false, summary: lang === "zh" ? "银行卡号格式无效" : "Invalid card-number format", fields: { network }, notes: [], source: "Rule validation", dataVersion: "built-in" };
  const fields: Record<string, string> = {
    network,
    luhn: luhn.valid ? (lang === "zh" ? "通过" : "Pass") : (lang === "zh" ? "未通过" : "Failed"),
    length: String(luhn.normalized.length)
  };
  return lookupFromSource({
    input, normalized: luhn.normalized, kind: "bank", valid: luhn.valid || null, fields,
    source: "bankcard 3.1.9 (MIT)", dataVersion: "3.1.9",
  }, lang, async () => {
    const lookupBin = await load();
    const hit = lookupBin(luhn.normalized);
    const notes = [lang === "zh"
      ? "发卡行与卡种来自本地 BIN 快照。持卡人、账户状态和开户支行需要另行核实。"
      : "Issuer and card type come from the local BIN snapshot. Cardholder, account status and account branch require separate verification."];
    if (!hit) {
      const summary = luhn.valid
        ? (lang === "zh" ? `${network} · BIN 未命中` : `${network} · BIN not found`)
        : (lang === "zh" ? "Luhn 未通过，BIN 未命中" : "Luhn failed; BIN not found");
      return { valid: luhn.valid, matched: false, summary, notes };
    }
    const { candidates, expectedLengths } = hit;
    fields.bin = hit.bin;
    fields.expectedLength = expectedLengths.join(" / ");
    if (!candidates.length) {
      const summary = lang === "zh" ? "号码长度与 BIN 记录不符" : "Number length conflicts with the BIN record";
      notes.unshift(lang === "zh"
        ? `输入 ${fields.length} 位，本地 BIN 记录为 ${fields.expectedLength} 位。`
        : `Input has ${fields.length} digits. The local BIN record lists ${fields.expectedLength}.`);
      return { valid: false, matched: false, summary, notes };
    }

    const [info] = candidates;
    let summary = `${info.bankName} / ${info.cardTypeName}`;
    if (candidates.length === 1) {
      fields.bank = info.bankName;
      fields.bankCode = info.bankCode;
      fields.cardType = info.cardTypeName;
    } else {
      fields.issuerCandidates = candidates.map((card) => `${card.bankName} / ${card.cardTypeName}`).join(" · ");
      summary = lang === "zh" ? "BIN 对应多个候选发卡行或卡种" : "Multiple issuer or card-type candidates for this BIN";
    }
    if (!luhn.valid) notes.unshift(lang === "zh"
      ? "号段和长度与本地记录一致，Luhn 未通过，号码待核验。"
      : "Prefix and length match the local record. Luhn failed, so the number remains unconfirmed.");
    return {
      valid: luhn.valid || null, matched: true, summary, notes,
    };
  });
}

async function resolveOne(input: string, kind: LookupKind, sources: BatchSources, lang: "zh" | "en") {
  const { kind: resolved, reason } = kind === "auto" ? detectLookupKind(input) : { kind };
  if (resolved === "ip") return lookupIp(input, sources, lang);
  if (resolved === "phone") return lookupPhone(input, sources.phone, lang);
  if (resolved === "id") {
    if (reason === "check-card-bin") {
      const card = await lookupBank(input, sources.bank, lang);
      if (card.matched && card.valid === null) {
        card.notes[0] = lang === "zh"
          ? "本地 BIN 与号码长度吻合，已自动按银行卡查询。Luhn 未通过，号码待核验。"
          : "Local BIN and length match. Checked as a bank card. Luhn failed, so the number remains unconfirmed.";
        return card;
      }
    }
    const result = await lookupId(input, sources.id, lang);
    if (reason === "both-rules") result.notes.unshift(lang === "zh"
      ? "同时符合身份证结构和银行卡校验规则。当前按身份证查询，可手动选择银行卡号重查。"
      : "Matches both ID structure and bank card rules. Checked as an ID. Select Bank card to check the other interpretation.");
    return result;
  }
  const result = await lookupBank(input, sources.bank, lang);
  if (reason === "card-checksum") result.notes.unshift(lang === "zh"
    ? "卡组织号段和 Luhn 校验通过，已自动按银行卡查询。"
    : "The network prefix and Luhn check passed. Automatically checked as a bank card.");
  return result;
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const { requestId, kind, values, lang } = event.data;
  try {
    const sources = createBatchSources(requestId);
    const results: LookupResult[] = [];
    for (const value of values) {
      results.push(await resolveOne(value, kind, sources, lang));
      if (results.length % 250 === 0) self.postMessage({ type: "batch-progress", requestId, completed: results.length, total: values.length });
    }
    self.postMessage({ type: "result", requestId, results });
  } catch (caught) {
    self.postMessage({ type: "error", requestId, error: caught instanceof Error ? caught.message : String(caught) });
  }
};
