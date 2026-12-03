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

type BulkPattern = { type: string; regex: RegExp; validate?: (value: string) => boolean };

// The window overlap covers the longest complete match plus space for boundaries and context.
export const MAX_MATCH_CHARACTERS = 2048;

function isIPv4(value: string) {
  return value.split(".").every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function isIPv6(value: string) {
  try {
    // The URL constructor parses literal IPv6 addresses without opening a connection.
    return new URL(`http://[${value}]/`).hostname.startsWith("[");
  } catch {
    return false;
  }
}

function isHttpUrl(value: string) {
  try {
    return Boolean(new URL(value).hostname);
  } catch {
    return false;
  }
}

const urlCharacter = /[^\s\x00-\x1f\x7f-\x9f\ufffd<>"'\][(){}\\]/.source;
const bracketedIp = /\[[0-9a-f:.]{2,45}\]/.source;
const urlBodyLimit = MAX_MATCH_CHARACTERS - "https://".length;
const httpUrl = new RegExp(
  `\\bhttps?://(?:${bracketedIp}${urlCharacter}{0,${urlBodyLimit - 47}}|${urlCharacter}{1,${urlBodyLimit}})(?!${urlCharacter})`,
  "gi",
);

export const bulkPatterns: readonly BulkPattern[] = [
  {
    type: "URL",
    regex: httpUrl,
    validate: isHttpUrl,
  },
  { type: "Email", regex: /(?<![\w.%+-])[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,24}(?![\w-]|\.[A-Z0-9])/gi },
  { type: "IPv4", regex: /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)/g, validate: isIPv4 },
  { type: "IPv6", regex: /(?<![\w:])(?:[0-9a-f]{0,4}:){2,8}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4})(?![\w:]|\.\d)/gi, validate: isIPv6 },
  { type: "MAC", regex: /\b[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}\b/gi },
  {
    type: "JWT",
    regex: /\b(?=eyJ[A-Za-z0-9_.-]{12,2045}(?![A-Za-z0-9_.-]))eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])/g,
  },
  { type: "UUID", regex: /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi },
  { type: "Ethereum", regex: /\b0x[0-9a-f]{40}\b/gi },
  { type: "Bitcoin", regex: /\b(?:bc1[ac-hj-np-z02-9]{20,80}|[13][a-km-zA-HJ-NP-Z1-9]{25,61})\b/g },
  { type: "PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?(?:PRIVATE KEY|PUBLIC KEY|CERTIFICATE)-----/g },
  { type: "Windows path", regex: /\b[A-Z]:\\[^\x00-\x1f\x7f-\x9f\ufffd<>:"|?*\/]{1,2045}(?![^\x00-\x1f\x7f-\x9f\ufffd<>:"|?*\/])/gi },
  { type: "UNC path", regex: /\\\\[A-Za-z0-9_.-]{1,253}\\[^\x00-\x1f\x7f-\x9f\ufffd<>:"|?*]{1,512}(?![^\x00-\x1f\x7f-\x9f\ufffd<>:"|?*])/g },
  { type: "Unix path", regex: /(?<![^\s"'])\/(?:etc|home|root|var|tmp|usr|opt|data|sdcard|storage|system|vendor)\/[A-Za-z0-9_./@+,:=-]{2,512}(?![A-Za-z0-9_./@+,:=-])/g },
  { type: "Registry path", regex: /\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)\\[A-Za-z0-9_\\ .{}()@-]{3,512}(?![A-Za-z0-9_\\ .{}()@-])/gi },
  { type: "Android package", regex: /(?<![\w.])(?:com|org|net|io|cn|app)(?:\.[a-zA-Z]\w{0,62}){2,9}(?![\w.]|-[\w])/g },
  { type: "User-Agent", regex: /\b(?:Mozilla\/5\.0|Dalvik\/\d|okhttp\/\d|curl\/\d|Wget\/\d)[^\r\n\x00\ufffd]{0,400}(?![^\r\n\x00\ufffd])/gi },
  {
    type: "Domain",
    regex: /(?<![\w.-])(?=[a-z0-9.-]{1,254}(?![a-z0-9.-]))(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,126}(?:com|net|org|io|cn|dev|app|top|xyz|info|biz|edu|gov|co|me|tech|cloud|local)(?![\w-]|\.[a-z0-9])/gi,
    validate: (value) => value.length <= 253,
  },
];
