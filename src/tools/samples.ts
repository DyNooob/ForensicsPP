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

export interface ToolSample {
  zh: string;
  en: string;
}

export const toolSamples: Record<string, ToolSample> = {
  json: {
    zh: `{
  "case": "2026-DFIR-014",
  "host": { "name": "WIN-7K2Q", "os": "Windows 10" },
  "events": [
    { "time": "2026-03-14T08:21:11Z", "type": "login", "user": "admin" },
    { "time": "2026-03-14T08:25:02Z", "type": "file-access", "path": "C:\\\\temp\\\\svchost.bin" }
  ],
  "tags": ["incident", "ransomware"],
  "score": 0.87
}`,
    en: `{
  "case": "2026-DFIR-014",
  "host": { "name": "WIN-7K2Q", "os": "Windows 10" },
  "events": [
    { "time": "2026-03-14T08:21:11Z", "type": "login", "user": "admin" },
    { "time": "2026-03-14T08:25:02Z", "type": "file-access", "path": "C:\\\\temp\\\\svchost.bin" }
  ],
  "tags": ["incident", "ransomware"],
  "score": 0.87
}`
  },
  urltool: { zh: "hxxps://example[.]org/report?id=42&next=%2Fcase%2Fsample", en: "hxxps://example[.]org/report?id=42&next=%2Fcase%2Fsample" },
  timestamp: { zh: "1719795600000", en: "1719795600000" },
  regex: { zh: "2026-10-13T08:21:00Z source=https://example.org/report?case=sample\n2026-10-13T08:22:00Z source=https://example.net/review", en: "2026-10-13T08:21:00Z source=https://example.org/report?case=sample\n2026-10-13T08:22:00Z source=https://example.net/review" },
  codec: {
    zh: "SGVsbG8sIEZvcmVuc2ljcysr",
    en: "SGVsbG8sIEZvcmVuc2ljcysr"
  },
  hash: {
    zh: "The quick brown fox jumps over the lazy dog",
    en: "The quick brown fox jumps over the lazy dog"
  },
  baseconvert: {
    zh: "0xFF",
    en: "0xFF"
  },
  crypto: {
    zh: "KHOOR ZRUOG",
    en: "KHOOR ZRUOG"
  },
  jwt: {
    zh: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    en: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
  }
};
