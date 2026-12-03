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

export function zipWithRepeatedNames() {
  const firstName = "notes-a.txt";
  const secondName = "notes-b.txt";
  const zip = zipSync({ [firstName]: strToU8("entry one"), [secondName]: strToU8("entry two") }, { level: 0 });
  const view = new DataView(zip.buffer);
  const directory = view.getUint32(zip.length - 6, true);
  const secondRecord = directory + 46 + firstName.length;
  const secondHeader = view.getUint32(secondRecord + 42, true);
  const sharedName = strToU8(firstName);
  zip.set(sharedName, secondRecord + 46);
  zip.set(sharedName, secondHeader + 30);
  return zip;
}
