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

import type { CardInfo } from "bankcard";

export function createBankBinLookup(cards: readonly CardInfo[]) {
  const recordsByBin = new Map<string, { records: CardInfo[]; lengths: number[] }>();
  for (const card of cards) {
    const group = recordsByBin.get(card.cardBin) ?? { records: [], lengths: [] };
    group.records.push(card);
    if (!group.lengths.includes(card.len)) group.lengths.push(card.len);
    recordsByBin.set(card.cardBin, group);
  }
  const prefixLengths = [...new Set([...recordsByBin.keys()].map((bin) => bin.length))].sort((a, b) => b - a);

  return (number: string) => {
    for (const length of prefixLengths) {
      const bin = number.slice(0, length);
      const group = recordsByBin.get(bin);
      if (group) return {
        bin,
        expectedLengths: group.lengths,
        candidates: group.records.filter((record) => record.len === number.length),
      };
    }
    return null;
  };
}
