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

import { Pagination } from "antd";
import type { Translation } from "../../i18n";

const PAGE_SIZE = 50;

export function androidDirectoryPage(total: number, requestedPage: number) {
  const page = Math.min(requestedPage, Math.max(1, Math.ceil(total / PAGE_SIZE)));
  const first = (page - 1) * PAGE_SIZE;
  return { page, first, end: Math.min(first + PAGE_SIZE, total) };
}

export function AndroidDirectoryPagination({ total, page, first, end, label, pageLabel, t, onChange }: {
  total: number;
  page: number;
  first: number;
  end: number;
  label: string;
  pageLabel: string;
  t: Translation;
  onChange: (page: number) => void;
}) {
  return (
    <div className="android-directory-navigation">
      <span role="status">
        {total ? `${(first + 1).toLocaleString()}–${end.toLocaleString()}` : "0"}
        {" / "}{total.toLocaleString()}
      </span>
      {total > PAGE_SIZE && (
        <Pagination simple current={page} total={total} pageSize={PAGE_SIZE} showSizeChanger={false}
          aria-label={label} locale={{ jump_to: pageLabel, prev_page: t.previous, next_page: t.next }}
          onChange={onChange} />
      )}
    </div>
  );
}
