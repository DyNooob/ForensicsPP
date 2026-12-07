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

import type { BackgroundWorkspaceActivity } from "../core/runtime/workspaceActivity";

export type WorkspaceActivityIndicator = BackgroundWorkspaceActivity & { descriptionId: string };

export function WorkspaceActivityBadge({ activity }: { activity?: WorkspaceActivityIndicator | null }) {
  if (!activity) return null;
  return <span className="top-action-count workspace-activity-count" data-activity={activity.state} aria-hidden="true">
    {activity.count.toLocaleString()}
  </span>;
}
