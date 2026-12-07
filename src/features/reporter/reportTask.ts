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

import { runWorkerTask } from "../../utils/workerTask";
import type { ReportTaskRequest, ReportTaskResult } from "./reportRender";

export function runReportTask(request: ReportTaskRequest, signal: AbortSignal) {
  return runWorkerTask<ReportTaskRequest, ReportTaskResult>({
    createWorker: () => new Worker(new URL("./report-render.worker.ts", import.meta.url), { type: "module" }),
    request,
    signal,
    timeoutMs: 60_000,
  });
}
