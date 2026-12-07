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

import React from "react";
import { ResponsiveDataTable, ToolPanelHeader } from "../../components/ui";
import type { Translation } from "../../i18n";
import { jwtTimeClaims, type JwtTimeStatus } from "./analyzer";

const timeLabels = {
  missing: "jwtTimeMissing",
  invalid: "jwtTimeInvalid",
  issued: "jwtTimeIssued",
  future: "jwtTimeFuture",
  started: "jwtTimeStarted",
  waiting: "jwtTimeWaiting",
  expired: "jwtTimeExpired",
  unexpired: "jwtTimeUnexpired",
} satisfies Record<JwtTimeStatus, keyof Translation>;

export function JwtTimeClaims({ payload, t }: { payload: Record<string, unknown>; t: Translation }) {
  const [now, setNow] = React.useState(Date.now);
  React.useEffect(() => {
    const refresh = () => setNow(Date.now());
    const timer = window.setInterval(refresh, 1_000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [payload]);
  return <section className="tool-panel wide-panel jwt-time-panel">
    <ToolPanelHeader title={t.jwtTimeClaims}
      subtitle={t.jwtReferenceTime + " · " + new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z")} />
    <ResponsiveDataTable className="jwt-time-table" headings={[t.claims, t.jwtRawSeconds, "UTC", t.status]}
      rows={jwtTimeClaims(payload, now).map(({ name, value, utc, status }) => ({
        key: name,
        cells: [<code>{name}</code>, typeof value === "number" || typeof value === "string" ? String(value).slice(0, 100) : value === null ? "null" : "–",
          utc ? <time dateTime={utc}>{utc.replace(/\.000Z$/, "Z")}</time> : "–",
          <span className="jwt-claim-status" data-status={status}>{t[timeLabels[status]]}</span>],
      }))} />
  </section>;
}
