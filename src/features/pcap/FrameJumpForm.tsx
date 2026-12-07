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
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";

export function FrameJumpForm({ t, onJump }: { t: Translation; onJump: (frame: number) => boolean }) {
  const [value, setValue] = React.useState("");
  const [error, setError] = React.useState("");
  const errorId = React.useId();

  const submit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const match = /^#?([0-9]+)$/.exec(value.normalize("NFKC").trim());
    const frame = match ? Number(match[1]) : NaN;
    if (!Number.isSafeInteger(frame) || frame < 1) {
      setError(t.pcapFrameNumberInvalid);
    } else {
      setError(onJump(frame) ? "" : t.pcapFrameNotAvailable);
    }
  };

  return <form className="pcap-frame-jump" onSubmit={submit}>
    <label className="stack-label">{t.pcapIndexFrameNumber}
      <input className="text-input" inputMode="numeric" value={value} size={10}
        aria-invalid={Boolean(error)} aria-describedby={error ? errorId : undefined}
        onChange={(event) => { setValue(event.currentTarget.value); setError(""); }} />
    </label>
    <AButton variant="outlined" htmlType="submit" disabled={!value.trim()}>{t.pcapIndexJump}</AButton>
    {error && <span id={errorId} className="analysis-text-warn" role="alert">{error}</span>}
  </form>;
}
