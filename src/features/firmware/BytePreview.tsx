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
import { ReaderBytePreview } from "../../components/ReaderBytePreview";
import type { EvidenceReader } from "../../core/evidence/reader";
import type { Translation } from "../../i18n";
import { firmwarePreviewRange, previewFirmwareObject, type FirmwareAnalysisSession, type FirmwareObject } from "./analyzer";

export type FirmwarePreviewTarget = { kind: "source"; offset: number } | { kind: "object"; object: FirmwareObject };

export function FirmwareBytePreview({ reader, session, target, active, sourceAction, t }: {
  reader: EvidenceReader;
  session: FirmwareAnalysisSession;
  target: FirmwarePreviewTarget;
  active: boolean;
  sourceAction?: React.ComponentProps<typeof ReaderBytePreview>["sourceAction"];
  t: Translation;
}) {
  const object = target.kind === "object" ? target.object : null;
  const expanded = object !== null && object.origin !== "signature";
  const { base, length } = object ? firmwarePreviewRange(reader, session, object) : { base: 0, length: reader.size };
  const read = React.useCallback((start: number, length: number, signal: AbortSignal) => object
    ? previewFirmwareObject(reader, session, object, length, signal, start - base)
    : reader.read(start, length, { signal }), [reader, session, object, base]);

  return <ReaderBytePreview base={base} length={length} initialOffset={target.kind === "source" ? target.offset : base}
    read={read} active={active} name={object && expanded ? object.id : session.analysis.name} sourceAction={sourceAction}
    offsetLabel={expanded ? t.firmwareEntryOffset : t.sourceFileOffset} emptyMessage={t.firmware_preview_unavailable} t={t} />;
}
