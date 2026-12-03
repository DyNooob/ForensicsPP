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

import { AButton } from "./ui";
import type { Translation } from "../i18n";
import type { X509CertificateFields } from "../models";
import { copyText } from "../utils/clipboard";
import { formatBytes } from "../utils/files";

export function MetadataList({ fields }: { fields: ReadonlyArray<readonly [string, string | undefined]> }) {
  const available = fields.filter(([, value]) => value && value !== "--");
  if (!available.length) return null;
  return <dl className="certificate-metadata">
    {available.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
  </dl>;
}

export function CopyableValue({ label, value, copyLabel, t }: {
  label: string;
  value: string;
  copyLabel: string;
  t: Translation;
}) {
  return <div className="copyable-value">
    <div><span>{label}</span><AButton variant="text" aria-label={copyLabel} onClick={() => void copyText(value)}>{t.copy}</AButton></div>
    <code>{value}</code>
  </div>;
}

export function CertificateDetailsList({ certificates, t }: {
  certificates: ReadonlyArray<Partial<X509CertificateFields> & { size: number; sha256: string }>;
  t: Translation;
}) {
  return <ol className="certificate-details-list" role="list" aria-label={t.certificates}>
    {certificates.map((certificate, index) => (
      <li key={`${certificate.sha256}-${index}`} className="certificate-details-card">
        <div className="certificate-details-heading"><strong>#{index + 1}</strong><span>{formatBytes(certificate.size)}</span></div>
        <CopyableValue label="SHA-256" value={certificate.sha256} copyLabel={`${t.copySha256} #${index + 1}`} t={t} />
        <MetadataList fields={[
          [t.certificateSubject, certificate.subject],
          [t.certificateIssuer, certificate.issuer],
          [t.serial, certificate.serial],
          [t.certificateValidFrom, certificate.validFrom],
          [t.certificateValidUntil, certificate.validTo],
        ]} />
      </li>
    ))}
  </ol>;
}
