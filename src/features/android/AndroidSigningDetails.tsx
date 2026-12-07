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

import { ErrorNotice } from "../../components/AnalysisNotice";
import { CertificateDetailsList, CopyableValue } from "../../components/CertificateDetails";
import { InfoTable, ToolPanelHeader } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { AndroidSigningInfo, AndroidSigningSigner, AndroidSigningSignerVerification } from "../../models";
import { formatBytes } from "../../utils/files";
import type { AndroidV4Verification } from "./v4Verify";

function signingCheckLabel(t: Translation, passed: boolean | null) {
  return passed === null ? t.androidSigningNotChecked : passed ? t.verified : t.failed;
}

function SigningChecks({ t, checks }: { t: Translation; checks: Array<[string, boolean | null]> }) {
  return (
    <dl className="android-signing-checks">
      {checks.map(([label, passed]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd data-status={passed === null ? "pending" : passed ? "passed" : "failed"}>
            {signingCheckLabel(t, passed)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function SignerVerification({ t, result, certificatePresent }: {
  t: Translation;
  result: AndroidSigningSignerVerification;
  certificatePresent: boolean | undefined;
}) {
  return (
    <>
      {result.selectedAlgorithmId != null && <p className="android-signing-algorithm"><strong>{t.algorithm}</strong> {result.selectedAlgorithm}</p>}
      <SigningChecks t={t} checks={[
        [t.signed_data, result.selectedAlgorithmId == null ? null : result.signatureVerified],
        [t.apk_digest, result.actualDigest ? result.contentDigestVerified : null],
        [t.certificate_public_key, certificatePresent === false ? null : result.publicKeyMatchesCertificate],
        [t.integrity_verification, result.verified],
      ]} />
      {result.expectedDigest && <CopyableValue label={t.androidExpectedApkDigest} value={result.expectedDigest}
        copyLabel={`${t.copy} · ${t.androidExpectedApkDigest}`} t={t} />}
      {result.actualDigest && <CopyableValue label={t.androidCalculatedApkDigest} value={result.actualDigest}
        copyLabel={`${t.copy} · ${t.androidCalculatedApkDigest}`} t={t} />}
    </>
  );
}

const signerKey = (scheme: AndroidSigningSigner["scheme"], index: number) => `${scheme}:${index}`;

export function AndroidV4Details({ result, t }: { result: AndroidV4Verification; t: Translation }) {
  const check = (passed: boolean | null) => signingCheckLabel(t, passed);
  const format = [result.version == null ? null : `v${result.version}`,
    result.complete == null ? null : result.complete ? t.complete : t.stripped].filter(Boolean).join(" · ");
  const recalculated = result.complete === false && Boolean(result.actualRootHash);
  return <>
    <InfoTable rows={[
      [t.v4_result, check(result.verified)],
      [t.format, format || "--"],
      [t.androidV4Signature, result.signatureAlgorithmId == null ? check(result.signatureVerified)
        : `${result.signatureAlgorithm} · ${check(result.signatureVerified)}`],
      [t.certificate_public_key, check(result.publicKeyMatchesCertificate)],
      [t.merkle_root, check(result.rootHashVerified)],
      [t.merkle_tree, recalculated ? t.recalculated_stripped_idsig : check(result.treeVerified)],
      [t.apk_digest_v2_v3, check(result.apkDigestMatchesV2V3)],
      [t.signer_cert_v2_v3, check(result.certificateMatchesV2V3)],
    ]} />
    {result.certificateSha256 && <CopyableValue label={t.signer_certificate_sha_256} value={result.certificateSha256}
      copyLabel={t.copySha256} t={t} />}
    {result.expectedRootHash && <CopyableValue label={t.androidV4ExpectedRootHash} value={result.expectedRootHash}
      copyLabel={`${t.copy} · ${t.androidV4ExpectedRootHash}`} t={t} />}
    {result.actualRootHash && <CopyableValue label={t.androidV4CalculatedRootHash} value={result.actualRootHash}
      copyLabel={`${t.copy} · ${t.androidV4CalculatedRootHash}`} t={t} />}
    {result.errors.length > 0 && <ErrorNotice message={result.errors.join(" · ")} />}
  </>;
}

export function AndroidSigningDetails({ signing, t }: { signing: AndroidSigningInfo; t: Translation }) {
  const verification = signing.verification;
  const jar = verification?.jarV1?.present ? verification.jarV1 : undefined;
  const results = verification?.signerResults ?? [];
  const resultBySigner = new Map(results.map(result => [signerKey(result.scheme, result.signerIndex), result]));
  const signerKeys = new Set(signing.signers.map(signer => signerKey(signer.scheme, signer.index)));
  const titleFor = (scheme: AndroidSigningSigner["scheme"], index: number) => `${scheme.toUpperCase()} · ${t.androidSigner} #${index}`;

  return <>
    <InfoTable rows={[
      [t.signing_block, signing.present ? t.present : "--"],
      [t.signing_block_schemes, signing.schemes.join(" + ") || "--"],
      [t.cryptographically_checked, verification?.checkedSchemes.map((scheme) => scheme.toUpperCase()).join(" + ") || "--"],
      [t.signers, String(signing.signers.length + Number(Boolean(jar)))],
      [t.block_offset, signing.blockOffset == null ? "--" : `0x${signing.blockOffset.toString(16).toUpperCase()}`],
      [t.block_size, signing.blockSize ? formatBytes(signing.blockSize) : "--"],
      [t.androidCentralDirectory, signing.centralDirectoryOffset == null ? "--" : `0x${signing.centralDirectoryOffset.toString(16).toUpperCase()}`],
      [t.unknown_pair_ids, signing.unknownPairIds.join(", ") || "--"],
      [t.integrity_verification, verification?.status === "verified" ? t.verified : verification?.status === "failed" ? t.failed : t.not_available],
      [t.verification_time, verification ? `${verification.durationMs} ms` : "--"]
    ]} />
    {signing.warnings.length > 0 && <div className="forensic-inline-note">{signing.warnings.join(" · ")}</div>}
    {verification?.errors.length ? <ErrorNotice message={verification.errors.join(" · ")} /> : null}
    {verification?.warnings.length ? <div className="forensic-inline-note">{verification.warnings.join(" · ")}</div> : null}
    {jar && (
      <section className="tool-panel android-signing-signer android-signer-review" aria-label={`V1 · ${t.androidSigner}`}>
        <ToolPanelHeader title={`V1 / JAR · ${t.androidSigner}`} subtitle={jar.signerBase || undefined} />
        <InfoTable rows={[
          [t.manifest_entries, `${jar.verifiedEntries} / ${jar.manifestEntries}`],
          ...(jar.perSectionTotal ? [[t.androidManifestSectionDigests, `${jar.perSectionVerified ?? 0} / ${jar.perSectionTotal}`]] satisfies Array<[string, string]> : []),
        ]} />
        <SigningChecks t={t} checks={[
          [t.sf_manifest_digest, jar.sfManifestDigestPresent === false ? null : jar.sfManifestDigestVerified],
          [t.cms_signature, jar.cmsSignatureVerified],
          [t.integrity_verification, jar.verified],
        ]} />
        {jar.signerCertificateSha256 && <CopyableValue label={t.signer_certificate_sha_256} value={jar.signerCertificateSha256}
          copyLabel={t.copySha256} t={t} />}
      </section>
    )}
    {signing.signers.map((signer) => {
      const key = signerKey(signer.scheme, signer.index);
      const result = resultBySigner.get(key);
      const title = titleFor(signer.scheme, signer.index);
      return (
        <section className="tool-panel android-signing-signer android-signer-review" key={key} aria-label={title}>
          <ToolPanelHeader title={title} subtitle={signer.minSdk == null ? undefined : `SDK ${signer.minSdk}–${signer.maxSdk ?? "?"}`} />
          {result ? <SignerVerification t={t} result={result} certificatePresent={signer.certificates.length > 0} />
            : <SigningChecks t={t} checks={[[t.integrity_verification, null]]} />}
          <InfoTable rows={[
            [t.signature_algorithms, signer.signatures.map((item) => item.name).join(", ") || "--"],
            [t.digest_algorithms, signer.digests.map((item) => item.name).join(", ") || "--"],
            [t.public_key, formatBytes(signer.publicKeySize)],
            [t.additional_attributes, signer.attributes.join(", ") || "--"]
          ]} />
          {signer.publicKeySha256 && <CopyableValue label={t.androidPublicKeyFingerprint} value={signer.publicKeySha256}
            copyLabel={`${t.copy} · ${t.androidPublicKeyFingerprint}`} t={t} />}
          {signer.certificates.length ? <CertificateDetailsList certificates={signer.certificates} t={t} />
            : <p className="forensic-inline-note">{t.no_signer_certificate_parsed}</p>}
          {signer.notes.length > 0 && <div className="forensic-inline-note">{signer.notes.join(" · ")}</div>}
        </section>
      );
    })}
    {results.filter(result => !signerKeys.has(signerKey(result.scheme, result.signerIndex))).map((result) => (
      <section className="tool-panel android-signing-signer android-signer-review" key={signerKey(result.scheme, result.signerIndex)}
        aria-label={titleFor(result.scheme, result.signerIndex)}>
        <ToolPanelHeader title={titleFor(result.scheme, result.signerIndex)} />
        <SignerVerification t={t} result={result} certificatePresent={undefined} />
      </section>
    ))}
  </>;
}
