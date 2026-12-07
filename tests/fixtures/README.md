# Test fixtures

[Validation guide](../../docs/VALIDATION.md)

Fixtures exercise the production parsers and import contracts. Never add real case evidence, live credentials or private user content. Keep provenance and independent expected values next to the fixture.

## Generated known-evidence cases

| File | Construction / expectation |
| --- | --- |
| `embedded-signatures.bin` | Generated signatures at known offsets; expected carving locations in `expected.json` |
| `sqlite-deleted-record.sqlite` | Controlled SQLite settings and deleted content; expected fragment/limitation behavior in `expected.json` |
| `pcap-cert-chain.pem` | Local test leaf and issuer certificates, in TLS order. The leaf uses `CN=fixture.example.test`, issuer `CN=Fixture Root`, and serial `1001`. The tests independently calculate the DER SHA-256 fingerprints and read certificate dates with Node X.509. |

`scripts/gen-validation-fixtures.mjs` regenerates the binary and SQLite cases. Inspect its prerequisites and diffs before replacing committed bytes. `npm run validate` drives the actual analyzers; it does not generate fixtures automatically.

## APK signature samples

The APKs contain a synthetic Android manifest and were signed with temporary local RSA keys. The samples include the public signing certificates.

| File | Construction / expectation | SHA-256 |
| --- | --- | --- |
| `apk-signing-v1.apk` | JDK `jarsigner` V1-only fixture verified by `jarsigner -verify`. | `21e9ac0ab4e1c9559b3fe9419683fd1164484d4c8aee524312e1f6d82a51aa51` |
| `apk-signing-v2.apk` | Signed with the local APK signing tool. The certificate subject is `CN=Fixture APK signer`. | `dce31c2b6c75e8ed2cc0c4e2a81fc0156e688cd884e9c884e294c665b5dd6936` |
| `apk-signing-sdk-v4.apk` | Re-signed from `apk-signing-v2.apk` with Android `apksig` 8.12.0 and the temporary `CN=Local V4 Test Fixture` certificate. Android `ApkVerifier` independently passed both V2 and V4. | `11823962071da3bc7b0908023a7bb1e8d1401cf3e97c24493e2e5fe9b99e0930` |
| `apk-signing-sdk-v4.apk.idsig` | Matching complete v2-format V4 companion from the same SDK run. The embedded Merkle tree is 4,096 bytes. | `2fe013e8043139d9c8fd03061e856b87a516aaaac25026c019ecdbacd03b9f2d` |

## Android binary manifest

`android-permission-api.axml` is a generated 772-byte manifest for `test.forensics.axml` with a UTF-8 string pool. It requests CAMERA through API 22 and READ_CONTACTS from API 23 through 32. Both upper bounds are typed integers, and the start-element attribute offset is relative to the element extension. SHA-256 `73cdcd126012812e2a494053cac00e40b9367f8a3193e79c26e1ed0c47a1d741`. [AOSP binary resource format](https://android.googlesource.com/platform/frameworks/base/+/368cd19d031f5a0b219ea92531d11ccb0ee66c4d/libs/androidfw/include/androidfw/ResourceTypes.h)

## Public EVTX

`Application.evtx` comes from the public test fixtures of [NickSmet/ts-evtx](https://github.com/NickSmet/ts-evtx/tree/main/test/fixtures), retrieved 2026-07-12. The upstream project is MIT licensed.

- Original path: `test/fixtures/Application.evtx`.
- SHA-256: `1b30b76425cc7d68c3e8aab718b2695bfcb60f2ba66eff3a73bcbfb923f6726c`.

## Case-package compatibility and rejection

The `.fppcase` files include historical 1.0/1.1 package shapes, a historical beta snapshot and deliberately tampered input. They verify backward compatibility, safe import and integrity failure behavior; do not replace them with only current-format exports.

## Optional local samples

The 1.0 HEIC browser check used exifr's public `test/fixtures/heic-iphone.heic`. It is a local test input under `tmp/`, not a committed fixture or release asset. The smoke's fixture-specific assertion requires that explicit input; no hidden download occurs during an offline build.
