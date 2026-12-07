# Offline operation and builds / 离线使用与构建

[Documentation](README.md) · [Release engineering](RELEASE.md)

## Distribution contract

The `offline-static.zip` release is a complete browser application distribution. It includes app JS/CSS, workers, WASM, CyberChef, OpenCC dictionaries, IP/mobile-prefix/administrative-division datasets, license notices and HEIC codec corresponding sources. First use needs neither Internet access nor a populated browser cache.

The website build has a separate policy and may use configured CDNs or on-demand lookup data. A source ZIP is also a different artifact: it requires a prepared development toolchain to build.

## Download and verify / 下载与校验

Download the offline ZIP and its matching SHA-256 checksum file from the [latest published release](https://github.com/DyNooob/ForensicsPP/releases/latest).

Run in the directory containing both files, replacing `vX.Y.Z` with the version you downloaded.

```sh
# macOS
shasum -a 256 ForensicsPP-vX.Y.Z-offline-static.zip
# Linux
awk '$2 == "ForensicsPP-vX.Y.Z-offline-static.zip"' SHA256SUMS-vX.Y.Z.txt | sha256sum --strict -c -
```

Windows PowerShell:

```powershell
Get-FileHash .\ForensicsPP-vX.Y.Z-offline-static.zip -Algorithm SHA256
```

Compare the complete digest with the checksum file. A checksum detects changed bytes; its trust depends on obtaining the checksum from the intended release. There is no separate signed-checksum claim for this version.

## Launch / 启动

Extract the complete folder and double-click `index.html` in current Chrome or Edge. It runs under `file://`; no Python, Node.js, terminal or local server is required.

The application creates self-contained Blob workers. YARA, HEIC, OpenCC, PDF, QR recognition and browser-artifact analysis load compressed engines from sibling scripts when first needed. SQLite and browser-artifact analysis share one copy of SQLite WASM. Lookup data is read from compressed local files in `lookup/` when a query first needs it. Keep the complete folder for the local engines, lookup files, CyberChef, legal notices and codec sources. An existing static host can also serve the same files.

The IPv4, IPv6, mobile-prefix and administrative-division packs appear as included in Settings. The app checks the size and SHA-256 of each pack when first loaded by the lookup worker. The clock uses the computer time in the offline package. Open the clock details to copy the displayed UTC time.

## Package layout

| Path | Purpose |
| --- | --- |
| `index.html`, emitted static assets | Application and analysis runtime |
| `cyberchef/` | Bundled CyberChef engine, modules and upstream notices |
| `lookup/` | Fixed-version lookup data and provenance manifest |
| `licenses/`, `THIRD_PARTY_NOTICES.txt`, `LICENSE.txt` | Dependency/data and project licensing |
| `sources/heic-sources.tar.gz` | Codec corresponding sources and build instructions |
| `OFFLINE_MANIFEST.json` | Distribution identity and lookup/source integrity records |
| `RELEASE_NOTES.md`, `TOOL_AUDIT.md` | Release behavior and validation scope |

## Network and storage boundaries

Every packaged HTML entry, including standalone CyberChef, restricts scripts, styles, workers and connections to permitted local/data/blob sources. CDN build variables do not select runtime resources in an offline build. Lookup failure does not trigger a remote fallback. Explicitly external CyberChef operations such as external HTTP requests cannot work under this policy.

This is an application resource policy, not a guarantee about operating-system traffic, browser extensions or other programs. Browser storage can still retain supported workspace data. Use the application's Local Data settings and the browser's own data controls according to your environment requirements.

## Rebuild on a prepared machine / 重建

Prerequisites: the source checkout, Node.js 22.13+, npm 10+ and the locked dependency tree already installed with `npm ci`. Dependency installation is a separate preparation step; it may require network access unless an appropriate local npm cache/mirror is available.

Import the fixed data and codec sources from an already downloaded, checksum-verified offline release:

```sh
npm run prepare:offline -- --package /absolute/path/ForensicsPP-vX.Y.Z-offline-static.zip
npm run build:offline
node scripts/verify-offline.mjs
npm run smoke:offline
npm run release:package -- --variant offline
```

`prepare:offline` reads the local ZIP and verifies the lookup datasets and HEIC source archive against the sizes and SHA-256 hashes pinned in the source checkout. It checks every input before replacing any local file and reuses files that already match. Use an archive that matches the checkout's pinned data and codec versions.

The package verifier checks that `index.html` and the offline manifest agree on the version. It also checks the page policy, bundled CyberChef, local HTML references and the four lookup files pinned by this source checkout. Use the corresponding source tag to verify a historical build with a different data set. A checksum list can cover several ZIP variants. The Linux command above checks the offline ZIP entry alone.

The build reads `release/lookup-data/<sha256>` and `release/offline-inputs/heic-sources.tar.gz`. Set `OFFLINE_INPUT_ROOT` during both import and build to use a different local directory. The build checks the configured files and the installed `heic-to` version before bundling the corresponding source archive. `build:standalone` uses the same inputs. `VENDOR_CDN_URL` and `ASSET_CDN_URL` are ignored by both the offline Vite stage and finalization.

A prepared build can be tested against misleading ambient CDN configuration:

```sh
VENDOR_CDN_URL=https://must-not-load.invalid \
ASSET_CDN_URL=https://must-not-load.invalid npm run build:offline
```

This verifies resource selection; it does not download from the example host. Browser validation opens the package directly under `file://` with a closed network proxy, a fresh browser context, local data queries and representative worker/WASM operations. No server is started for that test. See [validation](VALIDATION.md) for the limits of that check.

## Known boundaries

- Use a current Chrome or Edge browser. Browser security restrictions must not be disabled.
- Lookup data is static and dated; it is not live positioning or authoritative ownership information.
- HEIC support is best effort within decoder/resource limits; damaged or unusual encodings may not preview.
- Tool size limits and browser memory limits still apply when fully offline.
- Phone dataset upstream licensing is documented separately in [LICENSING.md](LICENSING.md).
