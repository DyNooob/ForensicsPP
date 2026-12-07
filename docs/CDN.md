# Hosting and CDN / 静态部署与 CDN

[Documentation](README.md) · [Release engineering](RELEASE.md) · [Preview deployment](preview-deploy-runbook.md)

## Distribution modes

| Mode | Build | Deployment contract |
| --- | --- | --- |
| Standard website | `npm run build` | App chunks/styles/workers/WASM are served from the website origin; website lookup data can remain on-demand |
| Vendor CDN | `npm run build:cdn` | Matching emitted vendor modules/styles hosted on the configured resource origin |
| Full resource CDN | `npm run build:resources` | Versioned app/resources with same-origin worker entry bridges and validated cross-origin payloads |
| Complete offline | `npm run build:offline` | Local resources/data/sources, local-resource policy and no runtime CDN fallback |

Do not deploy a CDN-configured HTML entry before its exact referenced content hashes exist on the resource origin. A working CDN hostname alone is insufficient.

## Standard static hosting

Serve `dist/` from the domain root over HTTPS. Return real MIME types for JavaScript, CSS and WASM. For client routes without a generated static page, fall back to `/index.html`; missing asset paths must return a useful 404 rather than the HTML shell.

Example Nginx shape (adapt paths and TLS in your own environment):

```nginx
location /assets/ { try_files $uri =404; }
location /cyberchef/ { try_files $uri =404; }
location /lookup/ { try_files $uri =404; }
location / { try_files $uri $uri/ /index.html; }
```

`public/CNAME` records the project custom domain. The Pages workflow builds and verifies the static artifact before deployment. Ordinary push-triggered publication uses same-origin resources. Its optional manual `use_cdn` input enables repository-configured resource variables only when the operator deliberately selects it.

## Vendor CDN preparation

```sh
npm run build:cdn
npm run smoke:cdn
```

This creates the website artifact plus `release/ForensicsPP-vendor-cdn.zip`. Deploy the resource archive with its expected root layout and CORS/cache configuration, then run `npm run verify:cdn` before deploying the matching website. The package contains emitted ESM, not unrelated public UMD replacements.

The ZIP uses paths relative to the CDN origin, including any path prefix configured in the CDN URL. Its manifest lists all packaged resources, including older assets retained for existing tabs. Use `CDN_RELEASE_DIR` to stage a local package separately from existing release files.

## Full resource CDN preparation

```sh
npm run build:resources
npm run smoke:resources
```

The resource archive and manifest use a source-build identity. Keep that commit and the intended deployment branch consistent; do not add a commit and then reuse resources generated under the previous identity.

Upload `release/ForensicsPP-resource-cdn.zip`, preserve old referenced hashes/releases and verify with `npm run verify:resources`. The verifier checks each listed resource for status, CORS, MIME, byte count and SHA-256. Resource mirrors include pinned lookup data with stable content-addressed paths. `ASSET_CDN_URL` takes precedence over vendor-only configuration. Changing bytes at an existing immutable URL requires a new build identity.

The current repository's resource hostname is configured through Actions variables. This document intentionally contains no server credentials or private deployment addresses. Host-specific settings belong in the deployment environment, not source.

## Worker and cache boundaries

Worker entry points remain same-origin where required; full-resource mode imports the corresponding payload through a local bridge. Changing Vite's `base` alone is not a safe substitute for this architecture.

Service-worker cache identity includes the version, shell, emitted asset names and worker policy. The worker caches resources from the CDN directories declared by the build. Keep old immutable assets available for clients with older HTML or cached resources.

## Failure and rollback

A missing/mismatched resource fails validation. Use a standard same-origin build or a previously verified deployment rather than silently combining mismatched modules. Do not introduce a second React instance as a runtime fallback. CDN verification does not replace checking the final deployed HTML, tool routes and worker execution.

Offline builds ignore both CDN variables throughout Vite and finalization. Test the offline ZIP independently; success in either website mode is not evidence of offline completeness.

## Cached-page compatibility

Cached HTML and already-open workspaces can still request older `/assets/` URLs after a deployment or a switch to CDN mode. The Pages workflow tracks the current build's assets separately from the two most recent distinct historical asset sets. The `deployment-compatibility.json` manifest records this grouping. If the latest Pages artifact has expired, the workflow uses the published site's manifest and any older artifact it still has. Legacy manifests remain readable during the transition.

The complete Pages artifact has a 128 MiB limit. The current build and newest distinct historical set must fit in full. An older set is included only if the whole set fits. Current HTML, the service worker and current worker bridges stay in place. The workflow refreshes the cache fingerprint and verifies the resulting artifact before deploying.

The browser keeps already-cached hashed assets from one prior build available to open tabs. Offline navigation and same-origin worker bridges use the current build's cache. The service worker checks JavaScript, CSS and WASM media types before caching them. If an asset request returns cacheable HTML or a cacheable missing-file response, it makes one retry with the browser HTTP cache bypassed. A first visit to a CDN build still depends on reaching its CDN entry.

For recovery, the manual `source_ref` input can redeploy an existing application tag using the current deployment workflow. This allows restoring a validated CDN release without inventing a new resource prefix for a workflow-only repair. The deployment helper always comes from the workflow revision; application bytes come from the selected source revision.

### HTML cache freshness

The production Cloudflare zone has a narrowly scoped cache rule named `ForensicsPP HTML and service worker freshness`: for the apex and `www` host, directory URLs, `.html` files and `/sw.js` bypass edge/browser caching. Hashed runtime JS/CSS on the resource CDN keep their existing caching policy. Purging the main HTML and stale negative asset responses restored the homepage during the 2026-11-10 incident. Do not clear application storage or evidence workspaces as a deployment repair step.

GitHub's deploy-pages action caps its synchronization timeout at 10 minutes. A deployment stuck in `syncing_files` is not a successful publication; inspect the deployment result and live URLs before reporting completion.
