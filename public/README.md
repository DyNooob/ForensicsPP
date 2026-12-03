# Forensics++ static website artifact

This directory contains a built Forensics++ web application. Serve it from the configured site root using a static HTTP(S) server. Client routes without a generated page need SPA fallback to `index.html`; missing JS/WASM paths must not return that fallback.

For a ready-to-run local package, download the complete `offline-static.zip` from GitHub Releases. Extract the full folder and open its `index.html` directly. It includes lookup data, runtime resources and notices.

- Project: [DyNooob/ForensicsPP](https://github.com/DyNooob/ForensicsPP)
- Documentation: [repository docs](https://github.com/DyNooob/ForensicsPP/tree/main/docs)
- Project code: MIT licensed; third-party components/data retain their own terms.

Keep `index.html` with its supporting resources. This web build uses HTTP(S) for its workers and WASM.
