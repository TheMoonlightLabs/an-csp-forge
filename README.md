# CSP Forge

**CSP Forge** is a zero-dependency Cloudflare Worker web utility for parsing, auditing, scoring, and hardening `Content-Security-Policy` headers.

## Features
- **Real-Time CSP Parser**: Splits policies into directives, flags duplicates, unknown directives, and deprecated directives.
- **Security Auditor**: Detects `unsafe-inline`, `unsafe-eval`, wildcards (`*`), `data:` script URIs, plaintext `http://` sources, risky public CDNs, and missing `object-src`, `base-uri`, and `frame-ancestors`.
- **Auto-Hardener & Snippets**: Generates a hardened CSP header ready for HTTP, Cloudflare Workers, and Nginx.
- **Strict OWASP Headers**: Serves itself with zero inline scripts (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`.

## Endpoints
- `GET /` — Interactive dark/light web UI
- `GET /health` — Health check (`{"ok":true}`)
- `POST /api/audit` — JSON API accepting `{"policy": "...", "mode": "balanced" | "strict"}`