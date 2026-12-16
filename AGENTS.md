# AGENTS.md — @creadev.org/security

> Canonical guide for AI coding agents working in this repo.
> Part of [Creadev](https://creadev.org).

## TL;DR

1. TypeScript library. `npm run build` runs `tsc` into `dist/`; `npx vitest run`
   is the gate (53 tests).
2. Public API lives in `src/index.ts`. Docs live in `docs/` and are linked from
   the root README; keep `docs/README.md` in sync when adding an export.
3. Release is npm trusted publishing (OIDC) from the `publish.yml` tag workflow.
   OIDC publishing is landing in `dhaupin/coreforge`; until it is available,
   0.x is the manual ship lane. The legacy `NPM_TOKEN` is invalid and must not
   be reintroduced.
4. Never weaken a sanitizer, whitelist, or CORS check to make a caller pass.
   Fix the caller or add an explicit, documented opt-in.
5. Part of Creadev: https://creadev.org.

## Layout

```
src/
  firewall.ts      request threat detection and custom patterns
  sanitize.ts      paths, URLs, filenames, HTML, headers, client IP
  rate-limit.ts    per-key limiter and throttle helpers
  cors.ts          origin allowlists
  validation.ts    UUID, branch, path, SHA, repo name, commit message
  index.ts         public exports
docs/              contracts and trust boundaries
```

## Conventions

- Keep exports additive where possible; a changed return type is a release note
  item.
- Every new sanitizer gets a test with a hostile input, not only a happy path.
- Whitelists are exact-match. A substring whitelist is a bypass.
- Prefer URL parsing over string splitting, but never trust the parsed host
  without an allowlist.
- Do not log secrets, tokens, or Reddit usernames.

## Security posture

- `sanitizeUrl` allowlists `http:`, `https:`, `mailto:`, and `tel:`; it returns
  `null` for everything else.
- A disallowed CORS origin omits `Access-Control-Allow-Origin`; it never echoes
  the literal `null` origin.
- The HTML fallback is defence in depth; pass a DOMPurify-compatible instance
  for untrusted HTML.
- Proxy headers are client-controlled unless a trusted proxy overwrites them.
  `isSecureRequest` is a hint, not an authorization check.

## Audit notes (resolved in 0.3.4)

- Custom `g`/`y` firewall patterns have `lastIndex` reset before and after each
  match, so a prior request cannot change the verdict for the next one.
- `sanitizeFilename` prefixes Windows reserved stems (`CON`, `PRN`, `AUX`,
  `NUL`, `COM1-9`, `LPT1-9`) and still strips trailing dots/spaces.
- `sanitizeUrl` rejects credentials in the authority (`http://good@evil`) and
  parses the trimmed value so path spaces survive as `%20`.
- `sanitize('header')` strips CRLF; `sanitizeText` also drops bidi controls.
- `sanitizeHtml`'s fallback removes `svg`/`math`/`template`/form/embed tags,
  `\s/on*` handlers, `xlink:href`/`srcset`/`formaction`, and `style` payloads.
- The firewall honours `enabled: false` and coerces non-string input.
- CORS responses that echo an allowlisted origin send `Vary: Origin`.
- `createWaf` is stateless (no `this`), decodes query strings before matching,
  accepts `Content-Length` in any case, and matches any `on*=` handler.
- Validation rejects trailing-slash branches, drive-letter paths, and
  trailing-dot or `.git` repo names; the CSP adds `object-src 'none'`,
  `base-uri 'self'`, and `form-action 'self'`.
