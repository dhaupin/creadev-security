# Changelog

## 0.3.3

### Fixed

- `sanitizeUrl` now allowlists `http:`, `https:`, `mailto:`, and `tel:`. It
  returns `null` for `javascript:`, `data:`, `vbscript:`, `file:`, unknown
  schemes, protocol-relative URLs, and whitespace-padded schemes.
- `sanitizeFilename` keeps only the basename, strips traversal and leading
  dots, and normalizes whitespace.
- Whitelists are exact-match in both the default firewall and `createFirewall`.
- The default firewall delegates to `createFirewall`, so custom patterns and
  actions apply and configuration is read per call.
- CORS no longer echoes the literal `null` origin for a disallowed origin.
- The rate limiter validates `maxRequests`, handles a zero limit, unrefs its
  timer, and the throttle/debounce helpers are fixed.
- Percent-encoded path traversal is rejected.
- `sanitizeHtml` escapes more characters, `getCsp` no longer includes
  localhost, `createWaf` rejects negative content lengths, and repo-name/input
  validation is hardened.
- Added the docs lane under `docs/`.
