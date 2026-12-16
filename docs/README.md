# @creadev.org/security docs

Part of [Creadev](https://creadev.org).

Shared security utilities for weisync, Threadforge, migrare, and the rest of
the struct family. The root [README](../README.md) has install and quick start;
these pages cover the contracts and trust boundaries.

| Page | Covers |
|---|---|
| [firewall](./firewall.md) | Threat detection, actions, custom patterns, whitelist semantics |
| [sanitizers](./sanitize.md) | Paths, URLs, filenames, HTML, WAF, headers, client IP |
| [rate-limit](./rate-limit.md) | Per-key limiter and throttle helpers |
| [cors](./cors.md) | Origin allowlists and the null-origin rule |
| [validation](./validation.md) | UUID, branch, path, SHA, repo name, commit message |

## Security defaults

- `sanitizeUrl` allowlists `http:`, `https:`, `mailto:`, and `tel:`. It returns
  `null` for `javascript:`, `data:`, `vbscript:`, `file:`, unknown schemes, and
  protocol-relative URLs.
- `sanitizeFilename` keeps only the basename and a conservative character set;
  path components, leading dots, and traversal sequences are removed.
- Whitelists are exact-match. A substring whitelist is a bypass.
- A disallowed CORS origin omits `Access-Control-Allow-Origin`; it never
  returns the literal `null` origin.
- The HTML fallback in `sanitizeHtml` is defence in depth only. Pass a
  DOMPurify-compatible instance for untrusted HTML.
