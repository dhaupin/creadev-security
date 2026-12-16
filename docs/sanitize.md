# Sanitizers and WAF

## Paths

`sanitizePath` returns `null` for absolute paths, Windows drives, `..`, and
anything outside `[A-Za-z0-9_./-]`. `sanitizeRepoName` rejects `.` and `..`
and allows GitHub-style names up to 100 chars.

## URLs

`sanitizeUrl` allowlists `http:`, `https:`, `mailto:`, and `tel:`. Relative
paths are returned unchanged. `javascript:`, `data:`, `vbscript:`, `file:`,
unknown schemes, and `//host` return `null`.

## Filenames

`sanitizeFilename` takes the basename, collapses `..`, strips leading dots and
control characters, turns whitespace into `-`, and keeps `[A-Za-z0-9._-]`.
`my file.txt` becomes `my-file.txt`; `../../etc/passwd` becomes `passwd`.

## HTML

`sanitizeHtml` uses the supplied DOMPurify instance when present. The fallback
removes script/iframe/object/embed/style/link/meta elements, inline `on*`
handlers, and dangerous `href`/`src` protocols. It is not a replacement for
DOMPurify on untrusted HTML.

## WAF

`createWaf({ maxBodySize })` checks `Content-Length` and query patterns. A
missing `Content-Length` is allowed; a negative, non-numeric, or oversized
value is rejected.

## Headers and client IP

`getCsp()` does not include localhost in `connect-src`; add it explicitly for
local development. `getClientIP()` trusts proxy headers, so only use it behind
a proxy that overwrites `CF-Connecting-IP`/`X-Forwarded-For`; otherwise the
client controls the value.

## Hardening in 0.3.4

`sanitizeUrl` rejects URL credentials and preserves path spaces as `%20`;
`sanitizeFilename` prefixes Windows reserved stems; `sanitize('header')`
strips CRLF and `sanitizeText` drops bidi controls; `createWaf` is stateless,
decodes queries before matching, and matches any `on*=` handler; the CSP adds
`object-src 'none'`, `base-uri 'self'`, and `form-action 'self'`.
