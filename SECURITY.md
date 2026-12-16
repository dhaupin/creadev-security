# Security Policy

Part of [Creadev](https://creadev.org).

## Supported versions

The latest 0.x release of `@creadev.org/security` receives security fixes.

## Reporting a vulnerability

Email **security@creadev.org** with a minimal reproduction, the affected
version, and the impact. Do not open a public issue for an unpatched
vulnerability.

## Scope

This package provides sanitizers, a request firewall, a rate limiter, CORS
helpers, and input validation. A bypass of a documented allowlist or sanitizer
is in scope. A caller that deliberately weakens a control (for example by
passing untrusted HTML to the fallback instead of DOMPurify) is not a library
vulnerability.

## Recent hardening (0.3.4)

The 0.3.4 release fixes the audit items above: sticky-regex verdict drift,
header CRLF injection, URL userinfo spoofing, Windows reserved filenames,
bidi control characters, an HTML fallback that missed `svg`/`on*` handlers,
a disabled firewall that still blocked input, missing `Vary: Origin`, an
encoded WAF bypass, and validation gaps around branch/path/repo names.
