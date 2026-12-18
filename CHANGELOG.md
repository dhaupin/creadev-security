# Changelog

All notable changes to `@creadev.org/security` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- ESM and CommonJS entrypoints resolve every relative module; the package now ships a `dist/cjs` build with matching declarations.
- The published tarball excludes `src/`, tests, CI workflows, and repo-only config.

### Changed

- Development tooling is on Vitest 5.1.2 and TypeScript 7.1.2; CI uses Node 26 LTS and current GitHub Actions.

## [0.3.4] - 2026-12-16

### Security

- Threat matching resets `lastIndex` for custom `g`/`y` regexes, so a prior request cannot change the next verdict.
- `sanitize('header')` strips CRLF; `sanitizeText` also removes bidi controls.
- `sanitizeUrl` rejects credentials in the authority (`http://good@evil`) and preserves path spaces as `%20`.
- `sanitizeFilename` prefixes Windows reserved stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
- The HTML fallback removes `svg`/`math`/`template`/form/embed tags, `\s/on*` handlers, `xlink:href`/`srcset`/`formaction`, and `style` payloads.
- The firewall honours `enabled: false` and coerces non-string input.
- `createWaf` is stateless, decodes query strings before matching, accepts `Content-Length` in any case, and matches any `on*=` handler.
- CORS responses that echo an allowlisted origin send `Vary: Origin`.
- Validation rejects trailing-slash branches, drive-letter paths, and trailing-dot or `.git` repo names.
- CSP adds `object-src 'none'`, `base-uri 'self'`, and `form-action 'self'`.

### Added

- 16 regression tests covering the fixes above.

### Changed

- `CHANGELOG.md` is now published with the package.

## [0.3.3] - 2026-12-16

### Fixed

- `sanitizeUrl` allowlists `http:`, `https:`, `mailto:`, and `tel:`; rejects `javascript:`, `data:`, `vbscript:`, `file:`, unknown schemes, protocol-relative URLs, and whitespace-padded schemes.
- `sanitizeFilename` keeps only the basename, strips traversal and leading dots, and normalizes whitespace.
- Whitelists are exact-match in both the default firewall and `createFirewall`.
- The default firewall delegates to `createFirewall`, so custom patterns and actions apply and configuration is read per call.
- CORS no longer echoes the literal `null` origin for a disallowed origin.
- The rate limiter validates `maxRequests`, handles a zero limit, unrefs its timer, and fixes the throttle/debounce helpers.
- Percent-encoded path traversal is rejected.
- `sanitizeHtml` escapes more characters, `getCsp` drops localhost, `createWaf` rejects negative content lengths, and repo-name/input validation is hardened.

### Added

- Documentation lane under `docs/`.

## [0.3.2] - 2026-12-16

### Added

- Export the `cors` helpers from the package root.

## [0.3.1] - 2026-12-16

### Added

- `cors` export.

### Fixed

- Validate the npm token before publishing.

## [0.1.0] - 2026-12-14

### Added

- Initial release: sanitizers, request firewall, rate limiter, CORS helpers, and input validation.

## [0.0.2] - 2026-12-14

### Added

- Early scaffolding.

## [0.0.1] - 2026-12-14

### Added

- Initial package skeleton.

[Unreleased]: https://github.com/dhaupin/creadev-security/compare/v0.3.4...HEAD
[0.3.4]: https://github.com/dhaupin/creadev-security/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/dhaupin/creadev-security/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/dhaupin/creadev-security/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/dhaupin/creadev-security/compare/v0.1.0...v0.3.1
[0.1.0]: https://github.com/dhaupin/creadev-security/compare/v0.0.2...v0.1.0
[0.0.2]: https://github.com/dhaupin/creadev-security/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/dhaupin/creadev-security/releases/tag/v0.0.1
