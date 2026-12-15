# Firewall

`createFirewall(config)` returns an isolated instance. The exported `firewall`
is the shared instance; it reads `securityConfig` on every call, so
`securityConfig.setConfig()` takes effect immediately.

## Actions

| `threatAction` | Behaviour |
|---|---|
| `block` (default) | Any detected threat returns `safe: false`, `action: "blocked"`, and the original text. |
| `sanitize` | Critical/high threats block. Medium/low threats return sanitized text with `action: "sanitized"`. |
| `log` | Threats are logged and returned with `action: "log"`; the text is not rewritten. |

## Whitelist

`whitelist` entries are exact matches against the whole input. Do not use a
prefix or substring: `"allowed"` does not whitelist `"allowed<script>..."`.

## Custom patterns

`customPatterns` are merged with the defaults. The shared `firewall` reads them
from `securityConfig` per call; `createFirewall` instances keep their own list
and can add more with `addPattern()`.

## URLs and filenames

`sanitizeUrl` returns `null` for dangerous or unknown schemes and for
protocol-relative URLs. `sanitizeFilename` returns a basename-only ASCII name;
it is not a path sanitizer. Use `sanitizePath` for paths.
