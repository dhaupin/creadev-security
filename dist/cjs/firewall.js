"use strict";
/**
 * ============================================================================
 * Full Firewall - Input Processing & Threat Detection
 * ============================================================================
 *
 * PURPOSE:
 * Comprehensive security layer that validates, sanitizes, and filters user inputs.
 * Works across projects with optional DOMPurify and config.
 *
 * USAGE:
 * ```typescript
 * import { createFirewall, sanitizeHtml } from '@creadev.org/security/firewall';
 *
 * // Create with optional config
 * const firewall = createFirewall({
 *   logLevel: 'warn',
 *   threatAction: 'block',
 *   dompurify: typeof import('dompurify').default,
 * });
 *
 * // Process HTML input
 * const result = firewall.process(userHtml, { type: 'html' });
 * if (!result.safe) {
 *   console.error('Blocked:', result.threats);
 * }
 * const clean = result.sanitized;
 * ```
 *
 * ============================================================================
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.SECURITY_ACTIVE_AREAS = exports.securityConfig = exports.firewall = exports.secureValidators = void 0;
exports.sanitizeText = sanitizeText;
exports.sanitizeHtml = sanitizeHtml;
exports.sanitizeUrl = sanitizeUrl;
exports.sanitizeFilename = sanitizeFilename;
exports.sanitizeJson = sanitizeJson;
exports.sanitize = sanitize;
exports.createFirewall = createFirewall;
exports.isAreaActive = isAreaActive;
// ============================================================================
// THREAT PATTERNS
// ============================================================================
const THREAT_LEVELS = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    info: 1,
};
/** Default threat detection patterns */
const DEFAULT_PATTERNS = [
    // XSS patterns
    { pattern: /<script[^>]*>/i, category: 'xss', level: 'critical', description: 'Script tag detected' },
    { pattern: /javascript:/i, category: 'xss', level: 'critical', description: 'JavaScript protocol' },
    { pattern: /on\w+\s*=/i, category: 'xss', level: 'critical', description: 'Inline event handler' },
    { pattern: /<iframe/i, category: 'xss', level: 'high', description: 'Iframe tag detected' },
    { pattern: /<object/i, category: 'xss', level: 'high', description: 'Object tag detected' },
    { pattern: /<embed/i, category: 'xss', level: 'high', description: 'Embed tag detected' },
    { pattern: /expression\s*\(/i, category: 'xss', level: 'critical', description: 'CSS expression' },
    { pattern: /eval\s*\(/i, category: 'xss', level: 'critical', description: 'Eval function call' },
    { pattern: /alert\s*\(/i, category: 'xss', level: 'medium', description: 'Alert function call' },
    // SQL Injection
    { pattern: /\bunion\s+select\b/i, category: 'sql_injection', level: 'critical', description: 'Union select attack' },
    { pattern: /\bselect\s+from\b/i, category: 'sql_injection', level: 'medium', description: 'Select from attack' },
    { pattern: /\bdrop\s+table\b/i, category: 'sql_injection', level: 'critical', description: 'Drop table attack' },
    { pattern: /\bdrop\s+database\b/i, category: 'sql_injection', level: 'critical', description: 'Drop database attack' },
    { pattern: /\binsert\s+into\b/i, category: 'sql_injection', level: 'medium', description: 'Insert into attack' },
    { pattern: /\bupdate\s+\w+\s+set\b/i, category: 'sql_injection', level: 'critical', description: 'Update set attack' },
    { pattern: /--\s*$/m, category: 'sql_injection', level: 'high', description: 'SQL comment' },
    { pattern: /\/\*.*\*\//i, category: 'sql_injection', level: 'high', description: 'Block SQL comment' },
    { pattern: /xp_/i, category: 'sql_injection', level: 'high', description: 'Extended stored procedure' },
    // Command Injection
    { pattern: /\|\s*grep/i, category: 'command_injection', level: 'high', description: 'Pipe to grep' },
    { pattern: /\|\s*cat/i, category: 'command_injection', level: 'high', description: 'Pipe to cat' },
    { pattern: /;\s*rm\s+-rf/i, category: 'command_injection', level: 'critical', description: 'Recursive delete' },
    { pattern: /&\s*curl\s+/i, category: 'command_injection', level: 'high', description: 'Curl command' },
    { pattern: /`[^`]+`/i, category: 'command_injection', level: 'high', description: 'Command substitution' },
    { pattern: /\$\([^)]+\)/i, category: 'command_injection', level: 'high', description: 'Command substitution' },
    { pattern: /\$\{[^}]+\}/i, category: 'command_injection', level: 'high', description: 'Variable expansion' },
    // Path Traversal
    { pattern: /\.\.[\\/]/i, category: 'path_traversal', level: 'critical', description: 'Directory traversal' },
    { pattern: /%2e%2e/i, category: 'path_traversal', level: 'critical', description: 'Encoded traversal' },
    { pattern: /\/etc\/passwd/i, category: 'path_traversal', level: 'critical', description: 'Password file access' },
    { pattern: /\/etc\/shadow/i, category: 'path_traversal', level: 'critical', description: 'Shadow file access' },
    { pattern: /C:\\/i, category: 'path_traversal', level: 'high', description: 'Windows path' },
    { pattern: /^[a-zA-Z]:\\/i, category: 'path_traversal', level: 'high', description: 'Absolute Windows path' },
    // Prototype Pollution
    { pattern: /__proto__/i, category: 'prototype_pollution', level: 'critical', description: 'Prototype pollution' },
    { pattern: /constructor\.prototype/i, category: 'prototype_pollution', level: 'critical', description: 'Constructor access' },
    { pattern: /__defineGetter__/i, category: 'prototype_pollution', level: 'high', description: 'Prototype method access' },
    // Template Injection
    { pattern: /\{\{/, category: 'template_injection', level: 'high', description: 'Template expression' },
    { pattern: /\}\}/, category: 'template_injection', level: 'high', description: 'Template expression' },
    { pattern: /\{\{\{/, category: 'template_injection', level: 'high', description: 'Triple brace' },
    // Header Injection
    { pattern: /\r\n/i, category: 'header_injection', level: 'critical', description: 'CRLF injection' },
    { pattern: /\n\r/, category: 'header_injection', level: 'critical', description: 'CRLF injection' },
    // Unicode Attacks
    { pattern: /[\u200b-\u200d\ufeff]/i, category: 'unicode_attack', level: 'medium', description: 'Zero-width char' },
    { pattern: /%u/i, category: 'encoding_attack', level: 'medium', description: 'Unicode encoding' },
    // Null Byte
    { pattern: /\x00/i, category: 'null_byte', level: 'high', description: 'Null byte injection' },
    { pattern: /%00/i, category: 'null_byte', level: 'high', description: 'Encoded null byte' },
    // Overflow
    { pattern: /.{10000,}/i, category: 'overflow', level: 'medium', description: 'Excessive length' },
    // Malformed
    { pattern: /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/i, category: 'malformed', level: 'low', description: 'Control characters' },
];
// ============================================================================
// THREAT DETECTION
// ============================================================================
/** Check input for threats */
function detectThreats(input, patterns) {
    const threats = [];
    for (const { pattern, category, level, description } of patterns) {
        // A /g or /y custom pattern carries lastIndex between calls; reset it so
        // the same input is not accepted or rejected based on the previous call.
        pattern.lastIndex = 0;
        const match = input.match(pattern);
        pattern.lastIndex = 0;
        if (match) {
            threats.push({
                category,
                level,
                pattern: pattern.source,
                description,
                matched: match[0]?.substring(0, 50),
            });
        }
    }
    return threats;
}
// ============================================================================
// SANITIZATION
// ============================================================================
/** Sanitize text input - remove control chars */
function sanitizeText(input) {
    if (typeof input !== 'string')
        return '';
    return input
        .normalize('NFC')
        .replace(/[\u200b-\u200d\ufeff\u00AD]/g, '')
        .replace(/[\u202a-\u202e\u2066-\u2069]/g, '')
        .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
}
/** Sanitize HTML - uses DOMPurify if provided */
function sanitizeHtml(input, dompurify, config) {
    if (dompurify) {
        return dompurify.sanitize(input, { ...config, RETURN_TRUSTED_TYPE: false });
    }
    // Fallback only: DOMPurify is required for untrusted HTML. Remove the
    // obvious vectors so a missing dependency fails closed for scripts/handlers.
    return sanitizeText(input)
        .replace(/<\s*(script|iframe|object|embed|style|link|meta|svg|math|template|base|form|input|button|textarea|select|marquee|video|audio|source|track|canvas)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, '')
        .replace(/<\s*(script|iframe|object|embed|style|link|meta|svg|math|template|base|form|input|button|textarea|select|marquee|video|audio|source|track|canvas)\b[^>]*\/?\s*>/gi, '')
        .replace(/[\s/]on\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
        .replace(/\s(xlink:href|href|src|srcset|formaction|action)\s*=\s*(?:"[^"]*(?:javascript|data|vbscript):[^"]*"|'[^']*(?:javascript|data|vbscript):[^']*'|[^\s>]+)/gi, ' $1="#"')
        .replace(/\sstyle\s*=\s*(?:"[^"]*(?:expression|javascript|url\s*\(\s*javascript):[^"]*"|'[^']*(?:expression|javascript|url\s*\(\s*javascript):[^']*'|[^\s>]+)/gi, ' style=""')
        .replace(/javascript:/gi, '');
}
const SAFE_URL_PROTOCOLS = new Set(['http:', 'https:', 'mailto:', 'tel:']);
/**
 * Sanitize URL - allow http(s)/mailto/tel and relative paths; reject the rest.
 * Returns null for javascript:, data:, vbscript:, file:, and protocol-relative
 * URLs so a caller cannot turn a rejected value back into a live link.
 */
function sanitizeUrl(input) {
    if (typeof input !== 'string')
        return null;
    const value = input.trim();
    if (!value || value.startsWith('//'))
        return null;
    // Strip ASCII whitespace/control before the scheme check: browsers treat
    // "java\nscript:" as javascript:, so a padded scheme must not fall through
    // as a relative URL.
    const compact = value.replace(/[\x00-\x20\x7f]/g, '');
    if (!compact || compact.startsWith('//'))
        return null;
    if (/^[a-z][a-z0-9+.-]*:/i.test(compact)) {
        try {
            const url = new URL(value);
            // A credential in the authority turns a link into a host-spoofing
            // vector (`http://good.example@evil.example`).
            if (url.username || url.password)
                return null;
            return SAFE_URL_PROTOCOLS.has(url.protocol) ? url.toString() : null;
        }
        catch {
            return null;
        }
    }
    return value;
}
/**
 * Sanitize filename - keep only the basename and a conservative character set.
 * Path components, leading dots, traversal sequences, and control chars are
 * removed; whitespace becomes a hyphen.
 */
function sanitizeFilename(input) {
    if (typeof input !== 'string')
        return '';
    const base = input.replace(/\\/g, '/').split('/').pop() ?? '';
    const cleaned = base
        .replace(/\.\.+/g, '.')
        .replace(/^\.+/, '')
        .replace(/[\x00-\x1f\x7f]/g, '')
        .replace(/\s+/g, '-')
        .replace(/[^A-Za-z0-9._-]/g, '')
        .replace(/^[-.]+|[-.]+$/g, '')
        .slice(0, 255);
    if (cleaned === '.' || cleaned === '..')
        return '';
    // Windows refuses these stems even when an extension is present.
    if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i.test(cleaned))
        return `_${cleaned}`;
    return cleaned;
}
/** Sanitize JSON string */
function sanitizeJson(input) {
    try {
        const parsed = JSON.parse(input);
        return JSON.stringify(parsed);
    }
    catch {
        return sanitizeText(input);
    }
}
/** Sanitize generic input based on type */
function sanitize(input, type, dompurify, config) {
    switch (type) {
        case 'html':
            return sanitizeHtml(input, dompurify, config);
        case 'url':
            return sanitizeUrl(input) ?? '';
        case 'filename':
            return sanitizeFilename(input);
        case 'json':
            return sanitizeJson(input);
        case 'header':
            return sanitizeText(input).replace(/[\r\n]+/g, ' ');
        case 'text':
        default:
            return sanitizeText(input);
    }
}
/** Create a firewall instance with optional config */
function createFirewall(config = {}) {
    const { enabled = true, logLevel = 'warn', threatAction = 'block', minThreatLevel = 'low', maxInputLength = 50000, customPatterns = [], whitelist = [], dompurify, dompurifyConfig, } = config;
    // Combine default + custom patterns
    const allPatterns = [...DEFAULT_PATTERNS, ...customPatterns.map((p) => ({
            pattern: p.pattern,
            category: p.category,
            level: p.level,
            description: p.description,
        }))];
    // Helper to log
    const log = (level, msg) => {
        if (!enabled)
            return;
        const levelNum = THREAT_LEVELS[level];
        const minNum = THREAT_LEVELS[minThreatLevel];
        if (levelNum >= minNum) {
            const logFn = level === 'critical' || level === 'high' ? console.error : logLevel === 'debug' ? console.debug : console.warn;
            logFn(`[firewall] ${level}: ${msg}`);
        }
    };
    const instance = {
        /** Process input and return result */
        process(input, options) {
            const { type = 'text', maxLength = maxInputLength, area } = options ?? {};
            const startTime = Date.now();
            const rawInput = typeof input === 'string' ? input : String(input);
            if (!enabled) {
                return { safe: true, original: rawInput, sanitized: rawInput, threats: [], firewallEnabled: false, whitelisted: false, action: 'allowed', meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: rawInput.length, truncated: false, area } };
            }
            // Check whitelist
            // Exact match only; see the default firewall note.
            if (whitelist.some((w) => rawInput === w)) {
                return { safe: true, original: rawInput, sanitized: rawInput, threats: [], firewallEnabled: true, whitelisted: true, action: 'allowed', meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: rawInput.length, truncated: false, area } };
            }
            // Check length
            if (rawInput.length > maxLength) {
                log('medium', `Input exceeds max length: ${rawInput.length} > ${maxLength}`);
                return {
                    safe: false,
                    original: rawInput,
                    sanitized: rawInput.slice(0, maxLength),
                    threats: [{ category: 'overflow', level: 'medium', pattern: '.{10000,}', description: 'Excessive length' }],
                    firewallEnabled: true,
                    whitelisted: false,
                    action: 'blocked',
                    meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: maxLength, truncated: true, area },
                };
            }
            // Detect threats
            const threats = detectThreats(rawInput, allPatterns);
            // Determine if critical
            const hasCritical = threats.some((t) => t.level === 'critical' || t.level === 'high');
            const hasMedium = threats.some((t) => t.level === 'medium');
            if (hasCritical || hasMedium) {
                for (const threat of threats) {
                    log(threat.level, `${threat.category}: ${threat.description}`);
                }
            }
            // No threats - allow
            if (threats.length === 0) {
                return { safe: true, original: rawInput, sanitized: rawInput, threats: [], firewallEnabled: true, whitelisted: false, action: 'allowed', meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: rawInput.length, truncated: false, area } };
            }
            // Action based on config
            if (threatAction === 'block' || (threatAction === 'sanitize' && hasCritical)) {
                return { safe: false, original: rawInput, sanitized: rawInput, threats, firewallEnabled: true, whitelisted: false, action: 'blocked', meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: rawInput.length, truncated: false, area } };
            }
            // Log only - allow but log threats
            if (threatAction === 'log') {
                const logAction = hasCritical || threats.length > 0 ? 'log' : 'allowed';
                return {
                    safe: hasCritical ? false : true,
                    original: rawInput,
                    sanitized: rawInput,
                    threats,
                    firewallEnabled: true,
                    whitelisted: false,
                    action: logAction,
                    meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: rawInput.length, truncated: false, area },
                };
            }
            // Sanitize or allow
            const sanitized = sanitize(rawInput, type, dompurify, dompurifyConfig);
            return {
                safe: !hasCritical,
                original: rawInput,
                sanitized,
                threats,
                firewallEnabled: true,
                whitelisted: false,
                action: threatAction === 'sanitize' ? 'sanitized' : 'allowed',
                meta: { processedAt: startTime, inputLength: rawInput.length, outputLength: sanitized.length, truncated: false, area },
            };
        },
        /** Quick check if input is safe */
        isSafe(input) {
            const result = instance.process(input, { type: 'text' });
            return result.safe;
        },
        /** Add custom pattern at runtime */
        addPattern(pattern) {
            allPatterns.push({
                pattern: pattern.pattern,
                category: pattern.category,
                level: pattern.level,
                description: pattern.description,
            });
        },
    };
    return instance;
}
// ============================================================================
// SECURE VALIDATORS
// ============================================================================
/** Secure validators - ready-to-use validation helpers */
exports.secureValidators = {
    /** Validate and sanitize email */
    email(input) {
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        const sanitized = sanitizeText(input).slice(0, 254);
        const valid = emailRegex.test(sanitized);
        return { valid, value: sanitized };
    },
    /** Validate and sanitize URL */
    url(input) {
        const sanitized = sanitizeText(input).slice(0, 2048);
        const safe = sanitizeUrl(sanitized);
        if (!safe)
            return { valid: false, value: '' };
        try {
            const url = new URL(safe);
            return { valid: SAFE_URL_PROTOCOLS.has(url.protocol), value: safe };
        }
        catch {
            return { valid: false, value: '' };
        }
    },
    /** Validate and sanitize filename */
    filename(input) {
        const sanitized = sanitizeFilename(input).slice(0, 255);
        return { valid: sanitized.length > 0, value: sanitized };
    },
    /** Validate UUID format */
    uuid(input) {
        const sanitized = sanitizeText(input).slice(0, 36);
        const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
        const valid = uuidRegex.test(sanitized);
        return { valid, value: sanitized };
    },
    /** Validate positive integer */
    positiveInt(input) {
        const sanitized = sanitizeText(input).slice(0, 20);
        const num = parseInt(sanitized, 10);
        const valid = Number.isInteger(num) && num > 0;
        return { valid, value: valid ? num : 0 };
    },
};
// ============================================================================
// DEFAULT FIREWALL INSTANCE
// ============================================================================
/** Default firewall with sensible defaults - ready to use out of the box */
exports.firewall = {
    /**
     * Process input through the security firewall.
     * Detects threats, sanitizes content, and validates format.
     */
    process(input, options = {}) {
        // Reuse createFirewall so the default instance cannot drift from the
        // configurable one. getFirewallConfig() is read per call so setConfig()
        // takes effect immediately.
        const rawInput = typeof input === 'string' ? input : String(input ?? '');
        const result = createFirewall(getFirewallConfig()).process(rawInput, options);
        if (options.area)
            result.meta.area = options.area;
        return result;
    },
    /** Quick check if input is safe */
    isSafe(input) {
        return this.process(input).safe;
    },
};
// Internal config storage
let _config;
function getFirewallConfig() {
    if (!_config) {
        return {
            enabled: true,
            logLevel: 'warn',
            threatAction: 'block',
            minThreatLevel: 'low',
            maxInputLength: 50000,
            customPatterns: [],
            whitelist: [],
        };
    }
    return {
        enabled: _config.enabled ?? true,
        logLevel: _config.logLevel ?? 'warn',
        threatAction: _config.threatAction ?? 'block',
        minThreatLevel: _config.minThreatLevel ?? 'low',
        maxInputLength: _config.maxInputLength ?? 50000,
        area: _config.area,
        customPatterns: _config.customPatterns ?? [],
        whitelist: _config.whitelist ?? [],
        dompurify: _config.dompurify,
        dompurifyConfig: _config.dompurifyConfig,
    };
}
// ============================================================================
// SECURITY CONFIG
// ============================================================================
/**
 * Runtime config accessors for the firewall.
 * Use setConfig() to customize behavior.
 */
exports.securityConfig = {
    /** Check if firewall is enabled */
    isEnabled() {
        return getFirewallConfig().enabled;
    },
    /** Get current log level */
    getLogLevel() {
        return getFirewallConfig().logLevel;
    },
    /** Get current threat action */
    getThreatAction() {
        return getFirewallConfig().threatAction;
    },
    /** Get minimum threat level that triggers action */
    getMinimumThreatLevel() {
        return getFirewallConfig().minThreatLevel;
    },
    /** Get max input length */
    getMaxInputLength() {
        return getFirewallConfig().maxInputLength;
    },
    /** Get number of custom patterns configured */
    getCustomPatternCount() {
        return getFirewallConfig().customPatterns.length;
    },
    /** Get whitelist entries count */
    getWhitelistCount() {
        return getFirewallConfig().whitelist.length;
    },
    /** Get full security status */
    getStatus() {
        const cfg = getFirewallConfig();
        return {
            enabled: cfg.enabled,
            logLevel: cfg.logLevel,
            threatAction: cfg.threatAction,
            minThreatLevel: cfg.minThreatLevel,
            maxInputLength: cfg.maxInputLength,
            customPatterns: cfg.customPatterns.length,
            whitelist: cfg.whitelist.length,
        };
    },
    /** Set configuration */
    setConfig(config) {
        _config = config;
    },
    /** Reset to defaults */
    resetConfig() {
        _config = undefined;
    },
};
// ============================================================================
// AREA-BASED FILTERING
// ============================================================================
/** Active areas for processing - enables selective firewall per input zone */
exports.SECURITY_ACTIVE_AREAS = {
    input: true,
    comment: true,
    title: true,
    content: true,
    url: true,
    json: true,
    header: true,
};
/** Check if an area is active */
function isAreaActive(area) {
    return exports.SECURITY_ACTIVE_AREAS[area] ?? true;
}
