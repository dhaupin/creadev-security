"use strict";
/**
 * @creadev.org/security
 *
 * Security utilities shared between weisync, migrare, and other projects.
 *
 * EXAMPLES:
 * ```typescript
 * import { RateLimiter, sanitizePath, createWaf } from '@creadev.org/security';
 *
 * // Rate limiting
 * const limiter = new RateLimiter({ maxRequests: 30, windowMs: 60000 });
 * const result = limiter.check('user-1', 'scan');
 *
 * // Input sanitization
 * const safe = sanitizePath('../etc/passwd');  // null
 * const safe = sanitizePath('my-project');       // 'my-project'
 *
 * // WAF
 * const waf = createWaf();
 * const check = waf.checkRequest(req);
 * ```
 *
 * ============================================================================
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildCorsHeaders = exports.SECURITY_ACTIVE_AREAS = exports.isAreaActive = exports.sanitize = exports.sanitizeJson = exports.sanitizeFilename = exports.sanitizeUrl = exports.sanitizeHtml = exports.sanitizeText = exports.securityConfig = exports.secureValidators = exports.firewall = exports.createFirewall = exports.validateCommitMessage = exports.parseRepoFullName = exports.validateRepoFullName = exports.validateShortSHA = exports.validateSHA = exports.validateFilePaths = exports.validateFilePath = exports.safeBranchName = exports.validateBranchName = exports.validateUUIDs = exports.validateUUID = exports.getClientIP = exports.getCsp = exports.getSecurityHeaders = exports.createWaf = exports.sanitizeInput = exports.sanitizeQueryParam = exports.sanitizeRepoName = exports.sanitizePath = exports.rafThrottle = exports.throttle = exports.debounce = exports.RateLimiter = void 0;
var rate_limit_js_1 = require("./rate-limit.js");
Object.defineProperty(exports, "RateLimiter", { enumerable: true, get: function () { return rate_limit_js_1.RateLimiter; } });
Object.defineProperty(exports, "debounce", { enumerable: true, get: function () { return rate_limit_js_1.debounce; } });
Object.defineProperty(exports, "throttle", { enumerable: true, get: function () { return rate_limit_js_1.throttle; } });
Object.defineProperty(exports, "rafThrottle", { enumerable: true, get: function () { return rate_limit_js_1.rafThrottle; } });
var sanitize_js_1 = require("./sanitize.js");
Object.defineProperty(exports, "sanitizePath", { enumerable: true, get: function () { return sanitize_js_1.sanitizePath; } });
Object.defineProperty(exports, "sanitizeRepoName", { enumerable: true, get: function () { return sanitize_js_1.sanitizeRepoName; } });
Object.defineProperty(exports, "sanitizeQueryParam", { enumerable: true, get: function () { return sanitize_js_1.sanitizeQueryParam; } });
Object.defineProperty(exports, "sanitizeInput", { enumerable: true, get: function () { return sanitize_js_1.sanitizeInput; } });
Object.defineProperty(exports, "createWaf", { enumerable: true, get: function () { return sanitize_js_1.createWaf; } });
Object.defineProperty(exports, "getSecurityHeaders", { enumerable: true, get: function () { return sanitize_js_1.getSecurityHeaders; } });
Object.defineProperty(exports, "getCsp", { enumerable: true, get: function () { return sanitize_js_1.getCsp; } });
Object.defineProperty(exports, "getClientIP", { enumerable: true, get: function () { return sanitize_js_1.getClientIP; } });
var validation_js_1 = require("./validation.js");
Object.defineProperty(exports, "validateUUID", { enumerable: true, get: function () { return validation_js_1.validateUUID; } });
Object.defineProperty(exports, "validateUUIDs", { enumerable: true, get: function () { return validation_js_1.validateUUIDs; } });
Object.defineProperty(exports, "validateBranchName", { enumerable: true, get: function () { return validation_js_1.validateBranchName; } });
Object.defineProperty(exports, "safeBranchName", { enumerable: true, get: function () { return validation_js_1.safeBranchName; } });
Object.defineProperty(exports, "validateFilePath", { enumerable: true, get: function () { return validation_js_1.validateFilePath; } });
Object.defineProperty(exports, "validateFilePaths", { enumerable: true, get: function () { return validation_js_1.validateFilePaths; } });
Object.defineProperty(exports, "validateSHA", { enumerable: true, get: function () { return validation_js_1.validateSHA; } });
Object.defineProperty(exports, "validateShortSHA", { enumerable: true, get: function () { return validation_js_1.validateShortSHA; } });
Object.defineProperty(exports, "validateRepoFullName", { enumerable: true, get: function () { return validation_js_1.validateRepoFullName; } });
Object.defineProperty(exports, "parseRepoFullName", { enumerable: true, get: function () { return validation_js_1.parseRepoFullName; } });
Object.defineProperty(exports, "validateCommitMessage", { enumerable: true, get: function () { return validation_js_1.validateCommitMessage; } });
// Full firewall exports
var firewall_js_1 = require("./firewall.js");
Object.defineProperty(exports, "createFirewall", { enumerable: true, get: function () { return firewall_js_1.createFirewall; } });
Object.defineProperty(exports, "firewall", { enumerable: true, get: function () { return firewall_js_1.firewall; } });
Object.defineProperty(exports, "secureValidators", { enumerable: true, get: function () { return firewall_js_1.secureValidators; } });
Object.defineProperty(exports, "securityConfig", { enumerable: true, get: function () { return firewall_js_1.securityConfig; } });
Object.defineProperty(exports, "sanitizeText", { enumerable: true, get: function () { return firewall_js_1.sanitizeText; } });
Object.defineProperty(exports, "sanitizeHtml", { enumerable: true, get: function () { return firewall_js_1.sanitizeHtml; } });
Object.defineProperty(exports, "sanitizeUrl", { enumerable: true, get: function () { return firewall_js_1.sanitizeUrl; } });
Object.defineProperty(exports, "sanitizeFilename", { enumerable: true, get: function () { return firewall_js_1.sanitizeFilename; } });
Object.defineProperty(exports, "sanitizeJson", { enumerable: true, get: function () { return firewall_js_1.sanitizeJson; } });
Object.defineProperty(exports, "sanitize", { enumerable: true, get: function () { return firewall_js_1.sanitize; } });
Object.defineProperty(exports, "isAreaActive", { enumerable: true, get: function () { return firewall_js_1.isAreaActive; } });
Object.defineProperty(exports, "SECURITY_ACTIVE_AREAS", { enumerable: true, get: function () { return firewall_js_1.SECURITY_ACTIVE_AREAS; } });
// NEW: CORS headers builder
var cors_js_1 = require("./cors.js");
Object.defineProperty(exports, "buildCorsHeaders", { enumerable: true, get: function () { return cors_js_1.buildCorsHeaders; } });
