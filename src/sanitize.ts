/**
 * ============================================================================
 * Input Sanitization - Node.js Compatible
 * ============================================================================
 * 
 * PURPOSE:
 * Input validation and sanitization for HTTP servers.
 * Blocks attacks: path traversal, XSS, injection.
 * 
 * USAGE:
 * ```typescript
 * import { sanitizePath, sanitizeInput, createWaf } from '@creadev.org/security/sanitize';
 * 
 * // Path traversal check
 * const path = sanitizePath(userInput);
 * if (!path) throw new Error('Invalid path');
 * 
 * // Full WAF
 * const waf = createWaf();
 * const result = waf.check(req);
 * if (!result.allowed) throw new Error('Blocked');
 * ```
 * 
 * ============================================================================
 */

// ============================================================================
// PATH SANITIZATION
// ============================================================================

/** Sanitize file path - blocks directory traversal */
export function sanitizePath(path: string): string | null {
  if (!path || typeof path !== 'string') return null;
  
  // Normalize and check for traversal
  const normalized = path.replace(/\\/g, '/');
  
  // Block parent directory refs, absolute paths, Windows drives
  if (normalized.includes('..') || normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    return null;
  }
  
  // Only allow safe characters
  if (!/^[a-zA-Z0-9_./\-]+$/.test(normalized)) {
    return null;
  }
  
  return normalized;
}

/** Sanitize repo/resource name */
export function sanitizeRepoName(name: string): string | null {
  if (!name || typeof name !== 'string') return null;
  
  // GitHub repo names: alphanumeric, hyphens, underscores, dots.
  // Reject dot-only names so a repo segment cannot become path traversal.
  if (name === '.' || name === '..') return null;
  if (!/^[a-zA-Z0-9_.\-]+$/.test(name)) return null;
  if (name.length > 100) return null;
  if (name.endsWith('.') || name.endsWith('.git')) return null;
  
  return name;
}

/** Sanitize query parameter */
export function sanitizeQueryParam(value: string, allowed: string[]): string | null {
  if (!value || typeof value !== 'string') return null;
  if (allowed.includes(value)) return value;
  return null;
}

// ============================================================================
// INPUT VALIDATION
// ============================================================================

export interface ValidationResult {
  valid: boolean;
  sanitized: string | null;
  reason?: string;
}

/** Validate and sanitize generic input */
export function sanitizeInput(
  input: string,
  options: {
    maxLength?: number;
    pattern?: RegExp;
    allowEmpty?: boolean;
  } = {}
): ValidationResult {
  const { maxLength = 10000, pattern, allowEmpty = false } = options;
  
  if (!input) {
    return { valid: allowEmpty, sanitized: null, reason: 'Empty input' };
  }
  
  if (typeof input !== 'string') {
    return { valid: false, sanitized: null, reason: 'Not a string' };
  }
  
  if (input.length > maxLength) {
    return { valid: false, sanitized: null, reason: 'Exceeds max length' };
  }
  
  if (pattern) {
    // A /g or /y regex carries lastIndex between calls; reset it so the same
    // input is not accepted or rejected based on the previous call.
    pattern.lastIndex = 0;
    const matches = pattern.test(input);
    pattern.lastIndex = 0;
    if (!matches) {
      return { valid: false, sanitized: null, reason: 'Pattern mismatch' };
    }
  }
  
  return { valid: true, sanitized: input };
}

// ============================================================================
// WAF (Web Application Firewall)
// ============================================================================

export interface WafOptions {
  /** Max body size in bytes (default: 1MB) */
  maxBodySize?: number;
  /** Block XSS patterns in query (default: true) */
  blockXss?: boolean;
  /** Block SQL patterns (default: true) */
  blockSql?: boolean;
}

const XSS_PATTERNS = /(<script|javascript:|on\w+\s*=|eval\(|expression\(|alert\(|data:text\/html)/i;
const SQL_PATTERNS = /(\bunion\b|\bselect\b|\bdrop\b|\btable\b|--|\/\*|\*\/|xp_)/i;

/** Create WAF instance */
export function createWaf(options: WafOptions = {}) {
  const { maxBodySize = 1024 * 1024, blockXss = true, blockSql = true } = options;
  
  const checkBodySize = (headers: { 'content-length'?: string; 'Content-Length'?: string }): boolean => {
    const length = headers['content-length'] ?? headers['Content-Length'];
    if (length) {
      const size = Number(length);
      return Number.isFinite(size) && size >= 0 && size <= maxBodySize;
    }
    return true;
  };

  const checkQuery = (query: string): { allowed: boolean; reason?: string } => {
    if (!query) return { allowed: true };

    let decoded = query;
    try {
      decoded = decodeURIComponent(query.replace(/\+/g, ' '));
    } catch {
      // Keep the raw value; the patterns still run on it.
    }

    if (blockXss && XSS_PATTERNS.test(decoded)) {
      return { allowed: false, reason: 'XSS pattern detected' };
    }

    if (blockSql && SQL_PATTERNS.test(decoded)) {
      return { allowed: false, reason: 'SQL pattern detected' };
    }

    return { allowed: true };
  };

  return {
    checkBodySize,
    checkQuery,
    checkRequest(req: {
      headers: { 'content-length'?: string; 'Content-Length'?: string };
      url?: string;
    }): { allowed: boolean; reason?: string } {
      if (!checkBodySize(req.headers)) {
        return { allowed: false, reason: 'Request too large' };
      }
      const url = req.url || '';
      const query = url.split('?')[1] || '';
      return checkQuery(query);
    },
  };
}

// ============================================================================
// SECURITY HEADERS
// ============================================================================

export type ResponseHeaders = Record<string, string | string[] | undefined>;

/** Get security headers */
export function getSecurityHeaders(): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'X-XSS-Protection': '1; mode=block',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  };
}

/** Get CSP header */
export function getCsp(options: {
  scriptSrc?: string[];
  styleSrc?: string[];
  imgSrc?: string[];
  connectSrc?: string[];
} = {}): string {
  const defaults = {
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
    imgSrc: ["'self'", 'https:', 'data:'],
    // Localhost is intentionally not in the default; add it explicitly for dev.
    connectSrc: ["'self'", 'https://api.github.com'],
  };
  
  const merged = {
    scriptSrc: [...defaults.scriptSrc, ...(options.scriptSrc || [])],
    styleSrc: [...defaults.styleSrc, ...(options.styleSrc || [])],
    imgSrc: [...defaults.imgSrc, ...(options.imgSrc || [])],
    connectSrc: [...defaults.connectSrc, ...(options.connectSrc || [])],
  };
  
  return [
    `default-src 'self'`,
    `script-src ${merged.scriptSrc.join(' ')}`,
    `style-src ${merged.styleSrc.join(' ')}`,
    `img-src ${merged.imgSrc.join(' ')}`,
    `connect-src ${merged.connectSrc.join(' ')}`,
    `frame-ancestors 'none'`,
    `object-src 'none'`,
    `base-uri 'self'`,
    `form-action 'self'`,
  ].join('; ');
}

// ============================================================================
// CLIENT IP DETECTION
// ============================================================================

const CLIENT_IP_HEADERS = [
  'CF-Connecting-IP',
  'True-Client-IP',
  'X-Real-IP',
  'X-Forwarded-For',
];

/**
 * Get real client IP from proxy headers.
 * Accepts Headers object or plain record of header name -> value.
 *
 * Trust boundary: these headers are client-controlled unless the app sits
 * behind a proxy that overwrites them (Cloudflare sets CF-Connecting-IP).
 * Do not use the result for authorization without that guarantee.
 */
export function getClientIP(headers: Headers | Record<string, string>): string | null {
  const getHeader = (name: string): string | null => {
    if (headers instanceof Headers) {
      return headers.get(name);
    }
    return (headers as Record<string, string>)[name] || null;
  };

  for (const headerName of CLIENT_IP_HEADERS) {
    const value = getHeader(headerName);
    if (value) {
      if (headerName === 'X-Forwarded-For') return value.split(',')[0].trim();
      return value;
    }
  }
  return null;
}