"use strict";
/**
 * ============================================================================
 * Rate Limiting - Node.js Compatible
 * ============================================================================
 *
 * PURPOSE:
 * In-memory rate limiting with per-key limits.
 *
 * USAGE:
 * ```typescript
 * import { RateLimiter } from '@creadev.org/security/rate-limit';
 *
 * const limiter = new RateLimiter({ maxRequests: 30, windowMs: 60000 });
 *
 * // Check if allowed
 * const result = limiter.check('user-123', 'auth-status');
 * if (!result.allowed) {
 *   console.log('Retry after', result.retryAfter);
 * }
 * ```
 *
 * ============================================================================
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.RateLimiter = void 0;
exports.debounce = debounce;
exports.throttle = throttle;
exports.rafThrottle = rafThrottle;
/** In-memory rate limiter */
class RateLimiter {
    constructor(options) {
        this.limits = new Map();
        this.cleanupTimer = null;
        if (!Number.isFinite(options.maxRequests) || options.maxRequests < 0) {
            throw new RangeError('maxRequests must be >= 0');
        }
        if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
            throw new RangeError('windowMs must be > 0');
        }
        const cleanupIntervalMs = options.cleanupIntervalMs ?? 60000;
        if (!Number.isFinite(cleanupIntervalMs) || cleanupIntervalMs <= 0) {
            throw new RangeError('cleanupIntervalMs must be > 0');
        }
        this.options = { ...options, cleanupIntervalMs };
        this.startCleanup();
    }
    startCleanup() {
        this.cleanupTimer = setInterval(() => {
            const now = Date.now();
            for (const [key, entry] of this.limits) {
                if (now > entry.resetAt) {
                    this.limits.delete(key);
                }
            }
        }, this.options.cleanupIntervalMs ?? 60000);
        // Node timers keep the event loop alive; do not pin a CLI/server process.
        this.cleanupTimer.unref?.();
    }
    /** Stop cleanup timer and clear all limits */
    destroy() {
        if (this.cleanupTimer) {
            clearInterval(this.cleanupTimer);
            this.cleanupTimer = null;
        }
        this.limits.clear();
    }
    /** Reset limit for a key */
    check(key, endpointId) {
        const now = Date.now();
        const compositeKey = endpointId ? `${endpointId}:${key}` : key;
        const entry = this.limits.get(compositeKey);
        // No existing record - allow unless the limit is zero
        if (!entry) {
            const resetAt = now + this.options.windowMs;
            if (this.options.maxRequests <= 0) {
                this.limits.set(compositeKey, { count: 0, resetAt });
                return {
                    allowed: false,
                    remaining: 0,
                    retryAfter: Math.ceil((resetAt - now) / 1000),
                    resetAt,
                };
            }
            this.limits.set(compositeKey, { count: 1, resetAt });
            return {
                allowed: true,
                remaining: this.options.maxRequests - 1,
                retryAfter: null,
                resetAt,
            };
        }
        // Check if window expired
        if (now > entry.resetAt) {
            const resetAt = now + this.options.windowMs;
            this.limits.set(compositeKey, { count: 1, resetAt });
            return {
                allowed: true,
                remaining: this.options.maxRequests - 1,
                retryAfter: null,
                resetAt,
            };
        }
        // Within window - check limit
        if (entry.count >= this.options.maxRequests) {
            return {
                allowed: false,
                remaining: 0,
                retryAfter: Math.ceil((entry.resetAt - now) / 1000),
                resetAt: entry.resetAt,
            };
        }
        entry.count++;
        return {
            allowed: true,
            remaining: this.options.maxRequests - entry.count,
            retryAfter: null,
            resetAt: entry.resetAt,
        };
    }
    /** Reset limit for a key */
    reset(key, endpointId) {
        const compositeKey = endpointId ? `${endpointId}:${key}` : key;
        this.limits.delete(compositeKey);
    }
    /** Get remaining for a key */
    remaining(key, endpointId) {
        const compositeKey = endpointId ? `${endpointId}:${key}` : key;
        const entry = this.limits.get(compositeKey);
        if (!entry || Date.now() > entry.resetAt) {
            return this.options.maxRequests;
        }
        return Math.max(0, this.options.maxRequests - entry.count);
    }
}
exports.RateLimiter = RateLimiter;
/**
 * Debounce - wait for calls to settle before executing.
 * Best for: search input, autosave, form validation.
 */
function debounce(fn, waitMs = 0) {
    let t;
    const debounced = (...args) => {
        if (t)
            clearTimeout(t);
        t = setTimeout(() => fn(...args), waitMs);
    };
    debounced.cancel = () => {
        if (t)
            clearTimeout(t);
        t = undefined;
    };
    return debounced;
}
/**
 * Throttle - rate-limit calls to a fixed interval.
 */
function throttle(fn, waitMs = 0) {
    let t;
    let lastArgs;
    const throttled = (...args) => {
        if (!t) {
            fn(...args);
            t = setTimeout(() => {
                t = undefined;
                if (lastArgs) {
                    const pending = lastArgs;
                    lastArgs = undefined;
                    fn(...pending);
                }
            }, waitMs);
        }
        else {
            lastArgs = args;
        }
    };
    throttled.cancel = () => {
        if (t)
            clearTimeout(t);
        t = undefined;
        lastArgs = undefined;
    };
    return throttled;
}
/**
 * RAF throttle - rate-limit to animation frame.
 */
function rafThrottle(fn) {
    let running = false;
    let queued = false;
    let lastArgs;
    const schedule = (cb) => typeof requestAnimationFrame === 'function'
        ? requestAnimationFrame(cb)
        : setTimeout(() => cb(Date.now()), 16);
    const raf = () => {
        if (!queued)
            return;
        queued = false;
        running = true;
        fn(...lastArgs);
        schedule(() => {
            running = false;
            if (queued)
                raf();
        });
    };
    const throttled = (...args) => {
        lastArgs = args;
        if (running) {
            queued = true;
        }
        else {
            queued = true;
            raf();
        }
    };
    throttled.cancel = () => {
        running = false;
        queued = false;
    };
    return throttled;
}
