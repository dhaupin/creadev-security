import { describe, it, expect, beforeEach, vi } from 'vitest';
import { RateLimiter, sanitizePath, sanitizeRepoName, sanitizeUrl, sanitizeFilename, sanitizeHtml, sanitizeInput, sanitize, sanitizeText, createWaf, firewall, secureValidators, securityConfig, isAreaActive, createFirewall, buildCorsHeaders, throttle, rafThrottle, validateFilePath, validateBranchName, validateRepoFullName, getCsp, } from '../src/index';
describe('RateLimiter', () => {
    let limiter;
    beforeEach(() => {
        limiter = new RateLimiter({ maxRequests: 3, windowMs: 1000, cleanupIntervalMs: 5000 });
    });
    it('allows requests under limit', () => {
        const result = limiter.check('user-1');
        expect(result.allowed).toBe(true);
        expect(result.remaining).toBe(2);
    });
    it('tracks remaining requests', () => {
        limiter.check('user-1');
        limiter.check('user-1');
        const result = limiter.check('user-1');
        expect(result.remaining).toBe(0);
    });
    it('blocks when limit exceeded', () => {
        limiter.check('user-1');
        limiter.check('user-1');
        limiter.check('user-1');
        const result = limiter.check('user-1');
        expect(result.allowed).toBe(false);
        expect(result.retryAfter).toBeGreaterThan(0);
    });
    it('tracks per key separately', () => {
        limiter.check('user-1');
        limiter.check('user-1');
        limiter.check('user-1');
        const r1 = limiter.check('user-1');
        const r2 = limiter.check('user-2');
        expect(r1.allowed).toBe(false);
        expect(r2.allowed).toBe(true);
    });
    it('resets after window expiry', async () => {
        const l = new RateLimiter({ maxRequests: 1, windowMs: 50 });
        l.check('user-1');
        expect(l.check('user-1').allowed).toBe(false);
        await new Promise(r => setTimeout(r, 60));
        expect(l.check('user-1').allowed).toBe(true);
    });
    it('reset removes limit for key', () => {
        limiter.check('user-1');
        limiter.check('user-1');
        limiter.check('user-1');
        limiter.reset('user-1');
        expect(limiter.check('user-1').allowed).toBe(true);
    });
    it('returns correct remaining count', () => {
        limiter.check('user-1');
        expect(limiter.remaining('user-1')).toBe(2);
    });
});
describe('sanitizePath', () => {
    it('allows safe relative paths', () => {
        expect(sanitizePath('my-project')).toBe('my-project');
        expect(sanitizePath('src/components/Button.tsx')).toBe('src/components/Button.tsx');
        expect(sanitizePath('./config/app.json')).toBe('./config/app.json');
    });
    it('blocks parent traversal', () => {
        expect(sanitizePath('../etc/passwd')).toBe(null);
        expect(sanitizePath('../../.env')).toBe(null);
        expect(sanitizePath('foo/../../../bar')).toBe(null);
    });
    it('blocks absolute paths', () => {
        expect(sanitizePath('/etc/passwd')).toBe(null);
        expect(sanitizePath('/home/user')).toBe(null);
    });
    it('blocks Windows drives', () => {
        expect(sanitizePath('C:\\Windows')).toBe(null);
        expect(sanitizePath('D:/data')).toBe(null);
    });
    it('blocks invalid characters', () => {
        expect(sanitizePath('foo|bar')).toBe(null);
        expect(sanitizePath('foo$bar')).toBe(null);
        expect(sanitizePath('foo\nbar')).toBe(null);
    });
    it('returns null for empty/null input', () => {
        expect(sanitizePath('')).toBe(null);
        expect(sanitizePath(null)).toBe(null);
        expect(sanitizePath(undefined)).toBe(null);
    });
});
describe('sanitizeRepoName', () => {
    it('allows valid repo names', () => {
        expect(sanitizeRepoName('my-repo')).toBe('my-repo');
        expect(sanitizeRepoName('threadforge')).toBe('threadforge');
        expect(sanitizeRepoName('prefix-suffix')).toBe('prefix-suffix');
        expect(sanitizeRepoName('prefix_suffix')).toBe('prefix_suffix');
        expect(sanitizeRepoName('repo.name')).toBe('repo.name');
    });
    it('blocks invalid names', () => {
        expect(sanitizeRepoName('my repo')).toBe(null);
        expect(sanitizeRepoName('my/repo')).toBe(null);
        expect(sanitizeRepoName('../repo')).toBe(null);
    });
    it('blocks too long names', () => {
        expect(sanitizeRepoName('a'.repeat(101))).toBe(null);
        expect(sanitizeRepoName('a'.repeat(100))).toBe('a'.repeat(100));
    });
});
describe('createWaf', () => {
    it('allows safe requests', () => {
        const waf = createWaf();
        const result = waf.checkQuery('search=test');
        expect(result.allowed).toBe(true);
    });
    it('blocks XSS patterns', () => {
        const waf = createWaf();
        expect(waf.checkQuery('<script>alert(1)</script>').allowed).toBe(false);
        expect(waf.checkQuery('javascript:alert(1)').allowed).toBe(false);
    });
    it('blocks SQL patterns', () => {
        const waf = createWaf();
        expect(waf.checkQuery('id=1 UNION SELECT').allowed).toBe(false);
        expect(waf.checkQuery('id=1; DROP TABLE').allowed).toBe(false);
    });
    it('checks body size', () => {
        const waf = createWaf({ maxBodySize: 100 });
        expect(waf.checkBodySize({ 'content-length': '50' })).toBe(true);
        expect(waf.checkBodySize({ 'content-length': '200' })).toBe(false);
    });
});
describe('firewall', () => {
    it('processes input and detects threats', () => {
        const result = firewall.process('<script>alert(1)</script>');
        expect(result.safe).toBe(false);
        expect(result.threats.length).toBeGreaterThan(0);
    });
    it('allows clean input', () => {
        const result = firewall.process('hello world');
        expect(result.safe).toBe(true);
    });
    it('returns full result fields', () => {
        const result = firewall.process('test');
        expect(result.original).toBe('test');
        expect(result.firewallEnabled).toBe(true);
        expect(result.whitelisted).toBe(false);
        expect(result.meta).toBeDefined();
        expect(result.action).toBeDefined();
    });
    it('supports area option', () => {
        const result = firewall.process('test', { area: 'input' });
        expect(result.meta.area).toBe('input');
    });
});
describe('secureValidators', () => {
    it('validates email', () => {
        expect(secureValidators.email('test@example.com').valid).toBe(true);
        expect(secureValidators.email('invalid').valid).toBe(false);
    });
    it('validates uuid', () => {
        expect(secureValidators.uuid('550e8400-e29b-41d4-a716-446655440000').valid).toBe(true);
        expect(secureValidators.uuid('invalid').valid).toBe(false);
    });
    it('validates positiveInt', () => {
        expect(secureValidators.positiveInt('42').valid).toBe(true);
        expect(secureValidators.positiveInt('-5').valid).toBe(false);
        expect(secureValidators.positiveInt('0').valid).toBe(false);
    });
});
describe('securityConfig', () => {
    it('returns status', () => {
        const status = securityConfig.getStatus();
        expect(status.enabled).toBe(true);
        expect(status.logLevel).toBeDefined();
        expect(status.threatAction).toBeDefined();
    });
    it('can set and reset config', () => {
        securityConfig.setConfig({ logLevel: 'debug' });
        expect(securityConfig.getLogLevel()).toBe('debug');
        securityConfig.resetConfig();
        expect(securityConfig.getLogLevel()).toBe('warn');
    });
});
describe('isAreaActive', () => {
    it('checks area active', () => {
        expect(isAreaActive('input')).toBe(true);
        expect(isAreaActive('comment')).toBe(true);
    });
});
describe('sanitization edge cases', () => {
    it('handles empty input', () => {
        expect(firewall.process('').safe).toBe(true);
    });
    it('handles non-string input', () => {
        expect(firewall.process(123).sanitized).toBe('123');
        // null/undefined become empty after processing
        expect(firewall.process(null).sanitized).toBe('');
        expect(firewall.process(undefined).sanitized).toBe('');
    });
    it('handles maxLength option', () => {
        const result = firewall.process('hello world', { maxLength: 5 });
        expect(result.sanitized).toBe('hello');
        expect(result.meta.truncated).toBe(true);
    });
});
describe('createFirewall custom', () => {
    it('creates with custom config', () => {
        const fw = createFirewall({ logLevel: 'debug', threatAction: 'log' });
        const r = fw.process('<script>alert(1)</script>');
        expect(r.action).toBe('log'); // logs attack instead of blocking
    });
    it('supports whitelist', () => {
        const fw = createFirewall({ whitelist: ['allowed content'] });
        const r = fw.process('allowed content', { type: 'text' });
        expect(r.whitelisted).toBe(true);
    });
    it('does not whitelist a substring', () => {
        const fw = createFirewall({ whitelist: ['allowed'] });
        const r = fw.process('allowed<script>alert(1)</script>', { type: 'text' });
        expect(r.whitelisted).toBe(false);
        expect(r.safe).toBe(false);
    });
    it('has isSafe method', () => {
        const fw = createFirewall({});
        expect(fw.isSafe('hello')).toBe(true);
        expect(fw.isSafe('<script>')).toBe(false);
    });
});
describe('security regressions', () => {
    it('blocks dangerous URL protocols', () => {
        expect(sanitizeUrl('javascript:alert(1)')).toBeNull();
        expect(sanitizeUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
        expect(sanitizeUrl('vbscript:msgbox(1)')).toBeNull();
        expect(sanitizeUrl('//evil.example')).toBeNull();
        expect(sanitizeUrl('java\nscript:alert(1)')).toBeNull();
        expect(sanitizeUrl('/\t/evil.example')).toBeNull();
        expect(sanitizeUrl('https://example.com/a')).toBe('https://example.com/a');
        expect(sanitizeUrl('/relative/path')).toBe('/relative/path');
        expect(sanitizeUrl('mailto:test@example.com')).toBe('mailto:test@example.com');
    });
    it('keeps only the basename of filenames', () => {
        expect(sanitizeFilename('my file.txt')).toBe('my-file.txt');
        expect(sanitizeFilename('../../etc/passwd')).toBe('passwd');
        expect(sanitizeFilename('..\\..\\windows\\system32')).toBe('system32');
        expect(sanitizeFilename('.env')).toBe('env');
        expect(sanitizeFilename('..')).toBe('');
    });
    it('strips handlers and dangerous URLs in the HTML fallback', () => {
        expect(sanitizeHtml('<img src=x onerror=alert(1)>')).not.toContain('onerror');
        expect(sanitizeHtml('<a href="javascript:alert(1)">x</a>')).not.toContain('javascript:');
        expect(sanitizeHtml('<script>alert(1)</script>')).not.toContain('<script');
    });
    it('uses the URL allowlist in validators', () => {
        expect(secureValidators.url('javascript:alert(1)').valid).toBe(false);
        expect(secureValidators.url('data:text/html,x').valid).toBe(false);
        expect(secureValidators.url('https://example.com').valid).toBe(true);
        expect(secureValidators.filename('../../etc/passwd').value).toBe('passwd');
    });
    it('omits the CORS origin header for disallowed origins', () => {
        const blocked = buildCorsHeaders({ origin: 'https://evil.example' }, { allowedOrigins: 'https://good.example' });
        expect(blocked['Access-Control-Allow-Origin']).toBeUndefined();
        const allowed = buildCorsHeaders({ origin: 'https://good.example' }, { allowedOrigins: 'https://good.example' });
        expect(allowed['Access-Control-Allow-Origin']).toBe('https://good.example');
    });
    it('blocks a zero-limit rate limiter', () => {
        const l = new RateLimiter({ maxRequests: 0, windowMs: 1000 });
        expect(l.check('x').allowed).toBe(false);
        l.destroy();
    });
    it('does not double-call throttle', () => {
        vi.useFakeTimers();
        const fn = vi.fn();
        const t = throttle(fn, 100);
        t('a');
        expect(fn).toHaveBeenCalledTimes(1);
        vi.advanceTimersByTime(100);
        expect(fn).toHaveBeenCalledTimes(1);
        t('b');
        t('c');
        expect(fn).toHaveBeenCalledTimes(2);
        vi.advanceTimersByTime(100);
        expect(fn).toHaveBeenCalledTimes(3);
        expect(fn).toHaveBeenLastCalledWith('c');
        vi.useRealTimers();
    });
    it('executes the first rafThrottle call', () => {
        vi.stubGlobal('requestAnimationFrame', (cb) => {
            return 1;
        });
        const fn = vi.fn();
        const t = rafThrottle(fn);
        t('a');
        expect(fn).toHaveBeenCalledTimes(1);
        expect(fn).toHaveBeenCalledWith('a');
        vi.unstubAllGlobals();
    });
    it('rejects percent-encoded path traversal', () => {
        expect(validateFilePath('foo/%2e%2e/bar')).toBe(false);
        expect(validateFilePath('foo/%2fbar')).toBe(false);
        expect(validateFilePath('src/components/Button.tsx')).toBe(true);
    });
    it('does not put localhost in the default CSP', () => {
        expect(getCsp()).not.toContain('localhost');
    });
    it('rejects dot-only repo names', () => {
        expect(sanitizeRepoName('.')).toBeNull();
        expect(sanitizeRepoName('..')).toBeNull();
    });
    it('resets stateful validation regexes', () => {
        const re = /foo/g;
        expect(sanitizeInput('foo', { pattern: re }).valid).toBe(true);
        expect(sanitizeInput('foo', { pattern: re }).valid).toBe(true);
    });
    it('rejects invalid content lengths', () => {
        const waf = createWaf({ maxBodySize: 100 });
        expect(waf.checkBodySize({ 'content-length': '-1' })).toBe(false);
        expect(waf.checkBodySize({ 'content-length': 'abc' })).toBe(false);
        expect(waf.checkBodySize({ 'content-length': '50' })).toBe(true);
    });
    it('applies securityConfig custom patterns through the default firewall', () => {
        securityConfig.setConfig({
            customPatterns: [{ id: 'token', pattern: /secret-token/, category: 'suspicious', level: 'critical', description: 'secret token' }],
        });
        const r = firewall.process('secret-token');
        securityConfig.resetConfig();
        expect(r.safe).toBe(false);
        expect(r.threats.some(t => t.description === 'secret token')).toBe(true);
    });
    it('honors the sanitize action for non-critical threats', () => {
        securityConfig.setConfig({ threatAction: 'sanitize' });
        const r = firewall.process('alert(1)');
        securityConfig.resetConfig();
        expect(r.action).toBe('sanitized');
        expect(r.safe).toBe(true);
    });
    it('honors the log action through the default firewall', () => {
        securityConfig.setConfig({ threatAction: 'log' });
        const r = firewall.process('<script>alert(1)</script>');
        securityConfig.resetConfig();
        expect(r.action).toBe('log');
    });
});
describe('security hardening', () => {
    it('rejects URL credentials', () => {
        expect(sanitizeUrl('http://user:pass@example.com')).toBeNull();
    });
    it('preserves a space in a URL path', () => {
        expect(sanitizeUrl('https://example.com/a b')).toBe('https://example.com/a%20b');
    });
    it('escapes Windows reserved filenames', () => {
        expect(sanitizeFilename('CON')).toBe('_CON');
        expect(sanitizeFilename('con.txt')).toBe('_con.txt');
    });
    it('strips CRLF from header input', () => {
        expect(sanitize('a\r\nb', 'header')).toBe('a b');
    });
    it('strips bidi controls', () => {
        expect(sanitizeText('a\u202Eb')).toBe('ab');
    });
    it('honors enabled false', () => {
        const result = createFirewall({ enabled: false }).process('<script>');
        expect(result.safe).toBe(true);
        expect(result.firewallEnabled).toBe(false);
    });
    it('resets sticky custom patterns', () => {
        const f = createFirewall({
            customPatterns: [{ id: 'x', pattern: /evil/y, category: 'suspicious', level: 'high', description: 'x' }],
        });
        expect(f.isSafe('evil')).toBe(false);
        expect(f.isSafe('evil')).toBe(false);
    });
    it('removes svg onload in the HTML fallback', () => {
        expect(sanitizeHtml('<svg/onload=alert(1)>')).not.toContain('onload');
    });
    it('decodes WAF query patterns', () => {
        expect(createWaf().checkQuery('x=%3Cscript%3E')).toMatchObject({ allowed: false });
    });
    it('WAF works when destructured', () => {
        const { checkRequest } = createWaf();
        expect(checkRequest({ headers: {}, url: '/?x=1' }).allowed).toBe(true);
    });
    it('adds Vary Origin to allowlisted CORS responses', () => {
        expect(buildCorsHeaders({ origin: 'https://a.example' }, { allowedOrigins: 'https://a.example' })).toMatchObject({ Vary: 'Origin', 'Access-Control-Allow-Origin': 'https://a.example' });
    });
    it('rejects a trailing branch slash', () => {
        expect(validateBranchName('feature/')).toBe(false);
    });
    it('rejects drive-letter paths', () => {
        expect(validateFilePath('C:/x')).toBe(false);
    });
    it('rejects .git repo names', () => {
        expect(validateRepoFullName('a/b.git')).toBe(false);
    });
    it('rejects trailing-dot repo names', () => {
        expect(sanitizeRepoName('foo.')).toBeNull();
    });
    it('locks object-src, base-uri, and form-action in the CSP', () => {
        const csp = getCsp();
        expect(csp).toContain("object-src 'none'");
        expect(csp).toContain("base-uri 'self'");
        expect(csp).toContain("form-action 'self'");
    });
});
