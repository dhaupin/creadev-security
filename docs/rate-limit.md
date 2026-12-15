# Rate limiting

```ts
const limiter = new RateLimiter({ maxRequests: 30, windowMs: 60_000 });
const result = limiter.check('user-1', 'auth');
if (!result.allowed) {
  // result.retryAfter is seconds until the window resets
}
limiter.destroy(); // clear the cleanup timer and all keys
```

- `maxRequests: 0` blocks every request.
- The cleanup timer is `unref()`d in Node so a limiter does not pin a CLI or
  server process.
- `retryAfter` is in seconds; `resetAt` is an epoch millisecond timestamp.

`throttle(fn, waitMs)` calls immediately, then at most once at the end of the
window with the latest arguments. `rafThrottle(fn)` coalesces to the next
animation frame and falls back to a 16 ms timer outside the browser.
