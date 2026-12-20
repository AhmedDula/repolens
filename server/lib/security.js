// HTTP hardening for the API: security headers, a small in-memory rate
// limiter, and a concurrency cap for the expensive analysis endpoint.
//
// In-memory state is deliberate: RepoLens is a single-process app, and a
// Redis dependency just to count requests would be heavier than the problem.
// Behind multiple instances the limits apply per instance; that is documented
// in the README instead of hidden.

function securityHeaders(req, res, next) {
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self'",
    // The report bars set inline width styles from React.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'"
  ].join('; '));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}

// Fixed-window limiter keyed by client IP. Returns Express middleware.
function rateLimit(options) {
  const max = options.max;
  const windowMs = options.windowMs;
  const hits = new Map();

  return function rateLimitMiddleware(req, res, next) {
    const now = Date.now();
    const key = req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';

    // Opportunistic cleanup so the map cannot grow without bound.
    if (hits.size > 10000) {
      for (const [entryKey, entry] of hits) {
        if (entry.resetAt <= now) hits.delete(entryKey);
      }
    }

    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;

    res.setHeader('X-RateLimit-Limit', String(max));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, max - entry.count)));

    if (entry.count > max) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        error: 'Too many analyses from this address. Try again in ' + retryAfter + ' seconds.'
      });
    }
    return next();
  };
}

// Caps how many analyses run at once. Each one downloads a tarball, queries
// OSV and clones history, so unbounded parallelism is a memory/disk risk.
// Requests over the cap fail fast with 503 instead of queueing forever.
function concurrencyLimit(max) {
  let running = 0;

  function middleware(req, res, next) {
    if (running >= max) {
      res.setHeader('Retry-After', '15');
      return res.status(503).json({ error: 'The server is busy running other analyses. Try again shortly.' });
    }
    running += 1;
    let released = false;
    const release = () => {
      if (!released) {
        released = true;
        running -= 1;
      }
    };
    res.on('finish', release);
    res.on('close', release);
    return next();
  }

  middleware.running = () => running;
  return middleware;
}

module.exports = { securityHeaders, rateLimit, concurrencyLimit };
