// Rate limiter and concurrency cap behaviour with fake req/res objects.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('events');
const { rateLimit, concurrencyLimit, securityHeaders } = require('../server/lib/security');

function fakeRes() {
  const res = new EventEmitter();
  res.headers = {};
  res.statusCode = 200;
  res.setHeader = (name, value) => { res.headers[name] = value; };
  res.status = (code) => { res.statusCode = code; return res; };
  res.json = (body) => { res.body = body; return res; };
  return res;
}

test('rate limiter allows up to max, then 429 with Retry-After', () => {
  const limiter = rateLimit({ max: 2, windowMs: 60000 });
  const req = { ip: '203.0.113.7' };
  let nextCalls = 0;
  const next = () => { nextCalls += 1; };

  limiter(req, fakeRes(), next);
  limiter(req, fakeRes(), next);
  const blocked = fakeRes();
  limiter(req, blocked, next);

  assert.equal(nextCalls, 2);
  assert.equal(blocked.statusCode, 429);
  assert.ok(Number(blocked.headers['Retry-After']) >= 1);

  // A different client is unaffected.
  limiter({ ip: '203.0.113.8' }, fakeRes(), next);
  assert.equal(nextCalls, 3);
});

test('concurrency cap fails fast and releases on finish', () => {
  const cap = concurrencyLimit(1);
  let nextCalls = 0;
  const next = () => { nextCalls += 1; };

  const first = fakeRes();
  cap({}, first, next);
  const second = fakeRes();
  cap({}, second, next);
  assert.equal(nextCalls, 1);
  assert.equal(second.statusCode, 503);

  first.emit('finish');
  cap({}, fakeRes(), next);
  assert.equal(nextCalls, 2);
});

test('security headers are set', () => {
  const res = fakeRes();
  let called = false;
  securityHeaders({}, res, () => { called = true; });
  assert.equal(called, true);
  assert.match(res.headers['Content-Security-Policy'], /default-src 'self'/);
  assert.equal(res.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(res.headers['X-Frame-Options'], 'DENY');
});
