// Small shared helpers.

// Run an async function over a list with a fixed concurrency limit.
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;

  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }

  const workers = [];
  for (let i = 0; i < Math.min(limit, items.length); i++) workers.push(worker());
  await Promise.all(workers);
  return results;
}

function round(n, digits = 2) {
  const f = Math.pow(10, digits);
  return Math.round(n * f) / f;
}

// An error whose message is safe to show the caller (bad URL, repo not
// found, archive too large). Anything else is logged server-side and the
// client gets a generic message, so internals never leak in a response.
function userError(message, statusCode) {
  const err = new Error(message);
  err.statusCode = statusCode || 422;
  err.expose = true;
  return err;
}

// fetch with a hard timeout. Without this a slow upstream (GitHub, OSV, the
// LLM endpoint) can hold a request open indefinitely.
async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  // The timer stays armed while the body is read, not just until headers
  // arrive, so a slow-drip download is cut off too. unref keeps a finished
  // request from holding the process open.
  const timer = setTimeout(() => controller.abort(), timeoutMs || 15000);
  if (timer.unref) timer.unref();
  try {
    return await fetch(url, { ...(options || {}), signal: controller.signal });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error('Request to ' + new URL(url).hostname + ' timed out.');
    }
    throw err;
  }
}

// Read a response body with a byte cap, aborting as soon as the cap is
// passed instead of buffering an unbounded download first.
async function readBufferWithLimit(res, maxBytes, label) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buffer = Buffer.from(await res.arrayBuffer());
    if (buffer.length > maxBytes) throw userError(label + ' is too large to analyse.', 413);
    return buffer;
  }

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw userError(label + ' is too large to analyse.', 413);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

module.exports = { mapLimit, round, userError, fetchWithTimeout, readBufferWithLimit };
