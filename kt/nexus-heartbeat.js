'use strict';
// SCS Nexus heartbeat for the Z-Messenger services on Render.
//
// Sends the heartbeat described in scs-nexus docs/CONNECTOR.md once a minute:
//   POST <NEXUS_URL>/api/v1/products/z-messenger/heartbeat
// It is off unless NEXUS_INGEST_TOKEN is set, so images built without the
// Nexus env vars behave exactly as before.
//
//   NEXUS_INGEST_TOKEN   the shared Nexus ingest token (required to enable)
//   NEXUS_URL            default https://nexus.securedcybersolutions.co.uk
//   NEXUS_INSTANCE       instance name; default RENDER_SERVICE_NAME
//   NEXUS_HEALTH_URL     local health URL; default http://127.0.0.1:<port>/health
//   NEXUS_INTERVAL_S     default 60
//
// The status comes from this container's own /health:
//   relay   ok when ok === true
//   log     ok when state === "serving", degraded while replaying or starting
//   witness degraded when diverged or stale, otherwise ok
// If the local health endpoint does not answer, the status is degraded.
//
// It runs as its own small process, started by siem-entrypoint.sh, so it
// cannot hold up or crash the service. It never logs the token or the body,
// and logs a Nexus failure once when it starts and once when it clears.

const http = require('http');
const https = require('https');

const PRODUCT = 'z-messenger';

function log(msg) {
  process.stderr.write('[scs-nexus] ' + msg + '\n');
}

function cleanInstance(name) {
  const s = String(name || '').toLowerCase().replace(/[^a-z0-9._-]/g, '-');
  return /^[a-z0-9]/.test(s) ? s.slice(0, 63) : '';
}

function request(url, options, body, timeoutMs) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch { resolve({ code: null, body: '' }); return; }
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(u, { ...options, timeout: timeoutMs }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { if (data.length < 65536) data += c; });
      res.on('end', () => resolve({ code: res.statusCode, body: data }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', () => resolve({ code: null, body: '' }));
    if (body) req.write(body);
    req.end();
  });
}

function defaultHealthUrl(env) {
  const port = env.PORT || env.KT_PORT || '8080';
  return 'http://127.0.0.1:' + port + '/health';
}

function judge(code, text) {
  if (code === null) return { status: 'degraded', detail: 'local health endpoint did not answer' };
  let data = null;
  try { data = JSON.parse(text); } catch { data = null; }
  if (!data || typeof data !== 'object') {
    return code === 200
      ? { status: 'ok', detail: 'local health answered 200' }
      : { status: 'degraded', detail: 'local health returned HTTP ' + code };
  }
  if (typeof data.state === 'string') {
    return data.state === 'serving'
      ? { status: 'ok', detail: 'log serving' }
      : { status: 'degraded', detail: 'log state ' + data.state };
  }
  if (typeof data.diverged === 'boolean' || typeof data.stale === 'boolean') {
    if (data.diverged) return { status: 'degraded', detail: 'witness reports the log diverged' };
    if (data.stale) return { status: 'degraded', detail: 'witness is stale' };
    return data.ok === false
      ? { status: 'degraded', detail: 'witness health reports not ok' }
      : { status: 'ok', detail: 'witness ok' };
  }
  if (typeof data.ok === 'boolean') {
    if (!data.ok) return { status: 'degraded', detail: 'health reports not ok' };
    const extra = data.coordinator ? ' (coordinator ' + data.coordinator + ')' : '';
    return { status: 'ok', detail: 'health ok' + extra };
  }
  return code === 200
    ? { status: 'ok', detail: 'local health answered 200' }
    : { status: 'degraded', detail: 'local health returned HTTP ' + code };
}

function printable(text) {
  return String(text).replace(/[^\x20-\x7e]/g, '').slice(0, 256);
}

async function buildHeartbeat(env) {
  const instance = cleanInstance(env.NEXUS_INSTANCE || env.RENDER_SERVICE_NAME);
  const health = await request(env.NEXUS_HEALTH_URL || defaultHealthUrl(env), { method: 'GET' }, null, 5000);
  const verdict = judge(health.code, health.body);
  const body = {
    instance,
    version: env.RENDER_GIT_COMMIT ? String(env.RENDER_GIT_COMMIT).slice(0, 12) : (env.NEXUS_VERSION || 'unknown'),
    status: verdict.status,
    detail: printable(instance + ': ' + verdict.detail),
  };
  return body;
}

async function sendHeartbeat(env, body) {
  const base = (env.NEXUS_URL || 'https://nexus.securedcybersolutions.co.uk').replace(/\/+$/, '');
  const payload = JSON.stringify(body);
  const res = await request(base + '/api/v1/products/' + PRODUCT + '/heartbeat', {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + env.NEXUS_INGEST_TOKEN,
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payload),
    },
  }, payload, 8000);
  return res.code;
}

async function main() {
  const env = process.env;
  if (!env.NEXUS_INGEST_TOKEN) {
    log('NEXUS_INGEST_TOKEN not set; heartbeat off');
    return;
  }
  const instance = cleanInstance(env.NEXUS_INSTANCE || env.RENDER_SERVICE_NAME);
  if (!instance) {
    log('no valid instance name (set NEXUS_INSTANCE or RENDER_SERVICE_NAME); heartbeat off');
    return;
  }
  const intervalMs = Math.max(15, Number(env.NEXUS_INTERVAL_S) || 60) * 1000;
  let failing = false;
  log('heartbeat on for instance ' + instance);
  for (;;) {
    const started = Date.now();
    try {
      const body = await buildHeartbeat(env);
      const code = await sendHeartbeat(env, body);
      if (code === 200) {
        if (failing) log('heartbeat recovered');
        failing = false;
      } else {
        if (!failing) log('heartbeat failing: ' + (code === null ? 'no answer' : 'HTTP ' + code));
        failing = true;
      }
    } catch (_) {
      if (!failing) log('heartbeat failing: unexpected error');
      failing = true;
    }
    const wait = Math.max(5000, intervalMs - (Date.now() - started));
    await new Promise((r) => setTimeout(r, wait));
  }
}

module.exports = { judge, cleanInstance, buildHeartbeat, sendHeartbeat, defaultHealthUrl };

if (require.main === module) {
  main();
}
