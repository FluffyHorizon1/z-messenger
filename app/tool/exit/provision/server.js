'use strict';
// Anonymous per-device WireGuard peer provisioning for the Z exit (wg-z).
//
//   GET  /v1/wg/challenge   -> a server-issued proof-of-work challenge
//   POST /v1/wg/register    -> {"pubkey","token"} -> {"address","serverPublicKey",
//                              "endpoint","allowedIPs","keepalive"}
//   GET  /healthz           -> {"ok":true}
//
// Design and contract: docs/dev/wireguard-provisioning.md. In short:
//   * No account, identity, payment or relay credential is involved. A device
//     proves it spent CPU on THIS key (hashcash over challenge + key), nothing
//     else. Tokens are never stored; a used challenge's random id is kept in
//     RAM until it expires, so it cannot be replayed.
//   * Rate limits (global, per source, per key) live in RAM only.
//   * Nothing identifying is logged: no IPs, keys or tokens. Only aggregate
//     counters and error codes. A source address is used for one thing: a
//     bucket key, held in RAM as a keyed hash under a secret generated at boot.
//   * The root-side work (add-peer.sh) is behind a root-owned helper reached
//     over a unix socket; this process never runs as root and never shells out.
//
// Dependencies: Node's standard library only (Node >= 20).

const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');

// Limits shared with the app. The app refuses any challenge above its own
// maximum difficulty (kWgMaxDifficulty, 22) and any reply whose keepalive is
// outside 10..120, so the service must never ask for or send more. The
// defaults sit inside those bounds, and the configuration cannot go past them.
const MIN_DIFFICULTY = 8;
const DEFAULT_DIFFICULTY = 20;
const MAX_DIFFICULTY = 22;
const KEEPALIVE_MIN = 10;
const KEEPALIVE_MAX = 120;
const KEEPALIVE_DEFAULT = 25;

// The difficulty asked for rises with how full the address pool is, in steps,
// from the configured base to the most the app accepts (22) near full. A flood
// of registrations therefore costs more the more of the pool it has taken.
const FILL_STEPS = [0.5, 0.7, 0.85];
function difficultyFor(base, fill) {
  let step = 0;
  for (const f of FILL_STEPS) if (fill >= f) step += 1;
  return Math.min(MAX_DIFFICULTY, base + Math.ceil(((MAX_DIFFICULTY - base) * step) / FILL_STEPS.length));
}

// A WireGuard public key: base64 of exactly 32 bytes. The final character is
// restricted so that the encoding is canonical (no stray low bits), which
// makes the 44-character regex equivalent to "decodes to 32 bytes".
const KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;
const COUNTER_RE = /^[0-9]{1,16}$/;
const ADDR_RE = /^(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\/32$/;
const ENDPOINT_RE = /^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$/;

function validKey(k) {
  return typeof k === 'string' && KEY_RE.test(k) && Buffer.from(k, 'base64').length === 32;
}

// ---- proof of work ---------------------------------------------------------

// SHA-256 over the ASCII string  challenge ":" pubkey ":" counter.
function powDigest(challenge, pubkey, counter) {
  return crypto.createHash('sha256').update(challenge + ':' + pubkey + ':' + counter, 'utf8').digest();
}

function leadingZeroBits(buf) {
  let n = 0;
  for (const b of buf) {
    if (b === 0) { n += 8; continue; }
    n += Math.clz32(b) - 24;
    break;
  }
  return n;
}

// Reference solver (tests, and a readable spec for the app side).
function solvePow(challenge, pubkey, difficulty, start = 0) {
  for (let c = start; c < start + 2 ** 32; c++) {
    if (leadingZeroBits(powDigest(challenge, pubkey, String(c))) >= difficulty) return String(c);
  }
  throw new Error('no solution');
}

// ---- rate limiting (RAM only) -----------------------------------------------

class TokenBucket {
  constructor(capacity, refillPerSec, now) {
    this.cap = capacity;
    this.rate = refillPerSec;
    this.tokens = capacity;
    this.t = now;
  }
  // 0 when a token was taken, else the whole seconds until one is available.
  // With a reserve, a token is only given while at least that many would be
  // left, so the reserve stays for requests that do not ask for it.
  take(now, reserve = 0) {
    const dt = Math.max(0, now - this.t);
    this.t = now;
    this.tokens = Math.min(this.cap, this.tokens + dt * this.rate);
    if (this.tokens >= 1 + reserve) { this.tokens -= 1; return 0; }
    return Math.max(1, Math.ceil((1 + reserve - this.tokens) / this.rate));
  }
  idleFull(now) {
    return this.tokens + Math.max(0, now - this.t) * this.rate >= this.cap;
  }
}

// Buckets by an opaque key. Bounded; a full bucket carries no information, so
// it is dropped on sweep and recreated on demand.
class BucketMap {
  constructor(capacity, refillPerSec, max) {
    this.capacity = capacity;
    this.rate = refillPerSec;
    this.max = max;
    this.map = new Map();
  }
  // How many tokens this key has used up recently (0 for a key never seen).
  uses(key) {
    const b = this.map.get(key);
    return b ? Math.max(0, Math.round(b.cap - b.tokens)) : 0;
  }
  take(key, now) {
    let b = this.map.get(key);
    if (!b) {
      if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
      b = new TokenBucket(this.capacity, this.rate, now);
      this.map.set(key, b);
    }
    return b.take(now);
  }
  sweep(now) {
    for (const [k, b] of this.map) if (b.idleFull(now)) this.map.delete(k);
  }
}

// ---- sources -----------------------------------------------------------------

function expandV6(ip) {
  let s = ip.toLowerCase().split('%')[0];
  const v4 = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const o = v4[2].split('.').map(Number);
    s = v4[1] + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail === undefined ? [] : tail ? tail.split(':') : [];
  const fill = tail === undefined ? [] : new Array(8 - h.length - t.length).fill('0');
  return h.concat(fill, t).map((g) => g.padStart(4, '0'));
}

// What identifies a "source" for rate limiting: an IPv4 address, or an IPv6 /64.
function normaliseSource(ip) {
  ip = String(ip || '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
  if (net.isIPv6(ip)) return expandV6(ip).slice(0, 4).join(':') + '::/64';
  return ip;
}

// The wider network a source belongs to, for a coarser limit than the single
// source: an IPv4 /24 or an IPv6 /48.
function normaliseNetwork(ip) {
  ip = String(ip || '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
  if (net.isIPv6(ip)) return expandV6(ip).slice(0, 3).join(':') + '::/48';
  if (net.isIPv4(ip)) return ip.split('.').slice(0, 3).join('.') + '.0/24';
  return ip;
}

function isLoopback(ip) {
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

// ---- config ------------------------------------------------------------------

function intEnv(env, name, def, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === '') return def;
  if (!/^[0-9]+$/.test(raw)) throw new Error(name + ' must be a whole number');
  const v = Number(raw);
  if (v < min || v > max) throw new Error(name + ' must be between ' + min + ' and ' + max);
  return v;
}

function loadConfig(env) {
  const need = (n) => {
    const v = env[n];
    if (!v) throw new Error(n + ' is required');
    if (v.includes('<')) throw new Error(n + ' still has a <PLACEHOLDER> value');
    return v;
  };
  const host = need('ZPROV_LISTEN_HOST');
  if (['0.0.0.0', '::', '[::]', '*'].includes(host)) {
    throw new Error('ZPROV_LISTEN_HOST must be one specific address, not a wildcard');
  }
  if (!net.isIP(host)) throw new Error('ZPROV_LISTEN_HOST must be an IP address');
  const endpoint = env.ZPROV_ENDPOINT || '';
  if (endpoint && (endpoint.includes('<') || !ENDPOINT_RE.test(endpoint))) {
    throw new Error('ZPROV_ENDPOINT must be host:port (or unset, to use the one in zexit.env)');
  }
  const perMin = (name, def, max) => intEnv(env, name, def, 1, max) / 60;
  return {
    host,
    port: intEnv(env, 'ZPROV_LISTEN_PORT', 0, 1, 65535) || (() => { throw new Error('ZPROV_LISTEN_PORT is required'); })(),
    helperSocket: need('ZPROV_HELPER_SOCKET'),
    endpoint,
    difficulty: intEnv(env, 'ZPROV_DIFFICULTY', DEFAULT_DIFFICULTY, MIN_DIFFICULTY, MAX_DIFFICULTY),
    challengeTtlS: intEnv(env, 'ZPROV_CHALLENGE_TTL_S', 300, 30, 3600),
    trustForwarded: env.ZPROV_TRUST_FORWARDED === '1',
    globalChallenge: { burst: intEnv(env, 'ZPROV_GLOBAL_CHALLENGE_BURST', 100, 1, 100000), perSec: intEnv(env, 'ZPROV_GLOBAL_CHALLENGE_PER_SEC', 20, 1, 100000) },
    globalRegister: { burst: intEnv(env, 'ZPROV_GLOBAL_REGISTER_BURST', 30, 1, 100000), perSec: perMin('ZPROV_GLOBAL_REGISTER_PER_MIN', 12, 100000) },
    sourceRequest: { burst: intEnv(env, 'ZPROV_SOURCE_REQUEST_BURST', 30, 1, 100000), perSec: perMin('ZPROV_SOURCE_REQUEST_PER_MIN', 60, 100000) },
    networkRegister: { burst: intEnv(env, 'ZPROV_NETWORK_REGISTER_BURST', 10, 1, 100000), perSec: perMin('ZPROV_NETWORK_REGISTER_PER_HOUR', 60, 100000) / 60 },
    // Share of the global registration allowance kept for networks that have
    // not used much of their own: a network past its first few registrations
    // may only draw the global bucket down to this reserve.
    globalReservePct: intEnv(env, 'ZPROV_GLOBAL_RESERVE_PCT', 50, 0, 90),
    networkLightUses: intEnv(env, 'ZPROV_NETWORK_LIGHT_USES', 2, 0, 1000),
    sourceRegister: { burst: intEnv(env, 'ZPROV_SOURCE_REGISTER_BURST', 5, 1, 100000), perSec: perMin('ZPROV_SOURCE_REGISTER_PER_HOUR', 30, 100000) / 60 },
    keyCooldownS: intEnv(env, 'ZPROV_KEY_COOLDOWN_S', 30, 0, 86400),
    maxBody: intEnv(env, 'ZPROV_MAX_BODY', 1024, 128, 16384),
    maxConnections: intEnv(env, 'ZPROV_MAX_CONNECTIONS', 256, 1, 100000),
    maxInflight: intEnv(env, 'ZPROV_MAX_INFLIGHT', 8, 1, 64),
    helperTimeoutMs: intEnv(env, 'ZPROV_HELPER_TIMEOUT_MS', 25000, 1000, 120000),
    statsIntervalS: intEnv(env, 'ZPROV_STATS_INTERVAL_S', 300, 10, 86400),
  };
}

// ---- the root-side helper (unix socket) ---------------------------------------

// Sends one line (the key, or the word "status") and reads one JSON document back. The helper's
// answer is the JSON add-peer.sh prints, or {"error": "..."}.
function socketRegistrar({ socketPath, timeoutMs, maxBytes = 4096 }) {
  return (pubkey) => new Promise((resolve, reject) => {
    const fail = (code) => { const e = new Error(code); e.code = code; reject(e); };
    let out = '';
    const s = net.createConnection(socketPath);
    const timer = setTimeout(() => { s.destroy(); fail('helper_timeout'); }, timeoutMs);
    s.setEncoding('utf8');
    s.on('connect', () => s.end(pubkey + '\n'));
    s.on('data', (d) => {
      out += d;
      if (out.length > maxBytes) { s.destroy(); fail('helper_output_too_large'); }
    });
    s.on('error', (e) => { clearTimeout(timer); fail('helper_' + String(e.code || 'error').toLowerCase()); });
    s.on('close', () => {
      clearTimeout(timer);
      try { resolve(JSON.parse(out)); } catch { fail('helper_bad_output'); }
    });
  });
}

// ---- the app ------------------------------------------------------------------

const COUNTERS = [
  'challenge_issued', 'register_ok', 'bad_request', 'too_large', 'bad_key', 'bad_token',
  'cooldown', 'limited_source', 'limited_network', 'limited_global', 'limited_reserve', 'pool_full', 'busy', 'helper_error', 'bad_helper_output',
  'not_found', 'client_error', 'internal_error',
];

function createApp(cfg, deps) {
  const now = deps.now || (() => Date.now() / 1000);
  const register = deps.register;
  const status = deps.status;
  const log = deps.log || ((o) => process.stdout.write(JSON.stringify(o) + '\n'));
  // Generated at boot, never persisted: a restart invalidates open challenges
  // (clients just ask again) and forgets every bucket and cooldown.
  const secret = crypto.randomBytes(32);
  const hmac = (s) => crypto.createHmac('sha256', secret).update(s).digest();
  const counters = Object.fromEntries(COUNTERS.map((c) => [c, 0]));
  const bump = (c) => { counters[c] += 1; };

  const gChallenge = new TokenBucket(cfg.globalChallenge.burst, cfg.globalChallenge.perSec, now());
  const gRegister = new TokenBucket(cfg.globalRegister.burst, cfg.globalRegister.perSec, now());
  const sReq = new BucketMap(cfg.sourceRequest.burst, cfg.sourceRequest.perSec, 100000);
  const sReg = new BucketMap(cfg.sourceRegister.burst, cfg.sourceRegister.perSec, 100000);
  const nReg = new BucketMap(cfg.networkRegister.burst, cfg.networkRegister.perSec, 100000);
  const lastKey = new Map(); // keyed hash of a pubkey -> last registration time
  const used = new Map(); // challenge random id -> expiry (replay guard)
  let inflight = 0;

  function clientIp(req) {
    let ip = req.socket.remoteAddress || '';
    if (cfg.trustForwarded && isLoopback(ip)) {
      // Only the rightmost entry, which the trusted proxy on this host appended.
      const xff = req.headers['x-forwarded-for'];
      if (xff) {
        const last = String(xff).split(',').pop().trim();
        if (net.isIP(last)) ip = last;
      }
    }
    return ip;
  }
  const sourceOf = (req) => hmac('src:' + normaliseSource(clientIp(req))).subarray(0, 12).toString('base64');
  const networkOf = (req) => hmac('net:' + normaliseNetwork(clientIp(req))).subarray(0, 12).toString('base64');

  // How full the address pool is (0..1), as last reported by the root-side
  // helper: counts only. Unknown (helper not asked yet or silent) counts as
  // empty, so the base difficulty applies.
  let poolFill = 0;
  let poolAt = -Infinity;
  let refreshing = false;
  const currentDifficulty = () => difficultyFor(cfg.difficulty, poolFill);
  async function refreshPool() {
    if (!status || refreshing) return;
    refreshing = true;
    try {
      const h = await status();
      if (h && Number.isInteger(h.poolUsed) && Number.isInteger(h.poolCapacity) && h.poolUsed >= 0 && h.poolCapacity > 0) {
        poolFill = Math.min(1, h.poolUsed / h.poolCapacity);
      }
    } catch { /* keep the last value */ } finally {
      refreshing = false;
      poolAt = now();
    }
  }

  function issueChallenge() {
    const exp = Math.floor(now()) + cfg.challengeTtlS;
    const body = 'v1.' + currentDifficulty() + '.' + exp + '.' + crypto.randomBytes(12).toString('base64url');
    return body + '.' + hmac('ch:' + body).subarray(0, 16).toString('base64url');
  }

  // Checks the token's form, MAC, expiry, replay and work. Consumes nothing.
  function checkToken(token, pubkey) {
    if (typeof token !== 'string' || token.length > 200) return null;
    const cut = token.lastIndexOf(':');
    if (cut < 0) return null;
    const challenge = token.slice(0, cut);
    const counter = token.slice(cut + 1);
    const parts = challenge.split('.');
    if (parts.length !== 5 || parts[0] !== 'v1' || !COUNTER_RE.test(counter)) return null;
    const difficulty = Number(parts[1]);
    const exp = Number(parts[2]);
    if (!/^[0-9]{1,2}$/.test(parts[1]) || !/^[0-9]{1,12}$/.test(parts[2])) return null;
    const want = hmac('ch:' + parts.slice(0, 4).join('.')).subarray(0, 16);
    let got;
    try { got = Buffer.from(parts[4], 'base64url'); } catch { return null; }
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
    if (exp <= now() || difficulty < MIN_DIFFICULTY || difficulty > MAX_DIFFICULTY) return null;
    // A challenge asked for before the pool filled up is not honoured at the
    // old price: it would let cheap work be banked ahead of a rise.
    if (difficulty < currentDifficulty()) return null;
    if (used.has(parts[3])) return null;
    if (leadingZeroBits(powDigest(challenge, pubkey, counter)) < difficulty) return null;
    return { id: parts[3], exp };
  }

  function sweep() {
    const t = now();
    for (const [k, e] of used) if (e <= t) used.delete(k);
    for (const [k, at] of lastKey) if (at + cfg.keyCooldownS <= t) lastKey.delete(k);
    sReq.sweep(t);
    sReg.sweep(t);
    nReg.sweep(t);
  }

  function send(res, status, obj, extra) {
    const body = JSON.stringify(obj);
    res.writeHead(status, Object.assign({
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    }, extra));
    res.end(body);
  }
  const fail = (res, status, code, counter, retry) => {
    bump(counter);
    send(res, status, { error: code }, retry ? { 'retry-after': String(retry) } : undefined);
  };

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let n = 0;
      req.on('data', (c) => {
        n += c.length;
        if (n > cfg.maxBody) { reject(Object.assign(new Error('too_large'), { code: 'too_large' })); return; }
        chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', () => reject(Object.assign(new Error('aborted'), { code: 'aborted' })));
    });
  }

  function tunnelConfig(h) {
    // Everything that reaches a device is re-validated, whatever the helper says.
    const addr = Array.isArray(h.clientAddresses) ? h.clientAddresses[0] : undefined;
    const allowed = Array.isArray(h.allowedIps) && h.allowedIps.length === 1 ? h.allowedIps[0] : undefined;
    const endpoint = cfg.endpoint || h.endpoint;
    if (!ADDR_RE.test(addr) || !validKey(h.serverPublicKey) || !ADDR_RE.test(allowed) ||
        typeof endpoint !== 'string' || !ENDPOINT_RE.test(endpoint)) return null;
    const ka = h.persistentKeepalive;
    // Exactly the five members the app's reply parser reads, in its form: the
    // device's address, the exit's key and endpoint, the one tunnel address it
    // may reach (a single /32 string) and the keepalive. The app derives the
    // relay hop from that one address, so nothing else is sent.
    return {
      address: addr,
      serverPublicKey: h.serverPublicKey,
      endpoint,
      allowedIPs: allowed,
      keepalive: Number.isInteger(ka) && ka >= KEEPALIVE_MIN && ka <= KEEPALIVE_MAX ? ka : KEEPALIVE_DEFAULT,
    };
  }

  async function handleRegister(req, res) {
    if (!/^application\/json(?:\s*;.*)?$/i.test(String(req.headers['content-type'] || ''))) {
      return fail(res, 415, 'bad_request', 'bad_request');
    }
    if (Number(req.headers['content-length'] || 0) > cfg.maxBody) {
      res.setHeader('connection', 'close');
      return fail(res, 413, 'too_large', 'too_large');
    }
    let raw;
    try { raw = await readBody(req); } catch (e) {
      if (e.code === 'too_large') {
        res.setHeader('connection', 'close');
        return fail(res, 413, 'too_large', 'too_large');
      }
      bump('client_error');
      return; // the client went away
    }
    let body;
    try { body = JSON.parse(raw); } catch { return fail(res, 400, 'bad_request', 'bad_request'); }
    if (!body || typeof body !== 'object' || Array.isArray(body) ||
        Object.keys(body).some((k) => k !== 'pubkey' && k !== 'token')) {
      return fail(res, 400, 'bad_request', 'bad_request');
    }
    if (!validKey(body.pubkey)) return fail(res, 400, 'bad_key', 'bad_key');
    const tok = checkToken(body.token, body.pubkey);
    if (!tok) return fail(res, 403, 'token_invalid', 'bad_token');

    const t = now();
    const kh = hmac('key:' + body.pubkey).subarray(0, 16).toString('base64');
    const last = lastKey.get(kh);
    if (last !== undefined && last + cfg.keyCooldownS > t) {
      return fail(res, 429, 'key_cooldown', 'cooldown', Math.max(1, Math.ceil(last + cfg.keyCooldownS - t)));
    }
    const sw = sReg.take(sourceOf(req), t);
    if (sw) return fail(res, 429, 'rate_limited', 'limited_source', sw);
    const net = networkOf(req);
    const nw = nReg.take(net, t);
    if (nw) return fail(res, 429, 'rate_limited', 'limited_network', nw);
    // Per-network limits come before the global one, and a network that has
    // already used more than a few registrations may only draw the global
    // allowance down to a reserve, so a few busy networks cannot leave
    // everyone else with nothing.
    const heavy = nReg.uses(net) > cfg.networkLightUses;
    const reserve = heavy ? Math.floor((gRegister.cap * cfg.globalReservePct) / 100) : 0;
    const gw = gRegister.take(t, reserve);
    if (gw) return fail(res, 429, 'rate_limited', reserve > 0 && gRegister.tokens >= 1 ? 'limited_reserve' : 'limited_global', gw);
    if (inflight >= cfg.maxInflight) return fail(res, 503, 'busy', 'busy', 2);

    // All checks passed: spend the challenge, then do the work.
    used.set(tok.id, tok.exp);
    lastKey.set(kh, t);
    inflight += 1;
    let h;
    try {
      h = await register(body.pubkey);
    } catch (e) {
      lastKey.delete(kh);
      log({ event: 'zprov_error', code: String((e && e.code) || 'helper_error') });
      return fail(res, 503, 'unavailable', 'helper_error', 5);
    } finally {
      inflight -= 1;
    }
    if (h && h.error === 'pool_full') {
      // The address pool has no free address. A code and a counter only, so an
      // operator can alert on it; nothing identifies the device.
      lastKey.delete(kh);
      log({ event: 'zprov_error', code: 'pool_full' });
      void refreshPool();
      return fail(res, 503, 'unavailable', 'pool_full', 300);
    }
    const cfgOut = h && !h.error ? tunnelConfig(h) : null;
    if (!cfgOut) {
      lastKey.delete(kh);
      log({ event: 'zprov_error', code: h && h.error ? 'helper_refused' : 'helper_bad_output' });
      return fail(res, 503, 'unavailable', h && h.error ? 'helper_error' : 'bad_helper_output', 5);
    }
    bump('register_ok');
    if (now() - poolAt >= 5) void refreshPool();
    send(res, 200, cfgOut);
  }

  async function handler(req, res) {
    try {
      const path = String(req.url || '').split('?')[0];
      const sw = sReq.take(sourceOf(req), now());
      if (sw) return fail(res, 429, 'rate_limited', 'limited_source', sw);
      if (path === '/healthz' && req.method === 'GET') return send(res, 200, { ok: true });
      if (path === '/v1/wg/challenge' && req.method === 'GET') {
        const gw = gChallenge.take(now());
        if (gw) return fail(res, 429, 'rate_limited', 'limited_global', gw);
        bump('challenge_issued');
        return send(res, 200, {
          challenge: issueChallenge(),
          difficulty: currentDifficulty(),
          expiresInSeconds: cfg.challengeTtlS,
          algorithm: 'sha256-leading-zero-bits',
        });
      }
      if (path === '/v1/wg/register') {
        if (req.method !== 'POST') return fail(res, 405, 'method_not_allowed', 'not_found');
        return await handleRegister(req, res);
      }
      return fail(res, 404, 'not_found', 'not_found');
    } catch {
      bump('internal_error');
      log({ event: 'zprov_error', code: 'internal' });
      if (!res.headersSent) send(res, 500, { error: 'internal' });
      else res.destroy();
    }
  }

  function createServer() {
    const srv = http.createServer({ maxHeaderSize: 4096, keepAlive: true }, handler);
    srv.headersTimeout = 5000;
    srv.requestTimeout = 10000;
    srv.keepAliveTimeout = 5000;
    srv.timeout = 15000;
    srv.maxHeadersCount = 40;
    srv.maxRequestsPerSocket = 20;
    srv.maxConnections = cfg.maxConnections;
    srv.on('clientError', (_err, socket) => {
      bump('client_error');
      if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      else socket.destroy();
    });
    return srv;
  }

  let lastStats = '';
  function stats() {
    // Counts and percentages only.
    const out = Object.assign({ event: 'zprov_stats', poolFillPct: Math.round(poolFill * 100), difficulty: currentDifficulty() }, counters);
    const line = JSON.stringify(out);
    if (line === lastStats) return;
    lastStats = line;
    log(out);
  }

  return { createServer, handler, counters, sweep, stats, issueChallenge, checkToken, refreshPool, currentDifficulty, _state: { used, lastKey, sReq, sReg, nReg } };
}

function main() {
  let cfg;
  try { cfg = loadConfig(process.env); } catch (e) {
    process.stderr.write('zprov: configuration error: ' + e.message + '\n');
    process.exit(78);
  }
  const helper = socketRegistrar({ socketPath: cfg.helperSocket, timeoutMs: cfg.helperTimeoutMs });
  const app = createApp(cfg, { register: helper, status: () => helper('status') });
  const srv = app.createServer();
  app.refreshPool();
  setInterval(app.refreshPool, 30000).unref();
  setInterval(app.sweep, 30000).unref();
  setInterval(app.stats, cfg.statsIntervalS * 1000).unref();
  srv.listen(cfg.port, cfg.host, () => {
    process.stdout.write(JSON.stringify({ event: 'zprov_listening', difficulty: cfg.difficulty }) + '\n');
  });
  const stop = () => { app.stats(); srv.close(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

module.exports = {
  KEY_RE, validKey, powDigest, leadingZeroBits, solvePow, TokenBucket, BucketMap,
  difficultyFor, FILL_STEPS, normaliseSource, normaliseNetwork, MIN_DIFFICULTY, DEFAULT_DIFFICULTY, MAX_DIFFICULTY,
  KEEPALIVE_MIN, KEEPALIVE_MAX, KEEPALIVE_DEFAULT, loadConfig, socketRegistrar, createApp,
};

if (require.main === module) main();
