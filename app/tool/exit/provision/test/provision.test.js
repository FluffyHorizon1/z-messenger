'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');

const {
  validKey, powDigest, leadingZeroBits, solvePow, TokenBucket, BucketMap,
  difficultyFor, FILL_STEPS, normaliseSource, normaliseNetwork, MIN_DIFFICULTY, DEFAULT_DIFFICULTY, MAX_DIFFICULTY,
  KEEPALIVE_MIN, KEEPALIVE_MAX, KEEPALIVE_DEFAULT, loadConfig, socketRegistrar, createApp,
} = require('../server.js');

const newKey = () => crypto.randomBytes(32).toString('base64');
const SERVER_KEY = crypto.randomBytes(32).toString('base64');

// What add-peer.sh prints, faked: one /32 per key, the same one for a repeat.
function fakeAddPeer() {
  const db = new Map();
  const calls = [];
  const fn = async (key) => {
    calls.push(key);
    if (!db.has(key)) db.set(key, '10.77.0.' + (db.size + 2) + '/32');
    return {
      endpoint: '<EXIT_PUBLIC_IPV4>:51821'.replace('<EXIT_PUBLIC_IPV4>', '203.0.113.7'),
      serverPublicKey: SERVER_KEY,
      clientAddresses: [db.get(key)],
      dns: [],
      allowedIps: ['10.77.0.1/32'],
      persistentKeepalive: 25,
      relayVia: '10.77.0.1:443',
    };
  };
  fn.db = db;
  fn.calls = calls;
  return fn;
}

const baseEnv = {
  ZPROV_LISTEN_HOST: '127.0.0.1',
  ZPROV_LISTEN_PORT: '8788',
  ZPROV_HELPER_SOCKET: '/run/zexit-provision/register.sock',
  ZPROV_DIFFICULTY: '8',
};

async function start(envOver = {}, depsOver = {}) {
  const clock = { t: 1_800_000_000 };
  const logs = [];
  const register = depsOver.register || fakeAddPeer();
  const cfg = loadConfig({ ...baseEnv, ...envOver });
  const app = createApp(cfg, { now: () => clock.t, log: (o) => logs.push(o), register, status: depsOver.status });
  const srv = app.createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const call = (method, p, body, headers = {}) => new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    const req = http.request({
      host: '127.0.0.1', port, method, path: p, agent: false,
      headers: { ...(data !== undefined ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {}), ...headers },
    }, (res) => {
      let out = '';
      res.on('data', (d) => { out += d; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(out); } catch { /* not json */ }
        resolve({ status: res.statusCode, headers: res.headers, json, text: out });
      });
    });
    req.on('error', reject);
    if (data !== undefined) req.write(data);
    req.end();
  });
  // A full, honest registration: ask for a challenge, do the work, post.
  const enroll = async (key, headers = {}) => {
    const c = await call('GET', '/v1/wg/challenge', undefined, headers);
    assert.equal(c.status, 200);
    const counter = solvePow(c.json.challenge, key, c.json.difficulty);
    return call('POST', '/v1/wg/register', { pubkey: key, token: c.json.challenge + ':' + counter }, headers);
  };
  return { clock, logs, register, cfg, app, srv, call, enroll, close: () => new Promise((r) => srv.close(r)) };
}

// ---- validation -----------------------------------------------------------------

test('validKey accepts only base64 of exactly 32 bytes', () => {
  assert.ok(validKey(newKey()));
  for (let i = 0; i < 50; i++) assert.ok(validKey(newKey()));
  assert.ok(!validKey(crypto.randomBytes(31).toString('base64')));
  assert.ok(!validKey(crypto.randomBytes(33).toString('base64')));
  assert.ok(!validKey(newKey().slice(0, 43)));
  assert.ok(!validKey(newKey() + 'A'));
  assert.ok(!validKey('A'.repeat(43) + 'B=')); // non-canonical trailing bits
  assert.ok(!validKey(newKey().replace(/.$/, ' ')));
  assert.ok(!validKey(newKey() + '\n'));
  assert.ok(!validKey('-' + newKey().slice(1)));
  assert.ok(!validKey('$(touch x)' + 'A'.repeat(34)));
  for (const bad of [undefined, null, 5, {}, [], ['AAAA']]) assert.ok(!validKey(bad));
});

test('proof-of-work reference vector (for the app side)', () => {
  const challenge = 'v1.12.1800000300.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB';
  const pubkey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  assert.ok(validKey(pubkey));
  const counter = solvePow(challenge, pubkey, 12);
  assert.equal(counter, '1406');
  const d = powDigest(challenge, pubkey, counter);
  assert.equal(d.toString('hex'), '000ae7baf8155af7278d64e603458defe172e6abbb00a9cceaf41ac92c613b53');
  assert.ok(leadingZeroBits(d) >= 12);
});

test('leadingZeroBits counts bits across bytes', () => {
  assert.equal(leadingZeroBits(Buffer.from([0xff])), 0);
  assert.equal(leadingZeroBits(Buffer.from([0x7f])), 1);
  assert.equal(leadingZeroBits(Buffer.from([0x01])), 7);
  assert.equal(leadingZeroBits(Buffer.from([0x00, 0x10])), 11);
  assert.equal(leadingZeroBits(Buffer.from([0, 0, 0, 0x80])), 24);
});

test('loadConfig refuses wildcards, placeholders and nonsense', () => {
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_LISTEN_HOST: '0.0.0.0' }), /wildcard/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_LISTEN_HOST: '::' }), /wildcard/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_LISTEN_HOST: 'example.test' }), /IP address/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_ENDPOINT: '<EXIT_PUBLIC_IPV4>:51821' }), /ZPROV_ENDPOINT/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_HELPER_SOCKET: '<X>' }), /PLACEHOLDER/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_LISTEN_PORT: undefined }), /ZPROV_LISTEN_PORT/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_DIFFICULTY: '3' }), /between/);
  assert.throws(() => loadConfig({ ...baseEnv, ZPROV_KEY_COOLDOWN_S: 'x' }), /whole number/);
  assert.equal(loadConfig(baseEnv).difficulty, 8);
});

// ---- rate limiting -----------------------------------------------------------------

test('token bucket: burst, refill, retry-after', () => {
  const b = new TokenBucket(3, 0.5, 100);
  assert.equal(b.take(100), 0);
  assert.equal(b.take(100), 0);
  assert.equal(b.take(100), 0);
  assert.equal(b.take(100), 2); // one token every two seconds
  assert.equal(b.take(101), 1);
  assert.equal(b.take(102), 0);
  assert.equal(b.take(1000), 0); // refilled, but never above capacity
  assert.equal(b.take(1000), 0);
  assert.equal(b.take(1000), 0);
  assert.ok(b.take(1000) > 0);
});

test('bucket map: keys are independent, bounded, and swept when idle', () => {
  const m = new BucketMap(1, 0.1, 3);
  assert.equal(m.take('a', 0), 0);
  assert.ok(m.take('a', 0) > 0);
  assert.equal(m.take('b', 0), 0);
  m.take('c', 0);
  m.take('d', 0); // evicts the oldest entry; the map never exceeds its bound
  assert.ok(m.map.size <= 3);
  m.sweep(1000);
  assert.equal(m.map.size, 0);
});

test('sources: IPv4 as is, IPv4-mapped unwrapped, IPv6 by /64', () => {
  assert.equal(normaliseSource('192.0.2.1'), '192.0.2.1');
  assert.equal(normaliseSource('::ffff:192.0.2.1'), '192.0.2.1');
  assert.equal(normaliseSource('2001:db8:1:2:aaaa:bbbb:cccc:dddd'), normaliseSource('2001:db8:1:2::1'));
  assert.notEqual(normaliseSource('2001:db8:1:3::1'), normaliseSource('2001:db8:1:2::1'));
  assert.equal(normaliseSource('2001:db8::1'), '2001:0db8:0000:0000::/64');
});

// ---- the service -----------------------------------------------------------------------

test('happy path: challenge, work, register; the reply is the canonical tunnel config', async () => {
  const s = await start();
  try {
    const key = newKey();
    const r = await s.enroll(key);
    assert.equal(r.status, 200, r.text);
    // The canonical reply, member for member: nothing more, nothing less.
    assert.deepEqual(r.json, {
      address: '10.77.0.2/32',
      serverPublicKey: SERVER_KEY,
      endpoint: '203.0.113.7:51821',
      allowedIPs: '10.77.0.1/32',
      keepalive: 25,
    });
    assert.deepEqual(Object.keys(r.json), ['address', 'serverPublicKey', 'endpoint', 'allowedIPs', 'keepalive']);
    assert.equal(r.headers['cache-control'], 'no-store');
    assert.equal(s.register.calls.length, 1);
    assert.equal(s.app.counters.register_ok, 1);
  } finally { await s.close(); }
});

test('idempotent: the same key gets the same address; a new key gets the next one', async () => {
  const s = await start({ ZPROV_KEY_COOLDOWN_S: '30' });
  try {
    const key = newKey();
    const a = await s.enroll(key);
    s.clock.t += 31;
    const b = await s.enroll(key);
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    assert.deepEqual(a.json, b.json);
    const c = await s.enroll(newKey());
    assert.equal(c.json.address, '10.77.0.3/32');
  } finally { await s.close(); }
});

test('a key may not re-register inside its cooldown; the answer says when to retry', async () => {
  const s = await start({ ZPROV_KEY_COOLDOWN_S: '30' });
  try {
    const key = newKey();
    assert.equal((await s.enroll(key)).status, 200);
    s.clock.t += 10;
    const again = await s.enroll(key);
    assert.equal(again.status, 429);
    assert.equal(again.json.error, 'key_cooldown');
    assert.equal(again.headers['retry-after'], '20');
    assert.equal(s.register.calls.length, 1);
    s.clock.t += 20;
    assert.equal((await s.enroll(key)).status, 200);
  } finally { await s.close(); }
});

test('tokens: single use, bound to the key, expiring, unforgeable, and costly', async () => {
  const s = await start();
  try {
    const key = newKey();
    const c = (await s.call('GET', '/v1/wg/challenge')).json;
    assert.equal(c.difficulty, 8);
    assert.equal(c.algorithm, 'sha256-leading-zero-bits');
    const counter = solvePow(c.challenge, key, c.difficulty);
    const token = c.challenge + ':' + counter;

    // another key cannot use this work
    let otherKey = newKey();
    while (leadingZeroBits(powDigest(c.challenge, otherKey, String(counter))) >= 8) {
      otherKey = newKey();
    }
    let r = await s.call('POST', '/v1/wg/register', { pubkey: otherKey, token });
    assert.equal(r.status, 403);
    assert.equal(r.json.error, 'token_invalid');
    // the wrong counter, not enough work
    let bad = 0;
    while (leadingZeroBits(powDigest(c.challenge, key, String(bad))) >= 8) bad++;
    r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: c.challenge + ':' + bad });
    assert.equal(r.status, 403);
    // a tampered challenge (difficulty lowered) fails the MAC
    const parts = c.challenge.split('.');
    parts[1] = '8' === parts[1] ? '9' : '8';
    const forged = parts.join('.');
    r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: forged + ':' + solvePow(forged, key, 8) });
    assert.equal(r.status, 403);
    // junk shapes
    for (const t of ['', 'x', ':', 'v1.8.1.2.3:4', c.challenge, c.challenge + ':', c.challenge + ':-1', c.challenge + ':1e3', 5, null, {}]) {
      r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: t });
      assert.equal(r.status, 403, JSON.stringify(t));
    }
    assert.equal(s.register.calls.length, 0, 'nothing reached the helper');

    // the real thing works once, and only once
    r = await s.call('POST', '/v1/wg/register', { pubkey: key, token });
    assert.equal(r.status, 200);
    s.clock.t += 60; // past the key's cooldown, so only the replay guard is left
    r = await s.call('POST', '/v1/wg/register', { pubkey: key, token });
    assert.equal(r.status, 403);
    assert.equal(s.register.calls.length, 1);

    // an expired challenge is refused
    const c2 = (await s.call('GET', '/v1/wg/challenge')).json;
    const k2 = newKey();
    const tok2 = c2.challenge + ':' + solvePow(c2.challenge, k2, c2.difficulty);
    s.clock.t += 301;
    r = await s.call('POST', '/v1/wg/register', { pubkey: k2, token: tok2 });
    assert.equal(r.status, 403);
  } finally { await s.close(); }
});

test('a rate-limited or cooled-down request does not burn the token', async () => {
  const s = await start({ ZPROV_KEY_COOLDOWN_S: '30' });
  try {
    const key = newKey();
    assert.equal((await s.enroll(key)).status, 200);
    const c = (await s.call('GET', '/v1/wg/challenge')).json;
    const tok = c.challenge + ':' + solvePow(c.challenge, key, c.difficulty);
    let r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: tok });
    assert.equal(r.status, 429);
    s.clock.t += 31;
    r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: tok });
    assert.equal(r.status, 200);
  } finally { await s.close(); }
});

test('request validation: key, fields, content type, JSON, size', async () => {
  const s = await start();
  try {
    const key = newKey();
    const tok = 'x:1';
    let r = await s.call('POST', '/v1/wg/register', { pubkey: 'nope', token: tok });
    assert.equal(r.status, 400);
    assert.equal(r.json.error, 'bad_key');
    r = await s.call('POST', '/v1/wg/register', { pubkey: crypto.randomBytes(31).toString('base64'), token: tok });
    assert.equal(r.status, 400);
    r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: tok, extra: 1 });
    assert.equal(r.status, 400);
    r = await s.call('POST', '/v1/wg/register', '[1,2]');
    assert.equal(r.status, 400);
    r = await s.call('POST', '/v1/wg/register', '{not json');
    assert.equal(r.status, 400);
    r = await s.call('POST', '/v1/wg/register', '{}', { 'content-type': 'text/plain' });
    assert.equal(r.status, 415);
    r = await s.call('POST', '/v1/wg/register', JSON.stringify({ pubkey: key, token: 'A'.repeat(5000) }));
    assert.equal(r.status, 413);
    r = await s.call('GET', '/v1/wg/register');
    assert.equal(r.status, 405);
    r = await s.call('POST', '/v1/wg/challenge', '{}');
    assert.equal(r.status, 404);
    r = await s.call('GET', '/nope');
    assert.equal(r.status, 404);
    assert.equal(s.register.calls.length, 0);
  } finally { await s.close(); }
});

test('per-source limit: one source is throttled, another is not (forwarded header)', async () => {
  const s = await start({ ZPROV_TRUST_FORWARDED: '1', ZPROV_SOURCE_REQUEST_BURST: '3', ZPROV_SOURCE_REQUEST_PER_MIN: '60' });
  try {
    const A = { 'x-forwarded-for': '198.51.100.1' };
    const B = { 'x-forwarded-for': '198.51.100.2' };
    for (let i = 0; i < 3; i++) assert.equal((await s.call('GET', '/healthz', undefined, A)).status, 200);
    const limited = await s.call('GET', '/healthz', undefined, A);
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers['retry-after']) >= 1);
    assert.equal((await s.call('GET', '/healthz', undefined, B)).status, 200);
    // a client cannot dodge its bucket by prepending addresses: the rightmost entry counts
    const spoof = { 'x-forwarded-for': '203.0.113.99, 198.51.100.1' };
    assert.equal((await s.call('GET', '/healthz', undefined, spoof)).status, 429);
    s.clock.t += 2;
    assert.equal((await s.call('GET', '/healthz', undefined, A)).status, 200);
  } finally { await s.close(); }
});

test('without ZPROV_TRUST_FORWARDED the header is ignored and the peer address is the source', async () => {
  const s = await start({ ZPROV_TRUST_FORWARDED: '0', ZPROV_SOURCE_REQUEST_BURST: '2' });
  try {
    assert.equal((await s.call('GET', '/healthz', undefined, { 'x-forwarded-for': '198.51.100.1' })).status, 200);
    assert.equal((await s.call('GET', '/healthz', undefined, { 'x-forwarded-for': '198.51.100.2' })).status, 200);
    assert.equal((await s.call('GET', '/healthz', undefined, { 'x-forwarded-for': '198.51.100.3' })).status, 429);
  } finally { await s.close(); }
});

test('per-source registration limit', async () => {
  const s = await start({ ZPROV_TRUST_FORWARDED: '1', ZPROV_SOURCE_REGISTER_BURST: '2', ZPROV_SOURCE_REGISTER_PER_HOUR: '30', ZPROV_GLOBAL_REGISTER_BURST: '50' });
  try {
    const A = { 'x-forwarded-for': '198.51.100.1' };
    assert.equal((await s.enroll(newKey(), A)).status, 200);
    assert.equal((await s.enroll(newKey(), A)).status, 200);
    const r = await s.enroll(newKey(), A);
    assert.equal(r.status, 429);
    assert.equal(r.json.error, 'rate_limited');
    assert.equal((await s.enroll(newKey(), { 'x-forwarded-for': '198.51.100.2' })).status, 200);
    assert.equal(s.app.counters.limited_source, 1);
  } finally { await s.close(); }
});

test('global registration limit holds across sources', async () => {
  const s = await start({ ZPROV_TRUST_FORWARDED: '1', ZPROV_GLOBAL_REGISTER_BURST: '3', ZPROV_GLOBAL_REGISTER_PER_MIN: '6' });
  try {
    for (let i = 1; i <= 3; i++) {
      assert.equal((await s.enroll(newKey(), { 'x-forwarded-for': '198.51.' + (100 + i) + '.1' })).status, 200);
    }
    const r = await s.enroll(newKey(), { 'x-forwarded-for': '198.51.110.9' });
    assert.equal(r.status, 429);
    assert.equal(s.app.counters.limited_global, 1);
    s.clock.t += 10; // 6 per minute = one every ten seconds
    assert.equal((await s.enroll(newKey(), { 'x-forwarded-for': '198.51.110.9' })).status, 200);
  } finally { await s.close(); }
});

test('global challenge limit', async () => {
  const s = await start({ ZPROV_GLOBAL_CHALLENGE_BURST: '2', ZPROV_GLOBAL_CHALLENGE_PER_SEC: '1', ZPROV_SOURCE_REQUEST_BURST: '50' });
  try {
    assert.equal((await s.call('GET', '/v1/wg/challenge')).status, 200);
    assert.equal((await s.call('GET', '/v1/wg/challenge')).status, 200);
    assert.equal((await s.call('GET', '/v1/wg/challenge')).status, 429);
  } finally { await s.close(); }
});

test('a failing helper gives 503, spends nothing durable, and may be retried at once', async () => {
  let fail = true;
  const inner = fakeAddPeer();
  const register = async (k) => { if (fail) { const e = new Error('boom with ' + k); e.code = 'helper_econnrefused'; throw e; } return inner(k); };
  const s = await start({}, { register });
  try {
    const key = newKey();
    let r = await s.enroll(key);
    assert.equal(r.status, 503);
    assert.equal(r.json.error, 'unavailable');
    fail = false;
    r = await s.enroll(key); // no cooldown was left behind
    assert.equal(r.status, 200);
  } finally { await s.close(); }
});

test('the helper\'s answer is re-validated before it reaches a device', async () => {
  const good = await fakeAddPeer()(newKey());
  const variants = [
    { error: 'failed' },
    { ...good, clientAddresses: ['10.77.0.2/24'] },
    { ...good, clientAddresses: ['10.77.0.2/32; rm -rf /'] },
    { ...good, serverPublicKey: '<EXIT_PUBLIC_KEY>' },
    { ...good, endpoint: '<EXIT_PUBLIC_HOST>:51821' },
    { ...good, allowedIps: [] },
    { ...good, allowedIps: ['10.77.0.1/32', '10.77.0.9/32'] },
    { ...good, allowedIps: ['0.0.0.0/0'] },
    'not an object',
  ];
  for (const v of variants) {
    const s = await start({}, { register: async () => v });
    try {
      const r = await s.enroll(newKey());
      assert.equal(r.status, 503, JSON.stringify(v));
    } finally { await s.close(); }
  }
  const s = await start({ ZPROV_ENDPOINT: 'exit.example.test:51821' }, { register: async () => good });
  try {
    assert.equal((await s.enroll(newKey())).json.endpoint, 'exit.example.test:51821');
  } finally { await s.close(); }
});

test('keepalive stays inside the range the app accepts; anything else becomes the default', async () => {
  assert.equal(KEEPALIVE_MIN, 10);
  assert.equal(KEEPALIVE_MAX, 120);
  assert.equal(KEEPALIVE_DEFAULT, 25);
  const good = await fakeAddPeer()(newKey());
  const cases = [[10, 10], [120, 120], [60, 60], [9, 25], [5, 25], [0, 25], [121, 25], [600, 25], [-1, 25], [25.5, 25], ['25', 25], [undefined, 25]];
  for (const [given, want] of cases) {
    const s = await start({}, { register: async () => ({ ...good, persistentKeepalive: given }) });
    try {
      const r = await s.enroll(newKey());
      assert.equal(r.status, 200);
      assert.equal(r.json.keepalive, want, String(given));
    } finally { await s.close(); }
  }
});

test('difficulty can never be configured or asked above what the app accepts (22)', async () => {
  assert.equal(MAX_DIFFICULTY, 22);
  assert.ok(DEFAULT_DIFFICULTY >= MIN_DIFFICULTY && DEFAULT_DIFFICULTY <= MAX_DIFFICULTY);
  const env = { ...baseEnv };
  delete env.ZPROV_DIFFICULTY;
  assert.equal(loadConfig(env).difficulty, DEFAULT_DIFFICULTY);
  assert.equal(loadConfig({ ...baseEnv, ZPROV_DIFFICULTY: '22' }).difficulty, 22);
  for (const bad of ['23', '24', '32', '33', '7', '-1', '20.5']) {
    assert.throws(() => loadConfig({ ...baseEnv, ZPROV_DIFFICULTY: bad }), /ZPROV_DIFFICULTY/, bad);
  }
  const s = await start({ ZPROV_DIFFICULTY: '22' });
  try {
    const c = await s.call('GET', '/v1/wg/challenge');
    assert.equal(c.json.difficulty, 22);
    assert.ok(c.json.challenge.length <= 128, 'the app reads at most 128 characters');
  } finally { await s.close(); }
});

test('networks: an IPv4 /24 and an IPv6 /48', () => {
  assert.equal(normaliseNetwork('198.51.100.7'), '198.51.100.0/24');
  assert.equal(normaliseNetwork('::ffff:198.51.100.7'), '198.51.100.0/24');
  assert.equal(normaliseNetwork('2001:db8:1:2::1'), '2001:0db8:0001::/48');
  assert.equal(normaliseNetwork('2001:db8:1:ffff:1:2:3:4'), '2001:0db8:0001::/48');
  assert.notEqual(normaliseNetwork('2001:db8:1::1'), normaliseNetwork('2001:db8:2::1'));
});

test('per-network registration limit: an IPv4 /24 shares one allowance', async () => {
  const s = await start({
    ZPROV_TRUST_FORWARDED: '1', ZPROV_NETWORK_REGISTER_BURST: '2', ZPROV_NETWORK_REGISTER_PER_HOUR: '60',
    ZPROV_SOURCE_REGISTER_BURST: '50', ZPROV_GLOBAL_REGISTER_BURST: '50',
  });
  try {
    const from = (ip) => ({ 'x-forwarded-for': ip });
    assert.equal((await s.enroll(newKey(), from('198.51.100.1'))).status, 200);
    assert.equal((await s.enroll(newKey(), from('198.51.100.2'))).status, 200);
    const r = await s.enroll(newKey(), from('198.51.100.3'));
    assert.equal(r.status, 429);
    assert.equal(r.json.error, 'rate_limited');
    assert.ok(Number(r.headers['retry-after']) >= 1);
    assert.equal(s.app.counters.limited_network, 1);
    assert.equal((await s.enroll(newKey(), from('198.51.101.1'))).status, 200, 'another /24 is unaffected');
    s.clock.t += 61; // 60 per hour = one per minute
    assert.equal((await s.enroll(newKey(), from('198.51.100.4'))).status, 200);
    assert.equal(s.register.calls.length, 4, 'a limited request reaches nothing behind the limit');
  } finally { await s.close(); }
});

test('per-network registration limit: many IPv6 /64s in one /48 share one allowance', async () => {
  const s = await start({
    ZPROV_TRUST_FORWARDED: '1', ZPROV_NETWORK_REGISTER_BURST: '3',
    ZPROV_SOURCE_REGISTER_BURST: '50', ZPROV_GLOBAL_REGISTER_BURST: '50',
  });
  try {
    const from = (ip) => ({ 'x-forwarded-for': ip });
    for (const p of ['1', '2', '3']) {
      assert.equal((await s.enroll(newKey(), from('2001:db8:1:' + p + '::1'))).status, 200, p);
    }
    const r = await s.enroll(newKey(), from('2001:db8:1:4::1'));
    assert.equal(r.status, 429);
    assert.equal(s.app.counters.limited_network, 1);
    assert.equal((await s.enroll(newKey(), from('2001:db8:2::1'))).status, 200, 'another /48 is unaffected');
  } finally { await s.close(); }
});

test('a rate-limited network does not burn the token', async () => {
  const s = await start({ ZPROV_TRUST_FORWARDED: '1', ZPROV_NETWORK_REGISTER_BURST: '1', ZPROV_SOURCE_REGISTER_BURST: '50', ZPROV_GLOBAL_REGISTER_BURST: '50' });
  try {
    const h = { 'x-forwarded-for': '198.51.100.1' };
    assert.equal((await s.enroll(newKey(), h)).status, 200);
    const key = newKey();
    const c = await s.call('GET', '/v1/wg/challenge', undefined, h);
    const token = c.json.challenge + ':' + solvePow(c.json.challenge, key, c.json.difficulty);
    assert.equal((await s.call('POST', '/v1/wg/register', { pubkey: key, token }, h)).status, 429);
    s.clock.t += 61; // one more allowed per minute, well inside the challenge's lifetime
    assert.equal((await s.call('POST', '/v1/wg/register', { pubkey: key, token }, h)).status, 200);
  } finally { await s.close(); }
});

test('a full address pool is reported as a code and a counter, and may be retried', async () => {
  let full = true;
  const inner = fakeAddPeer();
  const s = await start({}, { register: async (k) => (full ? { error: 'pool_full' } : inner(k)) });
  try {
    const key = newKey();
    const r = await s.enroll(key);
    assert.equal(r.status, 503);
    assert.equal(r.json.error, 'unavailable');
    assert.ok(Number(r.headers['retry-after']) >= 60);
    assert.equal(s.app.counters.pool_full, 1);
    assert.ok(s.logs.some((l) => l.event === 'zprov_error' && l.code === 'pool_full'));
    assert.ok(!JSON.stringify(s.logs).includes(key));
    full = false;
    assert.equal((await s.enroll(key)).status, 200, 'the key is not locked out by the failure');
  } finally { await s.close(); }
});

test('difficulty rises in steps with pool fill and never passes what the app accepts', () => {
  assert.deepEqual(FILL_STEPS, [0.5, 0.7, 0.85]);
  // base 20: unchanged up to half full, then 21, 22, 22
  assert.deepEqual([0, 0.49].map((f) => difficultyFor(20, f)), [20, 20]);
  assert.equal(difficultyFor(20, 0.5), 21);
  assert.equal(difficultyFor(20, 0.7), 22);
  assert.equal(difficultyFor(20, 0.85), 22);
  assert.equal(difficultyFor(20, 1), 22);
  assert.equal(difficultyFor(22, 1), 22);
  for (const base of [8, 12, 20, 22]) {
    let last = 0;
    for (let f = 0; f <= 1.0001; f += 0.01) {
      const d = difficultyFor(base, f);
      assert.ok(d >= base && d <= MAX_DIFFICULTY && d >= last, base + ' ' + f);
      last = d;
    }
    assert.equal(difficultyFor(base, 1), MAX_DIFFICULTY);
  }
});

test('the challenge asks for more work as the pool fills, and a cheaper old challenge stops counting', async () => {
  let used = 0;
  const status = async () => ({ poolUsed: used, poolCapacity: 100 });
  const s = await start({ ZPROV_DIFFICULTY: '8' }, { status });
  try {
    const ask = async () => (await s.call('GET', '/v1/wg/challenge')).json;
    assert.equal((await ask()).difficulty, 8, 'before the pool is asked, the base applies');
    await s.app.refreshPool();
    assert.equal((await ask()).difficulty, 8);
    const cheap = await ask();
    used = 49; await s.app.refreshPool();
    assert.equal((await ask()).difficulty, 8);
    used = 50; await s.app.refreshPool();
    assert.equal((await ask()).difficulty, 13);
    used = 70; await s.app.refreshPool();
    assert.equal((await ask()).difficulty, 18);
    used = 85; await s.app.refreshPool();
    assert.equal((await ask()).difficulty, 22);
    used = 100; await s.app.refreshPool();
    const full = await ask();
    assert.equal(full.difficulty, 22);
    assert.ok(full.difficulty <= MAX_DIFFICULTY);
    assert.ok(full.challenge.startsWith('v1.22.'));
    // work done for the old, cheaper challenge is refused once the price has risen
    const key = newKey();
    const r = await s.call('POST', '/v1/wg/register', { pubkey: key, token: cheap.challenge + ':' + solvePow(cheap.challenge, key, cheap.difficulty) });
    assert.equal(r.status, 403);
    used = 0; await s.app.refreshPool();
    assert.equal((await ask()).difficulty, 8, 'it falls again when addresses are freed');
  } finally { await s.close(); }
});

test('a silent or broken helper status leaves the last known value; garbage is ignored', async () => {
  let answer = { poolUsed: 90, poolCapacity: 100 };
  const status = async () => { if (answer instanceof Error) throw answer; return answer; };
  const s = await start({ ZPROV_DIFFICULTY: '8' }, { status });
  try {
    await s.app.refreshPool();
    assert.equal(s.app.currentDifficulty(), 22);
    answer = new Error('down');
    await s.app.refreshPool();
    assert.equal(s.app.currentDifficulty(), 22);
    for (const bad of [{}, { poolUsed: -1, poolCapacity: 10 }, { poolUsed: 1, poolCapacity: 0 }, { poolUsed: '5', poolCapacity: 10 }, null]) {
      answer = bad;
      await s.app.refreshPool();
      assert.equal(s.app.currentDifficulty(), 22, JSON.stringify(bad));
    }
    answer = { poolUsed: 5000, poolCapacity: 10 }; // over full is clamped, never above the cap
    await s.app.refreshPool();
    assert.equal(s.app.currentDifficulty(), 22);
  } finally { await s.close(); }
});

test('a registration refreshes the pool figure (throttled), and the stats carry percentages only', async () => {
  let calls = 0;
  const status = async () => { calls += 1; return { poolUsed: 60, poolCapacity: 100 }; };
  const s = await start({ ZPROV_DIFFICULTY: '8', ZPROV_TRUST_FORWARDED: '1' }, { status });
  try {
    assert.equal((await s.enroll(newKey(), { 'x-forwarded-for': '198.51.100.1' })).status, 200);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(calls, 1);
    assert.equal(s.app.currentDifficulty(), 13);
    s.clock.t += 1;
    assert.equal((await s.enroll(newKey(), { 'x-forwarded-for': '198.51.101.1' })).status, 200);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(calls, 1, 'not asked again inside five seconds');
    s.app.stats();
    const st = s.logs.find((l) => l.event === 'zprov_stats');
    assert.equal(st.poolFillPct, 60);
    assert.equal(st.difficulty, 13);
    assert.ok(!/198\.51\./.test(JSON.stringify(s.logs)));
  } finally { await s.close(); }
});

test('busy networks cannot use up the global allowance: part of it stays for everyone else', async () => {
  const s = await start({
    ZPROV_TRUST_FORWARDED: '1', ZPROV_GLOBAL_REGISTER_BURST: '10', ZPROV_GLOBAL_REGISTER_PER_MIN: '1',
    ZPROV_GLOBAL_RESERVE_PCT: '50', ZPROV_NETWORK_LIGHT_USES: '2', ZPROV_NETWORK_REGISTER_BURST: '50',
    ZPROV_SOURCE_REGISTER_BURST: '50',
  });
  try {
    const from = (ip) => ({ 'x-forwarded-for': ip });
    let busyOk = 0;
    let last;
    for (let i = 1; i <= 30; i++) {
      last = await s.enroll(newKey(), from('198.51.100.' + i)); // one busy /24, many sources
      if (last.status === 200) busyOk += 1;
    }
    assert.equal(busyOk, 5, 'the busy network is held to its first few plus what is above the reserve');
    assert.equal(last.status, 429);
    assert.ok(s.app.counters.limited_reserve > 0);
    // five registrations remain for other networks
    for (let i = 1; i <= 5; i++) {
      assert.equal((await s.enroll(newKey(), from('203.0.' + (100 + i) + '.1'))).status, 200, 'other network ' + i);
    }
    const sixth = await s.enroll(newKey(), from('192.0.2.1'));
    assert.equal(sixth.status, 429, 'the global allowance itself still applies');
  } finally { await s.close(); }
});

test('in-flight registrations are capped', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const inner = fakeAddPeer();
  const s = await start({ ZPROV_MAX_INFLIGHT: '1', ZPROV_GLOBAL_REGISTER_BURST: '10', ZPROV_SOURCE_REGISTER_BURST: '10' }, { register: async (k) => { await gate; return inner(k); } });
  try {
    const first = s.enroll(newKey());
    await new Promise((r) => setTimeout(r, 100));
    const second = await s.enroll(newKey());
    assert.equal(second.status, 503);
    assert.equal(second.json.error, 'busy');
    release();
    assert.equal((await first).status, 200);
  } finally { release(); await s.close(); }
});

test('privacy: logs and counters carry no IP, key, token or challenge', async () => {
  const s = await start({ ZPROV_TRUST_FORWARDED: '1' });
  try {
    const key = newKey();
    const hdr = { 'x-forwarded-for': '198.51.100.77' };
    const c = (await s.call('GET', '/v1/wg/challenge', undefined, hdr)).json;
    const token = c.challenge + ':' + solvePow(c.challenge, key, c.difficulty);
    await s.call('POST', '/v1/wg/register', { pubkey: key, token }, hdr);
    await s.call('POST', '/v1/wg/register', { pubkey: key, token }, hdr); // replay
    await s.call('POST', '/v1/wg/register', { pubkey: 'bad', token }, hdr);
    s.app.stats();
    const blob = JSON.stringify(s.logs) + JSON.stringify(s.app.counters);
    for (const secret of [key, token, c.challenge, c.challenge.split('.')[3], '198.51.100.77', '127.0.0.1', SERVER_KEY]) {
      assert.ok(!blob.includes(secret), 'leaked: ' + secret.slice(0, 8));
    }
    assert.ok(s.logs.some((l) => l.event === 'zprov_stats' && l.register_ok === 1 && l.bad_token === 1));
  } finally { await s.close(); }
});

test('a helper error is logged as a code only, never its message', async () => {
  const key = newKey();
  const register = async () => { const e = new Error('stderr said ' + key); e.code = 'helper_timeout'; throw e; };
  const s = await start({}, { register });
  try {
    await s.enroll(key);
    assert.deepEqual(s.logs, [{ event: 'zprov_error', code: 'helper_timeout' }]);
  } finally { await s.close(); }
});

test('memory is bounded: sweep forgets expired challenges, cooldowns and idle buckets', async () => {
  const s = await start({ ZPROV_KEY_COOLDOWN_S: '30' });
  try {
    await s.enroll(newKey());
    const st = s.app._state;
    assert.equal(st.used.size, 1);
    assert.equal(st.lastKey.size, 1);
    s.clock.t += 400;
    s.app.sweep();
    assert.equal(st.used.size, 0);
    assert.equal(st.lastKey.size, 0);
    assert.equal(st.sReq.map.size, 0);
    assert.equal(st.nReg.map.size, 0);
  } finally { await s.close(); }
});

test('the server has timeouts, a connection cap and answers garbage with 400', async () => {
  const s = await start({ ZPROV_MAX_CONNECTIONS: '17' });
  try {
    assert.equal(s.srv.headersTimeout, 5000);
    assert.equal(s.srv.requestTimeout, 10000);
    assert.equal(s.srv.maxConnections, 17);
    const port = s.srv.address().port;
    const reply = await new Promise((resolve) => {
      const c = net.connect(port, '127.0.0.1', () => c.write('\x16\x03\x01 not http at all\r\n\r\n'));
      let out = '';
      c.on('data', (d) => { out += d; });
      c.on('close', () => resolve(out));
    });
    assert.match(reply, /^HTTP\/1\.1 400/);
    assert.equal(s.app.counters.client_error, 1);
  } finally { await s.close(); }
});

// ---- the unix-socket client of the root helper --------------------------------------------

function helperServer(handler) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zprov-'));
  const sock = path.join(dir, 'h.sock');
  // allowHalfOpen: the real helper answers after it has read the key, so the
  // peer must not be closed for us when the client half-closes.
  const conns = new Set();
  const srv = net.createServer({ allowHalfOpen: true }, (c) => {
    conns.add(c);
    c.on('close', () => conns.delete(c));
    handler(c);
  });
  return new Promise((resolve) => srv.listen(sock, () => resolve({
    sock,
    close: () => new Promise((r) => {
      for (const c of conns) c.destroy();
      srv.close(() => { fs.rmSync(dir, { recursive: true, force: true }); r(); });
    }),
  })));
}

test('socketRegistrar sends the key on one line and parses the JSON answer', async () => {
  let seen = '';
  const h = await helperServer((c) => {
    c.setEncoding('utf8');
    c.on('data', (d) => { seen += d; });
    c.on('end', () => c.end('{"clientAddresses": ["10.77.0.9/32"]}\n'));
  });
  try {
    const key = newKey();
    const out = await socketRegistrar({ socketPath: h.sock, timeoutMs: 2000 })(key);
    assert.equal(seen, key + '\n');
    assert.deepEqual(out, { clientAddresses: ['10.77.0.9/32'] });
  } finally { await h.close(); }
});

test('socketRegistrar fails closed: missing socket, junk, oversize, silence', async () => {
  const code = async (p) => { try { await p; return 'resolved'; } catch (e) { return e.code; } };
  assert.equal(await code(socketRegistrar({ socketPath: '/nonexistent/zprov.sock', timeoutMs: 500 })(newKey())), 'helper_enoent');
  let h = await helperServer((c) => { c.on('data', () => {}); c.on('end', () => c.end('not json')); });
  assert.equal(await code(socketRegistrar({ socketPath: h.sock, timeoutMs: 500 })(newKey())), 'helper_bad_output');
  await h.close();
  h = await helperServer((c) => { c.on('data', () => {}); c.on('end', () => c.end('x'.repeat(10000))); });
  assert.equal(await code(socketRegistrar({ socketPath: h.sock, timeoutMs: 500 })(newKey())), 'helper_output_too_large');
  await h.close();
  h = await helperServer((c) => { c.on('data', () => {}); c.on('error', () => {}); });
  assert.equal(await code(socketRegistrar({ socketPath: h.sock, timeoutMs: 200 })(newKey())), 'helper_timeout');
  await h.close();
});
