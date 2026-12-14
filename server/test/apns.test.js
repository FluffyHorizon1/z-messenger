'use strict';

// APNs sender tests. A fake APNs server — Node's own http2, cleartext, on a
// loopback port — stands in for Apple, so these run with no network and no
// real key: each test mints a throwaway P-256 key. Covered: the provider
// JWT's shape and signature, the request headers, a payload with no content
// in it, the 410 / BadDeviceToken retirement, the JWT cache and refresh, the
// environment choice per registration, the router between FCM and APNs, and
// APNs staying off — cleanly — when it is not configured.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const http2 = require('http2');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  ApnsSender,
  PushRouter,
  WAKE_PAYLOAD,
  envForPlatform,
  JWT_LIFETIME_MS,
} = require('../apns.js');
const { pushFromEnv } = require('../server.js');

const TOKEN = 'a'.repeat(64);

function p256() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { pem: privateKey.export({ format: 'pem', type: 'pkcs8' }), publicKey };
}

/** A fake APNs: answers each request with respond(headers, body). */
function fakeApns(respond) {
  const seen = [];
  const server = http2.createServer();
  server.on('stream', (stream, headers) => {
    const chunks = [];
    stream.on('data', (c) => chunks.push(c));
    stream.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ headers, body });
      const [status, json] = respond(headers, body);
      stream.respond({ ':status': status, 'content-type': 'application/json' });
      stream.end(json ? JSON.stringify(json) : '');
    });
  });
  return new Promise((res) =>
    server.listen(0, '127.0.0.1', () => {
      const origin = 'http://127.0.0.1:' + server.address().port;
      res({ server, origin, seen });
    })
  );
}

function sender(key, origin, extra = {}) {
  return new ApnsSender(
    { keyPem: key.pem, keyId: 'KEYID12345', teamId: 'TEAMID1234', topic: 'com.zmessenger.www', ...extra },
    { origins: { production: origin, sandbox: origin + '/sandbox-unused' } }
  );
}

test('the wake is a well-formed APNs request with an ES256 provider token and no content', async () => {
  const key = p256();
  const { server, origin, seen } = await fakeApns(() => [200]);
  const s = sender(key, origin);
  try {
    const r = await s.sendWake(TOKEN, 'apns-production', 1_800_000_000_000);
    assert.deepStrictEqual(r, { ok: true, status: 200, retiredToken: false });
    assert.strictEqual(seen.length, 1);
    const { headers, body } = seen[0];
    assert.strictEqual(headers[':method'], 'POST');
    assert.strictEqual(headers[':path'], '/3/device/' + TOKEN);
    assert.strictEqual(headers['apns-topic'], 'com.zmessenger.www');
    assert.strictEqual(headers['apns-push-type'], 'alert');
    assert.strictEqual(headers['apns-priority'], '10');
    assert.strictEqual(headers['apns-collapse-id'], 'z-wake');
    assert.strictEqual(headers['apns-expiration'], String(1_800_000_000 + 24 * 3600));

    // JWT: header {alg ES256, kid}, claims {iss team, iat}, a raw r||s signature.
    const auth = headers.authorization;
    assert.match(auth, /^bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    const [h, c, sig] = auth.slice(7).split('.');
    assert.deepStrictEqual(JSON.parse(Buffer.from(h, 'base64url')), { alg: 'ES256', kid: 'KEYID12345' });
    assert.deepStrictEqual(JSON.parse(Buffer.from(c, 'base64url')), { iss: 'TEAMID1234', iat: 1_800_000_000 });
    const raw = Buffer.from(sig, 'base64url');
    assert.strictEqual(raw.length, 64);
    assert.ok(
      crypto.verify('sha256', Buffer.from(h + '.' + c), { key: key.publicKey, dsaEncoding: 'ieee-p1363' }, raw),
      'JWT signature verifies under the key'
    );

    // The payload is the one fixed wake: generic text, nothing per message.
    const payload = JSON.parse(body);
    assert.deepStrictEqual(payload, JSON.parse(JSON.stringify(WAKE_PAYLOAD)));
    assert.deepStrictEqual(Object.keys(payload), ['aps']);
    assert.deepStrictEqual(Object.keys(payload.aps).sort(), ['alert', 'content-available', 'sound']);
    assert.ok(!body.includes(TOKEN), 'the body does not even carry the token');
  } finally {
    s.close();
    server.close();
  }
});

test('every wake body is byte-identical, whoever it is for', async () => {
  const key = p256();
  const { server, origin, seen } = await fakeApns(() => [200]);
  const s = sender(key, origin);
  try {
    await s.sendWake('b'.repeat(64), 'apns');
    await s.sendWake('c'.repeat(64), 'apns');
    assert.strictEqual(seen.length, 2);
    assert.strictEqual(seen[0].body, seen[1].body);
  } finally {
    s.close();
    server.close();
  }
});

test('410 Unregistered and 400 BadDeviceToken retire the token; other failures do not', async () => {
  const key = p256();
  const answers = [
    [410, { reason: 'Unregistered' }],
    [400, { reason: 'BadDeviceToken' }],
    [400, { reason: 'DeviceTokenNotForTopic' }],
    [400, { reason: 'BadCollapseId' }],
    [429, { reason: 'TooManyRequests' }],
    [500, { reason: 'InternalServerError' }],
  ];
  let i = 0;
  const { server, origin } = await fakeApns(() => answers[i++]);
  const s = sender(key, origin);
  try {
    const got = [];
    for (let n = 0; n < answers.length; n++) got.push(await s.sendWake(TOKEN, 'apns'));
    assert.deepStrictEqual(
      got.map((r) => [r.status, r.retiredToken]),
      [
        [410, true],
        [400, true],
        [400, true],
        [400, false],
        [429, false],
        [500, false],
      ]
    );
    // Not even hex: refused before any request, and retired.
    const bad = await s.sendWake('not-a-token', 'apns');
    assert.strictEqual(bad.retiredToken, true);
    assert.strictEqual(i, answers.length, 'no request for a malformed token');
  } finally {
    s.close();
    server.close();
  }
});

test('the provider token is cached, re-minted before an hour, and dropped on ExpiredProviderToken', async () => {
  const key = p256();
  let next = [200];
  const { server, origin, seen } = await fakeApns(() => next);
  const s = sender(key, origin);
  const t0 = 1_800_000_000_000;
  const jwtOf = (n) => seen[n].headers.authorization;
  try {
    await s.sendWake(TOKEN, 'apns', t0);
    await s.sendWake(TOKEN, 'apns', t0 + 10 * 60 * 1000);
    assert.strictEqual(jwtOf(0), jwtOf(1), 'reused within its lifetime');
    assert.ok(JWT_LIFETIME_MS < 60 * 60 * 1000 && JWT_LIFETIME_MS > 20 * 60 * 1000);
    await s.sendWake(TOKEN, 'apns', t0 + JWT_LIFETIME_MS);
    assert.notStrictEqual(jwtOf(1), jwtOf(2), 're-minted at its lifetime');
    next = [403, { reason: 'ExpiredProviderToken' }];
    const r = await s.sendWake(TOKEN, 'apns', t0 + JWT_LIFETIME_MS + 1000);
    assert.strictEqual(r.retiredToken, false, 'a provider-token fault is not the device token');
    next = [200];
    await s.sendWake(TOKEN, 'apns', t0 + JWT_LIFETIME_MS + 61_000);
    assert.notStrictEqual(jwtOf(3), jwtOf(4), 'minted afresh after Apple refused it');
  } finally {
    s.close();
    server.close();
  }
});

test('each registration reaches the environment it names', async () => {
  assert.strictEqual(envForPlatform('apns-sandbox', 'production'), 'sandbox');
  assert.strictEqual(envForPlatform('apns-production', 'sandbox'), 'production');
  assert.strictEqual(envForPlatform('apns', 'sandbox'), 'sandbox');
  assert.strictEqual(envForPlatform('ios', 'production'), 'production');
  const key = p256();
  const prod = await fakeApns(() => [200]);
  const sand = await fakeApns(() => [200]);
  const s = new ApnsSender(
    { keyPem: key.pem, keyId: 'K', teamId: 'T' },
    { origins: { production: prod.origin, sandbox: sand.origin } }
  );
  try {
    await s.sendWake(TOKEN, 'apns-sandbox');
    await s.sendWake(TOKEN, 'apns-production');
    await s.sendWake(TOKEN, 'apns'); // the default: production
    assert.strictEqual(sand.seen.length, 1);
    assert.strictEqual(prod.seen.length, 2);
  } finally {
    s.close();
    prod.server.close();
    sand.server.close();
  }
});

test('the router sends APNs registrations to Apple and the rest to FCM', async () => {
  const calls = [];
  const fcm = { sendWake: async (t) => (calls.push(['fcm', t]), { ok: true, status: 200, retiredToken: false }) };
  const apns = { sendWake: async (t, p) => (calls.push(['apns', t, p]), { ok: true, status: 200, retiredToken: false }) };
  const both = new PushRouter({ fcm, apns });
  await both.sendWake('F1', 'android');
  await both.sendWake('A1', 'apns-sandbox');
  await both.sendWake('F2', 'unknown');
  assert.deepStrictEqual(calls, [
    ['fcm', 'F1'],
    ['apns', 'A1', 'apns-sandbox'],
    ['fcm', 'F2'],
  ]);
  // A provider that is off skips its tokens — and keeps them: nothing said they are dead.
  const fcmOnly = new PushRouter({ fcm });
  const r = await fcmOnly.sendWake('A2', 'apns');
  assert.deepStrictEqual([r.ok, r.retiredToken], [false, false]);
  const apnsOnly = new PushRouter({ apns });
  const r2 = await apnsOnly.sendWake('F3', 'android');
  assert.deepStrictEqual([r2.ok, r2.retiredToken], [false, false]);
});

test('APNs is off, without a throw, when it is not configured or misconfigured', () => {
  assert.deepStrictEqual(ApnsSender.fromEnv({}), { sender: null, reason: 'unset' });
  const key = p256();
  const full = { APNS_KEY_P8: key.pem, APNS_KEY_ID: 'KEYID12345', APNS_TEAM_ID: 'TEAMID1234' };
  for (const [env, why] of [
    [{ ...full, APNS_KEY_ID: '' }, /APNS_KEY_ID/],
    [{ ...full, APNS_TEAM_ID: '' }, /APNS_TEAM_ID/],
    [{ APNS_KEY_ID: 'K', APNS_TEAM_ID: 'T' }, /APNS_KEY_P8/],
    [{ ...full, APNS_KEY_P8: 'not a key' }, /PEM/],
    [{ ...full, APNS_KEY_P8: '', APNS_KEY_PATH: '/nonexistent/AuthKey.p8' }, /APNS_KEY_PATH/],
    [{ ...full, APNS_ENV: 'staging' }, /APNS_ENV/],
  ]) {
    const { sender: s, reason } = ApnsSender.fromEnv(env);
    assert.strictEqual(s, null);
    assert.match(reason, why);
    assert.ok(!reason.includes('KEYID12345') && !reason.includes('BEGIN'), 'no value in the reason');
  }
  // An RSA key is not an APNs key.
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'pem', type: 'pkcs8' });
  assert.match(ApnsSender.fromEnv({ ...full, APNS_KEY_P8: rsa }).reason, /P-256/);

  // Configured: from the contents, from a file, and with literal \n escapes.
  const a = ApnsSender.fromEnv(full).sender;
  assert.ok(a);
  assert.strictEqual(a.topic, 'com.zmessenger.www');
  assert.strictEqual(a.env, 'production');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'z-apns-'));
  try {
    const file = path.join(dir, 'AuthKey_TEST.p8');
    fs.writeFileSync(file, key.pem);
    const b = ApnsSender.fromEnv({ APNS_KEY_PATH: file, APNS_KEY_ID: 'K', APNS_TEAM_ID: 'T', APNS_ENV: 'sandbox' }).sender;
    assert.ok(b);
    assert.strictEqual(b.env, 'sandbox');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const c = ApnsSender.fromEnv({ ...full, APNS_KEY_P8: key.pem.replace(/\n/g, '\\n') }).sender;
  assert.ok(c, 'a single-line key with \\n escapes is accepted');

  // The relay's own wiring: nothing configured is push off (null), as before.
  assert.strictEqual(pushFromEnv({}), null);
  const router = pushFromEnv(full);
  assert.ok(router instanceof PushRouter);
  assert.ok(router.apns && !router.fcm);
});
