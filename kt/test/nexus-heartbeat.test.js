'use strict';
// Tests for nexus-heartbeat.js: status mapping, instance names, and one
// heartbeat sent to a local stand-in for Nexus. No network beyond loopback.
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { judge, cleanInstance, buildHeartbeat, sendHeartbeat } = require('../nexus-heartbeat.js');

test('judge maps relay, log and witness health', () => {
  assert.strictEqual(judge(200, '{"ok":true,"coordinator":"redis"}').status, 'ok');
  assert.strictEqual(judge(200, '{"ok":false}').status, 'degraded');
  assert.strictEqual(judge(200, '{"state":"serving","size":3}').status, 'ok');
  assert.strictEqual(judge(503, '{"state":"replaying"}').status, 'degraded');
  assert.strictEqual(judge(200, '{"ok":true,"stale":false,"diverged":false}').status, 'ok');
  assert.strictEqual(judge(200, '{"ok":false,"stale":false,"diverged":true}').status, 'degraded');
  assert.strictEqual(judge(200, '{"ok":false,"stale":true,"diverged":false}').status, 'degraded');
  assert.strictEqual(judge(null, '').status, 'degraded');
});

test('cleanInstance follows the Nexus instance rules', () => {
  assert.strictEqual(cleanInstance('z-relay-ha'), 'z-relay-ha');
  assert.strictEqual(cleanInstance('Z KT/Witness'), 'z-kt-witness');
  assert.strictEqual(cleanInstance('--x'), '');
  assert.strictEqual(cleanInstance(''), '');
  assert.strictEqual(cleanInstance('a'.repeat(80)).length, 63);
});

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

test('builds a heartbeat from local health and posts it with the token', async () => {
  const health = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ state: 'serving', size: 3 }));
  });
  const hp = await listen(health);
  let seen = null;
  const nexus = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seen = { url: req.url, auth: req.headers.authorization, type: req.headers['content-type'], body };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"accepted":true}');
    });
  });
  const np = await listen(nexus);
  try {
    const env = {
      NEXUS_INSTANCE: 'z-handles',
      NEXUS_HEALTH_URL: 'http://127.0.0.1:' + hp + '/health',
      NEXUS_URL: 'http://127.0.0.1:' + np,
      NEXUS_INGEST_TOKEN: 'test-token-not-a-secret',
      RENDER_GIT_COMMIT: 'bc23d5a027e54043fd7f90caa2227dfd4a62236f',
    };
    const body = await buildHeartbeat(env);
    assert.deepStrictEqual(body, { instance: 'z-handles', version: 'bc23d5a027e5', status: 'ok', detail: 'z-handles: log serving' });
    const code = await sendHeartbeat(env, body);
    assert.strictEqual(code, 200);
    assert.strictEqual(seen.url, '/api/v1/products/z-messenger/heartbeat');
    assert.strictEqual(seen.auth, 'Bearer test-token-not-a-secret');
    assert.strictEqual(seen.type, 'application/json');
    assert.deepStrictEqual(JSON.parse(seen.body), body);
  } finally {
    health.close();
    nexus.close();
  }
});

test('stays off when the token is not set', async () => {
  const { spawnSync } = require('node:child_process');
  const env = { ...process.env };
  delete env.NEXUS_INGEST_TOKEN;
  const r = spawnSync(process.execPath, [require.resolve('../nexus-heartbeat.js')], { env, encoding: 'utf8', timeout: 5000 });
  assert.strictEqual(r.status, 0);
  assert.match(r.stderr, /heartbeat off/);
});
