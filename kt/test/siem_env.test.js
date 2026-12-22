'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');

const { launchSiemEntrypoint } = require('../tools/mirror.js');

const SECRET_NAMES = ['SIEM_CLIENT_KEY_B64', 'SIEM_CLIENT_CERT_B64', 'SIEM_CA_CERT_B64'];

function saveEnv(names) {
  const saved = {};
  for (const name of names) saved[name] = process.env[name];
  return saved;
}

function restoreEnv(saved) {
  for (const name of Object.keys(saved)) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
}

test('SIEM client material is removed from process.env around the entrypoint spawn', () => {
  const saved = saveEnv([...SECRET_NAMES, 'SCS_SIEM_WRAPPED', 'SCS_SIEM_REEXECED', 'KT_TEST_MARKER']);
  try {
    process.env.SIEM_CLIENT_KEY_B64 = 'key-material';
    process.env.SIEM_CLIENT_CERT_B64 = 'cert-material';
    process.env.SIEM_CA_CERT_B64 = 'ca-material';
    process.env.KT_TEST_MARKER = 'keep-me';
    delete process.env.SCS_SIEM_WRAPPED;
    delete process.env.SCS_SIEM_REEXECED;

    let seen;
    const had = launchSiemEntrypoint({
      spawnSync(cmd, args, opts) {
        seen = { cmd, args, env: opts.env };
        for (const name of SECRET_NAMES) {
          assert.equal(Object.prototype.hasOwnProperty.call(process.env, name), false);
        }
        return { status: 0 };
      },
    });

    assert.equal(had, true);
    assert.equal(seen.cmd, '/usr/local/bin/siem-entrypoint.sh');
    assert.deepEqual(seen.args, ['z-kt', 'true']);
    assert.notEqual(seen.env, process.env);
    assert.equal(seen.env.SIEM_CLIENT_KEY_B64, 'key-material');
    assert.equal(seen.env.SIEM_CLIENT_CERT_B64, 'cert-material');
    assert.equal(seen.env.SIEM_CA_CERT_B64, 'ca-material');
    assert.equal(seen.env.KT_TEST_MARKER, 'keep-me');
    assert.equal(process.env.KT_TEST_MARKER, 'keep-me');
    for (const name of SECRET_NAMES) {
      assert.equal(Object.prototype.hasOwnProperty.call(process.env, name), false);
    }

    process.env.SIEM_CLIENT_KEY_B64 = 'key-material';
    process.env.SIEM_CLIENT_CERT_B64 = 'cert-material';
    process.env.SIEM_CA_CERT_B64 = 'ca-material';
    assert.throws(() => launchSiemEntrypoint({
      spawnSync() {
        throw new Error('spawn failed');
      },
    }), /spawn failed/);
    for (const name of SECRET_NAMES) {
      assert.equal(Object.prototype.hasOwnProperty.call(process.env, name), false);
    }

    process.env.SIEM_CLIENT_KEY_B64 = 'key-material';
    process.env.SIEM_CLIENT_CERT_B64 = 'cert-material';
    process.env.SIEM_CA_CERT_B64 = 'ca-material';
    process.env.SCS_SIEM_WRAPPED = '1';
    let calls = 0;
    launchSiemEntrypoint({
      spawnSync() {
        calls += 1;
      },
    });
    assert.equal(calls, 0);
    for (const name of SECRET_NAMES) {
      assert.equal(Object.prototype.hasOwnProperty.call(process.env, name), false);
    }
  } finally {
    restoreEnv(saved);
  }
});
