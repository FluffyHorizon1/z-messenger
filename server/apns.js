'use strict';
/**
 * APNs "wake" sender for the Z relay — the iOS counterpart of push.js (FCM).
 *
 * When a message is queued for an offline iOS device, the relay asks Apple's
 * Push Notification service to show ONE fixed, generic alert ("New message" /
 * "Open Z to read your messages.") and to give the app a moment of background
 * time (content-available) to reconnect and drain its end-to-end-encrypted
 * queue. The push carries no message text, no sender, no message id and no
 * conversation: every wake for every user is byte-for-byte the same payload.
 * Apple sees only that a device token was pinged and when — the same residual
 * the Android path leaves with Google.
 *
 * Why an alert rather than a silent push: Android's data-only wake runs a
 * background handler that raises a generic local notification. iOS gives an
 * app no such guarantee — silent pushes are throttled and never delivered to
 * an app the user has swiped away — so the same generic text is carried in
 * the alert itself. A fixed apns-collapse-id makes repeated wakes replace the
 * one alert instead of stacking, as Android's fixed notification id does.
 *
 * Auth: token-based (a .p8 signing key, ES256 JWT). The JWT is cached and
 * re-minted every 50 minutes (Apple accepts one for up to 60 and refuses
 * refreshes more often than every 20). Transport: Node's built-in http2 — no
 * new dependencies. Nothing is written to disk; device tokens stay in the
 * coordinator (RAM, or Redis with a TTL) exactly as FCM tokens do.
 *
 * Configuration, from the environment only (see docs/dev/apns.md):
 *   APNS_KEY_P8    the .p8 key's PEM contents, or
 *   APNS_KEY_PATH  a path to the .p8 file (mounted as a secret file)
 *   APNS_KEY_ID    the key's 10-character Key ID
 *   APNS_TEAM_ID   the Apple Developer Team ID
 *   APNS_TOPIC     the app's bundle ID (default com.zmessenger.www)
 *   APNS_ENV       production | sandbox — the environment for a token whose
 *                  client did not say (default production)
 * With any required value missing or unusable, APNs is disabled and the relay
 * behaves exactly as before.
 */
const crypto = require('crypto');
const http2 = require('http2');
const fs = require('fs');

const HOSTS = {
  production: 'https://api.push.apple.com',
  sandbox: 'https://api.sandbox.push.apple.com',
};
const DEFAULT_TOPIC = 'com.zmessenger.www';
// Re-mint after 50 minutes: inside Apple's 60-minute limit, outside its
// 20-minute minimum between refreshes.
const JWT_LIFETIME_MS = 50 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 10_000;

/** The one payload every wake carries. Fixed text, no per-message field. */
const WAKE_PAYLOAD = Object.freeze({
  aps: {
    alert: { title: 'New message', body: 'Open Z to read your messages.' },
    sound: 'default',
    'content-available': 1,
  },
});
const WAKE_BODY = JSON.stringify(WAKE_PAYLOAD);

// Reasons for which Apple says the token itself is dead or not ours: the
// caller drops it, as it drops a token FCM calls unregistered.
const RETIRE_REASONS = new Set(['BadDeviceToken', 'Unregistered', 'DeviceTokenNotForTopic']);

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

/** An APNs device token: hex, 32 bytes today (Apple says it may grow). */
function validDeviceToken(t) {
  return typeof t === 'string' && /^[0-9a-fA-F]{64,400}$/.test(t);
}

/**
 * Which APNs environment a registration's platform field names:
 * 'apns-sandbox' and 'apns-production' say it outright (the app reads it from
 * its provisioning profile); 'apns' or 'ios' take the relay's APNS_ENV.
 */
function envForPlatform(platform, fallback) {
  if (platform === 'apns-sandbox') return 'sandbox';
  if (platform === 'apns-production') return 'production';
  return fallback;
}

function isApnsPlatform(platform) {
  return typeof platform === 'string' && (platform === 'ios' || platform.startsWith('apns'));
}

class ApnsSender {
  /**
   * @param {object} cfg  { keyPem, keyId, teamId, topic, env }
   * @param {object} opts { origins: {production, sandbox}, connect } — test hooks
   */
  constructor(cfg, opts = {}) {
    if (!cfg || !cfg.keyPem || !cfg.keyId || !cfg.teamId) {
      throw new Error('apns: need key, key id and team id');
    }
    let key;
    try {
      key = crypto.createPrivateKey(cfg.keyPem);
    } catch {
      throw new Error('apns: the signing key is not a readable PEM key');
    }
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
      throw new Error('apns: the signing key is not a P-256 (ES256) key');
    }
    this._key = key;
    this.keyId = String(cfg.keyId);
    this.teamId = String(cfg.teamId);
    this.topic = cfg.topic || DEFAULT_TOPIC;
    this.env = cfg.env === 'sandbox' ? 'sandbox' : 'production';
    this._origins = { ...HOSTS, ...(opts.origins || {}) };
    this._connect = opts.connect || ((origin) => http2.connect(origin));
    this._jwt = null; // { token, mintedMs }
    this._sessions = new Map(); // origin -> ClientHttp2Session
  }

  /** The provider token: an ES256 JWT, cached for JWT_LIFETIME_MS. */
  _providerToken(nowMs = Date.now()) {
    if (this._jwt && nowMs - this._jwt.mintedMs < JWT_LIFETIME_MS) return this._jwt.token;
    const header = b64url(JSON.stringify({ alg: 'ES256', kid: this.keyId }));
    const claims = b64url(JSON.stringify({ iss: this.teamId, iat: Math.floor(nowMs / 1000) }));
    const input = header + '.' + claims;
    // JOSE wants the raw r||s form, not DER.
    const sig = crypto.sign('sha256', Buffer.from(input), { key: this._key, dsaEncoding: 'ieee-p1363' });
    this._jwt = { token: input + '.' + b64url(sig), mintedMs: nowMs };
    return this._jwt.token;
  }

  _session(origin) {
    const live = this._sessions.get(origin);
    if (live && !live.closed && !live.destroyed) return live;
    const s = this._connect(origin);
    const drop = () => {
      if (this._sessions.get(origin) === s) this._sessions.delete(origin);
    };
    s.on('error', drop);
    s.on('close', drop);
    s.on('goaway', drop);
    // An idle connection must not keep the relay process alive on shutdown.
    if (typeof s.unref === 'function') s.unref();
    this._sessions.set(origin, s);
    return s;
  }

  /**
   * Send the content-free wake to one device token.
   * @param {string} deviceToken  hex APNs token
   * @param {string} [platform]   the registration's platform field
   * @returns {Promise<{ok:boolean,status:number,retiredToken:boolean,reason?:string}>}
   */
  sendWake(deviceToken, platform, nowMs = Date.now()) {
    if (!validDeviceToken(deviceToken)) {
      // Not an APNs token at all: nothing Apple would accept, ever.
      return Promise.resolve({ ok: false, status: 0, retiredToken: true, reason: 'BadDeviceToken' });
    }
    const env = envForPlatform(platform, this.env);
    const origin = this._origins[env];
    const headers = {
      ':method': 'POST',
      ':path': '/3/device/' + deviceToken,
      authorization: 'bearer ' + this._providerToken(nowMs),
      'apns-topic': this.topic,
      'apns-push-type': 'alert',
      'apns-priority': '10',
      'apns-collapse-id': 'z-wake',
      // Held by Apple for up to a day while the device is offline, as long
      // as the relay's mailbox would make a wake still worth having.
      'apns-expiration': String(Math.floor(nowMs / 1000) + 24 * 3600),
      'content-type': 'application/json',
    };
    return new Promise((resolve) => {
      let settled = false;
      const done = (r) => {
        if (!settled) {
          settled = true;
          resolve(r);
        }
      };
      let req;
      try {
        req = this._session(origin).request(headers);
      } catch {
        done({ ok: false, status: 0, retiredToken: false, reason: 'connect' });
        return;
      }
      req.setTimeout(REQUEST_TIMEOUT_MS, () => {
        req.close(http2.constants.NGHTTP2_CANCEL);
        done({ ok: false, status: 0, retiredToken: false, reason: 'timeout' });
      });
      let status = 0;
      const chunks = [];
      req.on('response', (h) => {
        status = Number(h[':status']) || 0;
      });
      req.on('data', (c) => {
        if (chunks.length < 16) chunks.push(c);
      });
      req.on('end', () => {
        if (status === 200) return done({ ok: true, status, retiredToken: false });
        let reason = '';
        try {
          reason = String(JSON.parse(Buffer.concat(chunks).toString('utf8')).reason || '');
        } catch {}
        if (status === 403 && (reason === 'ExpiredProviderToken' || reason === 'InvalidProviderToken')) {
          this._jwt = null; // mint afresh next time; the device token is fine
        }
        const retiredToken = status === 410 || (status === 400 && RETIRE_REASONS.has(reason));
        done({ ok: false, status, retiredToken, reason });
      });
      req.on('error', () => done({ ok: false, status, retiredToken: false, reason: 'stream' }));
      req.end(WAKE_BODY);
    });
  }

  close() {
    for (const s of this._sessions.values()) {
      try {
        s.close();
      } catch {}
    }
    this._sessions.clear();
  }

  /**
   * Build from the environment. Returns { sender, reason }: sender is null
   * when APNs is not configured (reason 'unset') or misconfigured (reason
   * says which part, never the value).
   */
  static fromEnv(env = process.env, opts = {}) {
    const keyId = (env.APNS_KEY_ID || '').trim();
    const teamId = (env.APNS_TEAM_ID || '').trim();
    let pem = env['APNS_KEY_P8'] || '';
    const p8Path = env['APNS_KEY_PATH'] || '';
    if (!keyId && !teamId && !pem && !p8Path) return { sender: null, reason: 'unset' };
    if (!pem && p8Path) {
      try {
        pem = fs.readFileSync(p8Path, 'utf8');
      } catch {
        return { sender: null, reason: 'APNS_KEY_PATH is not readable' };
      }
    }
    // A key pasted into a single-line env var often arrives with literal \n.
    pem = pem.replace(/\\n/g, '\n');
    if (!pem) return { sender: null, reason: 'APNS_KEY_P8 / APNS_KEY_PATH missing' };
    if (!keyId) return { sender: null, reason: 'APNS_KEY_ID missing' };
    if (!teamId) return { sender: null, reason: 'APNS_TEAM_ID missing' };
    const apnsEnv = (env.APNS_ENV || 'production').trim();
    if (apnsEnv !== 'production' && apnsEnv !== 'sandbox') {
      return { sender: null, reason: 'APNS_ENV must be production or sandbox' };
    }
    try {
      const sender = new ApnsSender(
        { keyPem: pem, keyId, teamId, topic: (env.APNS_TOPIC || '').trim() || DEFAULT_TOPIC, env: apnsEnv },
        opts
      );
      return { sender, reason: '' };
    } catch (e) {
      return { sender: null, reason: e.message };
    }
  }
}

/**
 * One sender for the relay: a registration whose platform is APNs ('apns',
 * 'apns-sandbox', 'apns-production', 'ios') goes to Apple, anything else to
 * FCM, as before. A platform whose provider is not configured is skipped —
 * the token is kept, since nothing said it is dead.
 */
class PushRouter {
  constructor({ fcm = null, apns = null } = {}) {
    this.fcm = fcm;
    this.apns = apns;
  }

  get enabled() {
    return !!(this.fcm || this.apns);
  }

  async sendWake(token, platform) {
    if (isApnsPlatform(platform)) {
      if (!this.apns) return { ok: false, status: 0, retiredToken: false, reason: 'apns-disabled' };
      return this.apns.sendWake(token, platform);
    }
    if (!this.fcm) return { ok: false, status: 0, retiredToken: false, reason: 'fcm-disabled' };
    return this.fcm.sendWake(token);
  }
}

module.exports = {
  ApnsSender,
  PushRouter,
  WAKE_PAYLOAD,
  envForPlatform,
  isApnsPlatform,
  validDeviceToken,
  JWT_LIFETIME_MS,
};
