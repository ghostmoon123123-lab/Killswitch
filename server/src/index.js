/**
 * Killswitch server — Cloudflare Worker + D1.
 *
 * Job: hold commands for your laptop until its agent checks in, and serve the
 * phone page you use to send them. It is deliberately dumb about the wipe
 * itself: every command is signed ON YOUR PHONE with a key derived from your
 * wipe passphrase, and only the laptop can verify that signature. This server
 * never sees the passphrase or the key, so a leaked database or a server bug
 * cannot forge a wipe. (Someone who can change the code this Worker serves
 * could capture the passphrase, so protect your Cloudflare account; see
 * docs/threat-model.md.)
 *
 * Lifecycle of a command:
 *   armed      created by "Arm"; expires after ARM_WINDOW_SECONDS if not confirmed
 *   queued     confirmed (signed) by you; wipes wait WIPE_GRACE_SECONDS before release
 *   delivered  handed to the agent on a check-in (no longer cancellable)
 *   executing  agent says it is running the wipe
 *   done | failed | rejected | dryrun | ok   final report from the agent
 *   cancelled | expired                       never reached the agent
 *
 * Nothing on the server ever creates a wipe by itself: no timers, no
 * dead-man switches, no "missed check-in" logic. Only you, signed in, can.
 */

const COOKIE = '__Host-ks_session';
const MAX_BODY = 32 * 1024;
const RE_ID = /^[0-9a-f]{32}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_SALT = /^[0-9a-f]{32,64}$/;
const CMDS = new Set(['ping', 'wipe']);
const AGENT_STATUSES = new Set(['executing', 'done', 'failed', 'rejected', 'dryrun', 'ok']);
const ENC = new TextEncoder();

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ---------------------------------------------------------------- entry point

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isApi = url.pathname.startsWith('/api/');
    let res;
    try {
      if (isApi) {
        res = await handleApi(request, env, url);
      } else if (request.method === 'GET' || request.method === 'HEAD') {
        res = await env.ASSETS.fetch(request);
      } else {
        res = new Response('Method not allowed', { status: 405 });
      }
    } catch (err) {
      if (err instanceof HttpError) {
        res = json({ error: err.message }, err.status);
      } else {
        console.error('unhandled error', err && err.stack ? err.stack : err);
        res = json({ error: 'internal error' }, 500);
      }
    }
    return secure(res, isApi);
  },
};

function secure(res, isApi) {
  const r = new Response(res.body, res);
  const h = r.headers;
  h.set('Content-Security-Policy', CSP);
  h.set('X-Content-Type-Options', 'nosniff');
  h.set('Referrer-Policy', 'no-referrer');
  h.set('X-Frame-Options', 'DENY');
  h.set('Strict-Transport-Security', 'max-age=31536000');
  h.set('Cross-Origin-Opener-Policy', 'same-origin');
  h.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  h.set('X-Robots-Tag', 'noindex, nofollow');
  h.set('Cache-Control', isApi ? 'no-store' : 'no-cache');
  return r;
}

// --------------------------------------------------------------------- router

const ROUTES = {
  'POST /api/login': { fn: login, browser: true },
  'POST /api/logout': { fn: logout, browser: true },
  'GET /api/state': { fn: getState, session: true },
  'POST /api/enroll-code': { fn: createEnrollCode, browser: true, session: true },
  'POST /api/arm': { fn: arm, browser: true, session: true },
  'POST /api/confirm': { fn: confirm, browser: true, session: true },
  'POST /api/cancel': { fn: cancel, browser: true, session: true },
  'POST /api/device/remove': { fn: removeDevice, browser: true, session: true },
  'POST /api/agent/enroll': { fn: agentEnroll },
  'POST /api/agent/checkin': { fn: agentCheckin, device: true },
  'POST /api/agent/ack': { fn: agentAck, device: true },
};

async function handleApi(request, env, url) {
  const route = ROUTES[`${request.method} ${url.pathname}`];
  if (!route) throw new HttpError(404, 'not found');
  if (!env.DB) throw new HttpError(500, 'server not configured: D1 binding "DB" is missing');
  const ctx = {
    request,
    env,
    url,
    now: Date.now(),
    ip: request.headers.get('CF-Connecting-IP') || '0.0.0.0',
    body: null,
  };
  // Browser-facing state changes must come from our own page (CSRF defence,
  // on top of the SameSite=Strict cookie).
  if (route.browser && request.headers.get('Origin') !== url.origin) {
    throw new HttpError(403, 'bad origin');
  }
  if (route.session) ctx.session = await requireSession(ctx);
  if (request.method === 'POST') ctx.body = await readJson(request);
  if (route.device) ctx.device = await requireDevice(ctx);
  return route.fn(ctx);
}

// ---------------------------------------------------------------- owner auth

async function login(ctx) {
  const { env, now, ip, body } = ctx;
  if (!env.OWNER_PASSWORD_HASH || !env.TOTP_SECRET) {
    throw new HttpError(500, 'server not configured: set the OWNER_PASSWORD_HASH and TOTP_SECRET secrets');
  }
  const password = typeof body.password === 'string' ? body.password : '';
  const code = typeof body.code === 'string' ? body.code.replace(/\s+/g, '') : '';
  const window = now - 15 * 60 * 1000;

  // Per-network throttle. Deliberately not a global lockout: a stranger
  // hammering the login must not be able to lock YOU out when you need it.
  const ipFails = await countEvents(env, "ip = ? AND kind IN ('pw_fail','totp_fail') AND at > ?", [ip, window]);
  if (ipFails >= 10) {
    throw new HttpError(429, 'Too many failed attempts from this network. Wait 15 minutes or use another network.');
  }

  if (!(await verifyPassword(password, env.OWNER_PASSWORD_HASH))) {
    await logEvent(env, now, ip, 'pw_fail');
    throw new HttpError(401, 'Wrong password or code.');
  }

  // Only someone who knows the password can reach this point, so a global
  // limit here protects the 6-digit code without handing strangers a DoS.
  const codeFails = await countEvents(env, "kind = 'totp_fail' AND at > ?", [window]);
  if (codeFails >= 5) {
    throw new HttpError(429, 'Code entry is locked for 15 minutes after repeated wrong codes. If that was not you, your password has leaked: rotate it.');
  }

  const step = await verifyTotp(env.TOTP_SECRET, code, now);
  if (step === null) {
    await logEvent(env, now, ip, 'totp_fail');
    throw new HttpError(401, 'Wrong password or code.');
  }
  // Each code works once (replay protection).
  const upd = await env.DB.prepare(
    "UPDATE meta SET value = ? WHERE key = 'totp_last_step' AND CAST(value AS INTEGER) < ?",
  ).bind(String(step), step).run();
  if (!upd.meta || upd.meta.changes !== 1) {
    throw new HttpError(401, 'That code was already used. Wait for the next one.');
  }

  const minutes = clampInt(env.SESSION_MINUTES, 15, 1, 120);
  const token = randomHex(32);
  const expires = now + minutes * 60 * 1000;
  await env.DB.batch([
    env.DB.prepare('INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)').bind(await sha256Hex(token), now, expires),
    env.DB.prepare("INSERT INTO auth_events (at, ip, kind) VALUES (?, ?, 'login')").bind(now, ip),
    env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now),
    env.DB.prepare('DELETE FROM auth_events WHERE at < ?').bind(now - 30 * 86400 * 1000),
    env.DB.prepare('DELETE FROM enroll_codes WHERE expires_at < ?').bind(now - 86400 * 1000),
  ]);
  return json({ ok: true, session_expires_at: expires }, 200, {
    'Set-Cookie': `${COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${minutes * 60}`,
  });
}

async function logout(ctx) {
  const tok = getCookie(ctx.request, COOKIE);
  if (tok && /^[0-9a-f]{64}$/.test(tok)) {
    await ctx.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256Hex(tok)).run();
  }
  return json({ ok: true }, 200, { 'Set-Cookie': `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0` });
}

async function requireSession(ctx) {
  const tok = getCookie(ctx.request, COOKIE);
  if (!tok || !/^[0-9a-f]{64}$/.test(tok)) throw new HttpError(401, 'not logged in');
  const row = await ctx.env.DB.prepare('SELECT expires_at FROM sessions WHERE token_hash = ?')
    .bind(await sha256Hex(tok)).first();
  if (!row || row.expires_at < ctx.now) throw new HttpError(401, 'session expired');
  return { expires_at: row.expires_at };
}

// --------------------------------------------------------------- owner API

async function getState(ctx) {
  const { env, now } = ctx;
  await expireArmed(env, now);
  const devices = (await env.DB.prepare(
    `SELECT id, name, platform, hostname, created_at, last_seen, last_ip, last_location,
            agent_version, health, kdf_salt, kdf_iterations, key_check
       FROM devices ORDER BY created_at`,
  ).all()).results.map((d) => ({ ...d, health: parseJson(d.health) }));
  const commands = (await env.DB.prepare(
    `SELECT id, device_id, cmd, status, armed_at, arm_expires_at, issued_at, queued_at,
            release_at, delivered_at, updated_at, detail
       FROM commands ORDER BY armed_at DESC LIMIT 40`,
  ).all()).results;
  const codeFailures = (await env.DB.prepare(
    "SELECT at, ip FROM auth_events WHERE kind = 'totp_fail' AND at > ? ORDER BY at DESC LIMIT 20",
  ).bind(now - 7 * 86400 * 1000).all()).results;
  const passwordFailures24h = await countEvents(env, "kind = 'pw_fail' AND at > ?", [now - 86400 * 1000]);
  return json({
    now,
    session_expires_at: ctx.session.expires_at,
    config: {
      arm_window_seconds: armWindow(env),
      wipe_grace_seconds: wipeGrace(env),
    },
    devices,
    commands,
    security: { code_failures: codeFailures, password_failures_24h: passwordFailures24h },
  });
}

async function createEnrollCode(ctx) {
  const { env, now } = ctx;
  const raw = randomBase32(16);
  const code = raw.match(/.{4}/g).join('-');
  const expires = now + 15 * 60 * 1000;
  await env.DB.prepare('INSERT INTO enroll_codes (code_hash, created_at, expires_at, used) VALUES (?, ?, ?, 0)')
    .bind(await sha256Hex(raw), now, expires).run();
  return json({ code, expires_at: expires });
}

async function arm(ctx) {
  const { env, now, body } = ctx;
  const deviceId = reqStr(body.device_id, RE_ID, 'device_id');
  const cmd = body.cmd;
  if (!CMDS.has(cmd)) throw new HttpError(400, 'cmd must be "ping" or "wipe"');
  const dev = await env.DB.prepare('SELECT id FROM devices WHERE id = ?').bind(deviceId).first();
  if (!dev) throw new HttpError(404, 'unknown device');
  const id = randomHex(16);
  const expires = now + armWindow(env) * 1000;
  await env.DB.prepare(
    `INSERT INTO commands (id, device_id, cmd, status, armed_at, arm_expires_at, issued_at, updated_at)
     VALUES (?, ?, ?, 'armed', ?, ?, ?, ?)`,
  ).bind(id, deviceId, cmd, now, expires, now, now).run();
  // The phone signs exactly these fields; the laptop re-derives the same string.
  return json({ command_id: id, device_id: deviceId, cmd, issued_at: now, arm_expires_at: expires });
}

async function confirm(ctx) {
  const { env, now, body } = ctx;
  const id = reqStr(body.command_id, RE_ID, 'command_id');
  const mac = reqStr(body.mac, RE_HEX64, 'mac');
  const row = await env.DB.prepare('SELECT cmd FROM commands WHERE id = ?').bind(id).first();
  if (!row) throw new HttpError(404, 'unknown command');
  const release = now + (row.cmd === 'wipe' ? wipeGrace(env) * 1000 : 0);
  const upd = await env.DB.prepare(
    `UPDATE commands SET status = 'queued', mac = ?, queued_at = ?, release_at = ?, updated_at = ?
      WHERE id = ? AND status = 'armed' AND arm_expires_at >= ?`,
  ).bind(mac, now, release, now, id, now).run();
  if (upd.meta.changes !== 1) {
    throw new HttpError(409, 'This command is no longer armed (it expired or was cancelled). Arm it again.');
  }
  return json({ ok: true, command_id: id, release_at: release });
}

async function cancel(ctx) {
  const { env, now, body } = ctx;
  const id = reqStr(body.command_id, RE_ID, 'command_id');
  const upd = await env.DB.prepare(
    "UPDATE commands SET status = 'cancelled', updated_at = ? WHERE id = ? AND status IN ('armed', 'queued')",
  ).bind(now, id).run();
  if (upd.meta.changes !== 1) {
    const row = await env.DB.prepare('SELECT status FROM commands WHERE id = ?').bind(id).first();
    if (!row) throw new HttpError(404, 'unknown command');
    throw new HttpError(409, `Too late to cancel: the command is already "${row.status}". Once the laptop has it, it cannot be recalled.`);
  }
  return json({ ok: true });
}

// Removes the laptop's record (and its command history) from the server. The laptop
// itself is untouched: its agent just starts getting "unknown device" and keeps
// retrying harmlessly until you re-enroll it.
async function removeDevice(ctx) {
  const { env, body } = ctx;
  const id = reqStr(body.device_id, RE_ID, 'device_id');
  const res = await env.DB.batch([
    env.DB.prepare('DELETE FROM commands WHERE device_id = ?').bind(id),
    env.DB.prepare('DELETE FROM devices WHERE id = ?').bind(id),
  ]);
  if (res[1].meta.changes !== 1) throw new HttpError(404, 'unknown device');
  return json({ ok: true });
}

// --------------------------------------------------------------- agent API

async function agentEnroll(ctx) {
  const { env, now, ip, body } = ctx;
  const window = now - 15 * 60 * 1000;
  if ((await countEvents(env, "ip = ? AND kind = 'enroll_fail' AND at > ?", [ip, window])) >= 10) {
    throw new HttpError(429, 'too many failed enrollment attempts; wait 15 minutes');
  }
  const code = typeof body.code === 'string' ? body.code.toUpperCase().replace(/[^A-Z2-7]/g, '') : '';
  const deviceId = reqStr(body.device_id, RE_ID, 'device_id');
  const name = cleanText(body.name, 64);
  if (!name) throw new HttpError(400, 'name is required (1-64 characters)');
  const kdf = body.kdf || {};
  if (kdf.alg !== 'pbkdf2-sha256') throw new HttpError(400, 'kdf.alg must be pbkdf2-sha256');
  const salt = reqStr(kdf.salt, RE_SALT, 'kdf.salt');
  const iterations = Number(kdf.iterations);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 10000000) {
    throw new HttpError(400, 'kdf.iterations must be an integer between 100000 and 10000000');
  }
  const keyCheck = reqStr(body.key_check, RE_HEX64, 'key_check');
  // You confirm a wipe by typing the laptop's name, so names must be unambiguous.
  const clash = await env.DB.prepare('SELECT 1 FROM devices WHERE lower(name) = lower(?)').bind(name).first();
  if (clash) {
    throw new HttpError(409, `A laptop named "${name}" is already enrolled. Remove it on the phone page first, or choose another --name.`);
  }

  const used = await env.DB.prepare(
    'UPDATE enroll_codes SET used = 1 WHERE code_hash = ? AND used = 0 AND expires_at >= ?',
  ).bind(await sha256Hex(code), now).run();
  if (used.meta.changes !== 1) {
    await logEvent(env, now, ip, 'enroll_fail');
    throw new HttpError(403, 'Enrollment code is wrong, expired or already used. Create a new one on the phone page.');
  }
  const token = randomHex(32);
  try {
    await env.DB.prepare(
      `INSERT INTO devices (id, name, token_hash, kdf_salt, kdf_iterations, key_check, platform,
                            hostname, agent_version, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(deviceId, name, await sha256Hex(token), salt, iterations, keyCheck,
      cleanText(body.platform, 32), cleanText(body.hostname, 128), cleanText(body.agent_version, 32), now).run();
  } catch (err) {
    throw new HttpError(409, 'device id already exists');
  }
  return json({ ok: true, device_id: deviceId, device_token: token });
}

async function requireDevice(ctx) {
  const auth = ctx.request.headers.get('Authorization') || '';
  const m = /^Bearer ([0-9a-f]{64})$/.exec(auth);
  if (!m) throw new HttpError(401, 'missing device token');
  const dev = await ctx.env.DB.prepare('SELECT id, name FROM devices WHERE token_hash = ?')
    .bind(await sha256Hex(m[1])).first();
  if (!dev || dev.id !== ctx.body.device_id) throw new HttpError(401, 'unknown device token');
  return dev;
}

async function agentCheckin(ctx) {
  const { env, now, ip, body, device, request } = ctx;
  const cf = request.cf || {};
  const location = [cf.city, cf.region, cf.country].filter(Boolean).join(', ').slice(0, 128) || null;
  let health = null;
  if (body.health && typeof body.health === 'object') {
    health = JSON.stringify(body.health);
    if (health.length > 16 * 1024) health = JSON.stringify({ error: 'health report too large' });
  }
  const results = await env.DB.batch([
    env.DB.prepare(
      `UPDATE devices SET last_seen = ?, last_ip = ?, last_location = ?, agent_version = ?,
              hostname = COALESCE(?, hostname), health = COALESCE(?, health)
        WHERE id = ?`,
    ).bind(now, ip, location, cleanText(body.agent_version, 32), cleanText(body.hostname, 128), health, device.id),
    env.DB.prepare(
      `UPDATE commands SET status = 'delivered', delivered_at = ?, updated_at = ?
        WHERE device_id = ? AND status = 'queued' AND release_at <= ?`,
    ).bind(now, now, device.id, now),
    // Re-deliver anything the agent has not finished, so a crash or a lost
    // response cannot silently drop a command.
    env.DB.prepare(
      `SELECT id, cmd, issued_at, mac FROM commands
        WHERE device_id = ? AND status IN ('delivered', 'executing') ORDER BY queued_at`,
    ).bind(device.id),
  ]);
  return json({ ok: true, server_time: now, commands: results[2].results });
}

async function agentAck(ctx) {
  const { env, now, body, device } = ctx;
  const id = reqStr(body.command_id, RE_ID, 'command_id');
  const status = body.status;
  if (!AGENT_STATUSES.has(status)) throw new HttpError(400, 'bad status');
  const detail = cleanText(body.detail, 4000, true);
  const upd = await env.DB.prepare(
    `UPDATE commands SET status = ?, detail = ?, updated_at = ?
      WHERE id = ? AND device_id = ? AND status IN ('delivered', 'executing')`,
  ).bind(status, detail, now, id, device.id).run();
  return json({ ok: true, updated: upd.meta.changes });
}

// ------------------------------------------------------------------ helpers

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

async function readJson(request) {
  const type = request.headers.get('Content-Type') || '';
  if (!type.toLowerCase().startsWith('application/json')) throw new HttpError(415, 'expected application/json');
  const text = await request.text();
  if (text.length > MAX_BODY) throw new HttpError(413, 'body too large');
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new HttpError(400, 'invalid JSON');
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new HttpError(400, 'expected a JSON object');
  return data;
}

function reqStr(value, re, name) {
  if (typeof value !== 'string' || !re.test(value)) throw new HttpError(400, `invalid ${name}`);
  return value;
}

function cleanText(value, max, multiline = false) {
  if (typeof value !== 'string') return null;
  const re = multiline ? /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g : /[\u0000-\u001f\u007f]/g;
  const s = value.replace(re, '').trim().slice(0, max);
  return s || null;
}

function parseJson(s) {
  if (!s) return null;
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

function clampInt(value, dflt, min, max) {
  const n = parseInt(value, 10);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, n));
}

const armWindow = (env) => clampInt(env.ARM_WINDOW_SECONDS, 300, 30, 3600);
const wipeGrace = (env) => clampInt(env.WIPE_GRACE_SECONDS, 30, 0, 3600);

async function expireArmed(env, now) {
  await env.DB.prepare("UPDATE commands SET status = 'expired', updated_at = ? WHERE status = 'armed' AND arm_expires_at < ?")
    .bind(now, now).run();
}

async function countEvents(env, where, binds) {
  const row = await env.DB.prepare(`SELECT COUNT(*) AS n FROM auth_events WHERE ${where}`).bind(...binds).first();
  return row ? row.n : 0;
}

async function logEvent(env, at, ip, kind) {
  await env.DB.prepare('INSERT INTO auth_events (at, ip, kind) VALUES (?, ?, ?)').bind(at, ip, kind).run();
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function randomHex(nBytes) {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(nBytes)));
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function randomBase32(nChars) {
  const bytes = crypto.getRandomValues(new Uint8Array(nChars));
  return Array.from(bytes, (b) => B32[b & 31]).join('');
}

function base32Decode(s) {
  const clean = s.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32 in TOTP_SECRET');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function sha256Hex(s) {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', ENC.encode(s))));
}

function constantTimeEqual(a, b) {
  const x = ENC.encode(a);
  const y = ENC.encode(b);
  if (x.length !== y.length) return false;
  if (crypto.subtle.timingSafeEqual) return crypto.subtle.timingSafeEqual(x, y);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// Format: pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>  (see tools/make-secrets.mjs)
async function verifyPassword(password, stored) {
  const parts = String(stored).trim().split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2-sha256') throw new HttpError(500, 'OWNER_PASSWORD_HASH has an unknown format');
  const iterations = parseInt(parts[1], 10);
  if (!password || password.length > 256) return false;
  const base = await crypto.subtle.importKey('raw', ENC.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: hexToBytes(parts[2]), iterations },
    base,
    256,
  );
  return constantTimeEqual(bytesToHex(new Uint8Array(bits)), parts[3].toLowerCase());
}

// RFC 6238 TOTP (SHA-1, 6 digits, 30 s), accepting one step of clock drift.
async function verifyTotp(secretB32, code, nowMs) {
  if (!/^\d{6}$/.test(code)) return null;
  const key = await crypto.subtle.importKey('raw', base32Decode(secretB32), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const current = Math.floor(nowMs / 1000 / 30);
  let match = null;
  for (const step of [current - 1, current, current + 1]) {
    const msg = new Uint8Array(8);
    new DataView(msg.buffer).setUint32(0, Math.floor(step / 2 ** 32));
    new DataView(msg.buffer).setUint32(4, step >>> 0);
    const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
    const off = h[h.length - 1] & 0x0f;
    const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
    if (constantTimeEqual(String(bin % 1000000).padStart(6, '0'), code) && match === null) match = step;
  }
  return match;
}
