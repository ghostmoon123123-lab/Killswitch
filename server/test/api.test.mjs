// End-to-end API tests against a running server (usually `wrangler dev`).
//
//   npx wrangler d1 migrations apply killswitch --local
//   npx wrangler dev --var WIPE_GRACE_SECONDS:3      # in another terminal
//   KS_URL=http://127.0.0.1:8787 KS_PASSWORD=... KS_TOTP_SECRET=... npm test
//
// Use a fresh local database: the tests enroll a laptop named "Test laptop".
// The rate-limit test at the end blocks logins from 127.0.0.1 for 15 minutes; reset
// with: npx wrangler d1 execute killswitch --local --command "DELETE FROM auth_events"
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';

const BASE = process.env.KS_URL;
const PASSWORD = process.env.KS_PASSWORD;
const TOTP_SECRET = process.env.KS_TOTP_SECRET;
const GRACE_S = Number(process.env.KS_GRACE_SECONDS || 3);
const SKIP = !BASE || !PASSWORD || !TOTP_SECRET ? 'set KS_URL, KS_PASSWORD and KS_TOTP_SECRET' : false;

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32decode(s) {
  let bits = 0;
  let v = 0;
  const out = [];
  for (const c of s.replace(/=+$/, '')) {
    v = (v << 5) | B32.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((v >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totp(step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac('sha1', b32decode(TOTP_SECRET)).update(msg).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}
const stepNow = () => Math.floor(Date.now() / 30000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hmac = (key, msg) => createHmac('sha256', key).update(msg).digest('hex');

async function call(path, { body, cookie, origin = BASE, token, method } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (origin) headers.Origin = origin;
  if (cookie) headers.Cookie = cookie;
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(BASE + path, {
    method: method || (body === undefined ? 'GET' : 'POST'),
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* not JSON */
  }
  return { status: res.status, data, headers: res.headers };
}

test('killswitch API end to end', { skip: SKIP }, async (t) => {
  let cookie;
  let lastStep;
  const dev = { id: randomBytes(16).toString('hex'), salt: randomBytes(16).toString('hex'), iterations: 100000 };
  dev.key = pbkdf2Sync('correct horse battery staple wipe', Buffer.from(dev.salt, 'hex'), dev.iterations, 32, 'sha256');
  const agent = (path, body, token = dev.token) => call(path, { body: { device_id: dev.id, ...body }, token, origin: null });
  const sign = (a, key = dev.key) => hmac(key, `ks1|cmd|${dev.id}|${a.command_id}|${a.cmd}|${a.issued_at}`);
  const commandStatus = async (id) => (await call('/api/state', { cookie })).data.commands.find((c) => c.id === id).status;

  await t.test('state requires a session', async () => {
    assert.equal((await call('/api/state')).status, 401);
  });

  await t.test('wrong password is rejected', async () => {
    const r = await call('/api/login', { body: { password: 'nope', code: totp(stepNow()) } });
    assert.equal(r.status, 401);
  });

  await t.test('login from a foreign origin is rejected (CSRF)', async () => {
    const r = await call('/api/login', { body: { password: PASSWORD, code: totp(stepNow()) }, origin: 'https://evil.example' });
    assert.equal(r.status, 403);
  });

  await t.test('login works and sets a locked-down cookie', async () => {
    lastStep = stepNow();
    const r = await call('/api/login', { body: { password: PASSWORD, code: totp(lastStep) } });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    const sc = r.headers.get('set-cookie');
    assert.match(sc, /^__Host-ks_session=[0-9a-f]{64};/);
    for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/']) assert.ok(sc.includes(flag), flag);
    cookie = sc.split(';')[0];
  });

  await t.test('the same TOTP code cannot be used twice', async () => {
    const r = await call('/api/login', { body: { password: PASSWORD, code: totp(lastStep) } });
    assert.equal(r.status, 401);
    assert.match(r.data.error, /already used/);
  });

  await t.test('state works with the session', async () => {
    const r = await call('/api/state', { cookie });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.equal(r.data.config.wipe_grace_seconds, GRACE_S);
  });

  await t.test('state-changing calls need our Origin even with a valid cookie', async () => {
    const r = await call('/api/enroll-code', { body: {}, cookie, origin: null });
    assert.equal(r.status, 403);
  });

  let enrollCode;
  await t.test('enrollment code + agent enrollment', async () => {
    const r = await call('/api/enroll-code', { body: {}, cookie });
    assert.equal(r.status, 200);
    enrollCode = r.data.code;
    assert.match(enrollCode, /^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/);
    const e = await call('/api/agent/enroll', {
      origin: null,
      body: {
        code: enrollCode.toLowerCase(), // case/dashes do not matter
        device_id: dev.id,
        name: 'Test laptop',
        platform: 'linux-luks',
        hostname: 'testhost',
        agent_version: 'test',
        kdf: { alg: 'pbkdf2-sha256', salt: dev.salt, iterations: dev.iterations },
        key_check: hmac(dev.key, `ks1|keycheck|${dev.id}`),
      },
    });
    assert.equal(e.status, 200, JSON.stringify(e.data));
    assert.match(e.data.device_token, /^[0-9a-f]{64}$/);
    dev.token = e.data.device_token;
  });

  await t.test('an enrollment code works only once', async () => {
    const e = await call('/api/agent/enroll', {
      origin: null,
      body: {
        code: enrollCode, device_id: randomBytes(16).toString('hex'), name: 'x',
        kdf: { alg: 'pbkdf2-sha256', salt: dev.salt, iterations: dev.iterations }, key_check: '0'.repeat(64),
      },
    });
    assert.equal(e.status, 403);
  });

  await t.test('laptop names must be unique (you type the name to confirm a wipe)', async () => {
    const code = (await call('/api/enroll-code', { body: {}, cookie })).data.code;
    const e = await call('/api/agent/enroll', {
      origin: null,
      body: {
        code, device_id: randomBytes(16).toString('hex'), name: 'TEST LAPTOP',
        kdf: { alg: 'pbkdf2-sha256', salt: dev.salt, iterations: dev.iterations }, key_check: '0'.repeat(64),
      },
    });
    assert.equal(e.status, 409);
  });

  await t.test('agent auth: bad token or mismatched device id is rejected', async () => {
    assert.equal((await agent('/api/agent/checkin', {}, 'f'.repeat(64))).status, 401);
    const r = await call('/api/agent/checkin', { body: { device_id: 'a'.repeat(32) }, token: dev.token, origin: null });
    assert.equal(r.status, 401);
  });

  await t.test('check-in records health and returns nothing when idle', async () => {
    const r = await agent('/api/agent/checkin', { agent_version: '1.0.0', hostname: 'testhost', health: { mode: 'dry-run', ready: true, checks: [] } });
    assert.equal(r.status, 200);
    assert.deepEqual(r.data.commands, []);
    const s = await call('/api/state', { cookie });
    const d = s.data.devices.find((x) => x.id === dev.id);
    assert.equal(d.health.mode, 'dry-run');
    assert.ok(d.last_seen > 0);
    assert.equal(d.kdf_salt, dev.salt);
    assert.ok(!('token_hash' in d), 'token hash must not leak to the page');
  });

  await t.test('ping: arm -> sign -> confirm -> deliver -> verify -> ack', async () => {
    const a = (await call('/api/arm', { body: { device_id: dev.id, cmd: 'ping' }, cookie })).data;
    const c = await call('/api/confirm', { body: { command_id: a.command_id, mac: sign(a) }, cookie });
    assert.equal(c.status, 200);
    assert.equal(c.data.release_at <= Date.now() + 1000, true, 'pings are released at once');
    const r = await agent('/api/agent/checkin', {});
    const got = r.data.commands.find((x) => x.id === a.command_id);
    assert.ok(got, 'ping delivered');
    assert.equal(got.mac, hmac(dev.key, `ks1|cmd|${dev.id}|${got.id}|${got.cmd}|${got.issued_at}`), 'signature verifies on the agent side');
    assert.equal((await agent('/api/agent/ack', { command_id: a.command_id, status: 'ok', detail: 'pong' })).data.updated, 1);
    assert.equal(await commandStatus(a.command_id), 'ok');
    assert.deepEqual((await agent('/api/agent/checkin', {})).data.commands, [], 'finished commands are not re-sent');
  });

  await t.test('an armed wipe is invisible to the agent until confirmed, and expires if cancelled', async () => {
    const a = (await call('/api/arm', { body: { device_id: dev.id, cmd: 'wipe' }, cookie })).data;
    assert.deepEqual((await agent('/api/agent/checkin', {})).data.commands, []);
    assert.equal((await call('/api/cancel', { body: { command_id: a.command_id }, cookie })).status, 200);
    const c = await call('/api/confirm', { body: { command_id: a.command_id, mac: sign(a) }, cookie });
    assert.equal(c.status, 409, 'cannot confirm a disarmed wipe');
  });

  await t.test('a confirmed wipe waits out the grace period and can be cancelled during it', async () => {
    const a = (await call('/api/arm', { body: { device_id: dev.id, cmd: 'wipe' }, cookie })).data;
    await call('/api/confirm', { body: { command_id: a.command_id, mac: sign(a) }, cookie });
    assert.deepEqual((await agent('/api/agent/checkin', {})).data.commands, [], 'held during grace');
    assert.equal((await call('/api/cancel', { body: { command_id: a.command_id }, cookie })).status, 200);
    await sleep(GRACE_S * 1000 + 500);
    assert.deepEqual((await agent('/api/agent/checkin', {})).data.commands, [], 'cancelled wipe never delivered');
    assert.equal(await commandStatus(a.command_id), 'cancelled');
  });

  await t.test('a wipe is delivered after grace, re-delivered until acked, and cannot be cancelled once delivered', async () => {
    const a = (await call('/api/arm', { body: { device_id: dev.id, cmd: 'wipe' }, cookie })).data;
    await call('/api/confirm', { body: { command_id: a.command_id, mac: sign(a) }, cookie });
    await sleep(GRACE_S * 1000 + 500);
    const first = (await agent('/api/agent/checkin', {})).data.commands;
    assert.equal(first.length, 1);
    assert.equal(first[0].cmd, 'wipe');
    assert.equal(await commandStatus(a.command_id), 'delivered');
    const cancel = await call('/api/cancel', { body: { command_id: a.command_id }, cookie });
    assert.equal(cancel.status, 409);
    assert.match(cancel.data.error, /Too late/);
    const again = (await agent('/api/agent/checkin', {})).data.commands;
    assert.equal(again.length, 1, 're-delivered while unacknowledged');
    await agent('/api/agent/ack', { command_id: a.command_id, status: 'executing', detail: 'go' });
    assert.equal((await agent('/api/agent/checkin', {})).data.commands.length, 1, 'still re-delivered while executing');
    await agent('/api/agent/ack', { command_id: a.command_id, status: 'done', detail: 'erased' });
    assert.equal(await commandStatus(a.command_id), 'done');
    assert.deepEqual((await agent('/api/agent/checkin', {})).data.commands, []);
  });

  await t.test('a forged or tampered signature is just relayed: the server cannot sign', async () => {
    // The server stores whatever MAC the phone sent; verification is the agent's job.
    const a = (await call('/api/arm', { body: { device_id: dev.id, cmd: 'ping' }, cookie })).data;
    await call('/api/confirm', { body: { command_id: a.command_id, mac: sign(a, Buffer.alloc(32)) }, cookie });
    const got = (await agent('/api/agent/checkin', {})).data.commands.find((x) => x.id === a.command_id);
    assert.notEqual(got.mac, hmac(dev.key, `ks1|cmd|${dev.id}|${got.id}|${got.cmd}|${got.issued_at}`));
    await agent('/api/agent/ack', { command_id: a.command_id, status: 'rejected', detail: 'bad signature' });
    assert.equal(await commandStatus(a.command_id), 'rejected');
  });

  await t.test('input validation', async () => {
    assert.equal((await call('/api/arm', { body: { device_id: dev.id, cmd: 'format-c' }, cookie })).status, 400);
    assert.equal((await call('/api/arm', { body: { device_id: 'b'.repeat(32), cmd: 'wipe' }, cookie })).status, 404);
    assert.equal((await call('/api/confirm', { body: { command_id: 'c'.repeat(32), mac: 'zz' }, cookie })).status, 400);
    assert.equal((await agent('/api/agent/ack', { command_id: 'd'.repeat(32), status: 'pwned' })).status, 400);
    const raw = await fetch(BASE + '/api/login', { method: 'POST', headers: { Origin: BASE, 'Content-Type': 'text/plain' }, body: '{}' });
    assert.equal(raw.status, 415);
  });

  await t.test('removing a device forgets it; its agent is then refused', async () => {
    assert.equal((await call('/api/device/remove', { body: { device_id: dev.id }, cookie, origin: null })).status, 403);
    assert.equal((await call('/api/device/remove', { body: { device_id: dev.id }, cookie })).status, 200);
    assert.equal((await agent('/api/agent/checkin', {})).status, 401);
    const s = await call('/api/state', { cookie });
    assert.ok(!s.data.devices.some((d) => d.id === dev.id));
    assert.ok(!s.data.commands.some((c) => c.device_id === dev.id));
  });

  await t.test('a wrong code with the right password is flagged on the page', async () => {
    const r = await call('/api/login', { body: { password: PASSWORD, code: '000000' } });
    assert.equal(r.status, 401);
    const s = await call('/api/state', { cookie });
    assert.ok(s.data.security.code_failures.length >= 1);
  });

  await t.test('logout ends the session', async () => {
    await call('/api/logout', { body: {}, cookie });
    assert.equal((await call('/api/state', { cookie })).status, 401);
  });

  await t.test('per-network login throttle', async () => {
    let last;
    for (let i = 0; i < 12; i++) last = await call('/api/login', { body: { password: 'wrong', code: '123456' } });
    assert.equal(last.status, 429);
  });
});
