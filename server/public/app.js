// Killswitch phone page. Plain JavaScript, no dependencies, no third-party requests.
//
// The important part is signCommand(): your wipe passphrase is turned into an
// HMAC key here on the phone (PBKDF2-SHA256, same parameters as the agent),
// and only the resulting signature goes to the server. The passphrase and the
// key never leave this page, and neither is stored.
'use strict';

const $ = (id) => document.getElementById(id);
const ACTIVE = new Set(['armed', 'queued', 'delivered', 'executing']);

let state = null;
let clockOffset = 0; // server time minus local time
let pollTimer = null;
let sheetArmed = null; // command id armed by the open sheet (disarmed if the sheet is closed)
const openChecks = new Set(); // device ids whose readiness list is expanded (survives re-renders)

// ------------------------------------------------------------------ crypto

// Must match normalize_passphrase() in agent/killswitch_agent.py exactly.
function normalizePassphrase(s) {
  return s.normalize('NFKC').replace(/[ \t\r\n]+/g, ' ').replace(/^ /, '').replace(/ $/, '');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

async function deriveKey(passphrase, device) {
  const pw = new TextEncoder().encode(normalizePassphrase(passphrase));
  const base = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: hexToBytes(device.kdf_salt), iterations: device.kdf_iterations },
    base,
    256,
  );
  return crypto.subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

async function hmacHex(key, msg) {
  return toHex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msg)));
}

// Throws if the passphrase is not the one set on this laptop, so a typo can
// never produce a wipe that the laptop silently rejects.
async function keyFor(passphrase, device) {
  if (!window.crypto || !crypto.subtle) throw new Error('This browser has no WebCrypto (needs HTTPS).');
  const key = await deriveKey(passphrase, device);
  if ((await hmacHex(key, `ks1|keycheck|${device.id}`)) !== device.key_check) {
    throw new Error('That is not the wipe passphrase set on this laptop.');
  }
  return key;
}

function signCommand(key, device, armed) {
  return hmacHex(key, `ks1|cmd|${device.id}|${armed.command_id}|${armed.cmd}|${armed.issued_at}`);
}

// --------------------------------------------------------------------- api

async function api(path, body) {
  const opts = { method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', cache: 'no-store', headers: {} };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    throw new Error('Network error. Check your connection and try again.');
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* non-JSON */
  }
  if (res.status === 401 && path !== '/api/login') {
    showLogin(state ? 'Your session ended. Sign in again.' : '');
    throw new Error('Signed out.');
  }
  if (!res.ok) throw new Error((data && data.error) || `Server error (HTTP ${res.status}).`);
  return data;
}

// --------------------------------------------------------------- utilities

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

const serverNow = () => Date.now() + clockOffset;

function ago(ms) {
  if (!ms) return 'never';
  const s = Math.max(0, Math.round((serverNow() - ms) / 1000));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

function clock(ms) {
  const d = new Date(ms);
  const sameDay = new Date().toDateString() === d.toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : d.toLocaleString();
}

function mmss(msLeft) {
  const s = Math.max(0, Math.ceil(msLeft / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

// Elements with data-deadline get their countdown refreshed every second.
function countdown(deadline, prefix = '', suffix = '') {
  return el('span', { 'data-deadline': deadline, 'data-prefix': prefix, 'data-suffix': suffix, text: prefix + mmss(deadline - serverNow()) + suffix });
}

setInterval(() => {
  for (const n of document.querySelectorAll('[data-deadline]')) {
    const left = Number(n.dataset.deadline) - serverNow();
    n.textContent = n.dataset.prefix + mmss(left) + n.dataset.suffix;
    if (left <= 0 && !n.dataset.fired) {
      n.dataset.fired = '1';
      schedulePoll(500);
    }
  }
  const left = state ? state.session_expires_at - serverNow() : 0;
  $('session-left').textContent = state ? `session ${mmss(left)}` : '';
}, 1000);

const deviceById = (id) => (state ? state.devices.find((d) => d.id === id) : null);

function isOnline(d) {
  if (!d.last_seen) return false;
  const interval = (d.health && d.health.interval_seconds) || 60;
  return serverNow() - d.last_seen < Math.max(3 * interval, 180) * 1000;
}

const PLATFORM = { 'linux-luks': 'Linux / LUKS', 'windows-bitlocker': 'Windows / BitLocker', macos: 'macOS / FileVault' };

// --------------------------------------------------------------- rendering

function statusText(c, dev) {
  const name = dev ? dev.name : 'the laptop';
  const now = serverNow();
  switch (c.status) {
    case 'armed':
      return ['Armed. Waiting for your confirmation. ', countdown(c.arm_expires_at, 'Expires in ', '.')];
    case 'queued':
      if (c.release_at > now) {
        return [countdown(c.release_at, 'Queued. Released to the laptop in ', '. You can still cancel.')];
      }
      return [`Queued. Waiting for ${name} to check in. If it is off or offline, this waits on the server until it reconnects. You can cancel until it picks it up.`];
    case 'delivered':
      return [`Delivered to ${name} at ${clock(c.delivered_at)}. It can no longer be cancelled.`];
    case 'executing':
      return [`${name} is executing the wipe now. If this never changes, it most likely powered off before it could report back.`];
    case 'done':
      return [c.cmd === 'wipe' ? 'WIPE DONE. Key material destroyed.' : 'Done.'];
    case 'ok':
      return ['Pong. The agent verified your signature.'];
    case 'dryrun':
      return ['Dry-run finished. Nothing was erased.'];
    case 'failed':
      return ['FAILED. See the details.'];
    case 'rejected':
      return ['Rejected by the laptop. See the details.'];
    case 'cancelled':
      return ['Cancelled before it reached the laptop.'];
    case 'expired':
      return ['Expired without being confirmed.'];
    default:
      return [c.status];
  }
}

function modeBlock(d) {
  const h = d.health;
  if (!h) return el('div', { class: 'mode mode-bad', text: 'No report yet. The agent has not checked in.' });
  if (h.error) return el('div', { class: 'mode mode-bad', text: `Agent error: ${h.error}` });
  let cls;
  let text;
  if (!h.ready) {
    cls = 'mode-bad';
    text = 'NOT READY: a wipe may not work. See the checks below.';
  } else if (h.mode === 'live') {
    cls = 'mode-live';
    text = d.platform === 'macos'
      ? 'LIVE. A wipe deletes the listed volumes and powers off. Use Find My to erase the macOS system disk.'
      : 'LIVE. A wipe destroys the disk-encryption keys.';
  } else {
    cls = 'mode-dry';
    text = 'DRY-RUN. A wipe is only simulated on this laptop. Switch it to live mode once testing passes.';
  }
  return el('div', { class: `mode ${cls}`, text });
}

function checksList(d) {
  const h = d.health;
  if (!h || !Array.isArray(h.checks)) return null;
  const items = h.checks.map((c) => el('li', { class: c.ok ? 'ok' : 'bad' }, el('span', { class: 'mark', text: c.ok ? '✓' : '✗' }), ` ${c.name}: `, el('span', { class: 'muted', text: c.detail || '' })));
  const warns = (h.warnings || []).map((w) => el('li', { class: 'warn' }, el('span', { class: 'mark', text: '!' }), ' ', w));
  const box = el('details', { class: 'checks', open: openChecks.has(d.id) },
    el('summary', { text: `Readiness checks (${ago(h.checked_at)})${warns.length ? `, ${warns.length} warning(s)` : ''}` }),
    el('ul', {}, items, warns));
  box.addEventListener('toggle', () => (box.open ? openChecks.add(d.id) : openChecks.delete(d.id)));
  return box;
}

function renderDevice(d) {
  const online = isOnline(d);
  const active = state.commands.find((c) => c.device_id === d.id && ACTIVE.has(c.status));
  const seen = [`Seen ${ago(d.last_seen)}`, d.last_ip, d.last_location].filter(Boolean).join(' · ');
  const meta = [PLATFORM[d.platform] || d.platform, d.hostname, d.agent_version && `agent ${d.agent_version}`].filter(Boolean).join(' · ');

  let activeBlock = null;
  if (active) {
    activeBlock = el('div', { class: `active ${active.cmd === 'wipe' ? 'active-wipe' : ''}` },
      el('strong', { text: active.cmd === 'wipe' ? 'Wipe: ' : 'Ping: ' }),
      statusText(active, d),
      (active.status === 'armed' || active.status === 'queued')
        ? el('div', {}, el('button', { class: 'btn small-btn', type: 'button', onclick: () => cancelCommand(active.id) }, `Cancel ${active.cmd}`))
        : null);
  }

  return el('article', { class: 'card device' },
    el('div', { class: 'row' },
      el('h2', { text: d.name }),
      el('span', { class: `pill ${online ? 'online' : 'offline'}`, text: online ? 'Online' : 'Offline' })),
    el('p', { class: 'muted small', text: seen }),
    meta ? el('p', { class: 'muted small', text: meta }) : null,
    modeBlock(d),
    checksList(d),
    activeBlock,
    el('div', { class: 'actions' },
      el('button', { class: 'btn', type: 'button', onclick: () => openPing(d.id) }, 'Send test ping'),
      el('button', { class: 'btn danger', type: 'button', disabled: active && active.cmd === 'wipe' ? true : null, onclick: () => openWipe(d.id) }, 'Wipe…')),
    el('div', { class: 'remove-row' },
      el('button', { class: 'link small', type: 'button', onclick: () => removeDevice(d) }, 'Remove from server')));
}

async function removeDevice(d) {
  const ok = window.confirm(`Remove "${d.name}" from the server?\n\nThis does NOT wipe the laptop. It only forgets it here: you will no longer be able to send it commands until you re-enroll it. Any pending command for it is dropped.`);
  if (!ok) return;
  try {
    await api('/api/device/remove', { device_id: d.id });
  } catch (ex) {
    alert(ex.message);
  }
  await refresh().catch(() => {});
}

function renderHistory() {
  const list = $('history');
  list.replaceChildren();
  const done = state.commands.filter((c) => !ACTIVE.has(c.status)).slice(0, 15);
  $('history-empty').hidden = done.length > 0;
  for (const c of done) {
    const d = deviceById(c.device_id);
    list.append(el('li', { class: `h-${c.status}` },
      el('div', {}, el('strong', { text: `${c.cmd} → ${d ? d.name : c.device_id.slice(0, 8)}` }), el('span', { class: 'muted small', text: ` ${clock(c.updated_at)}` })),
      el('div', { class: 'small' }, statusText(c, d)),
      c.detail ? el('div', { class: 'muted small detail', text: c.detail }) : null));
  }
  const pf = state.security.password_failures_24h;
  if (pf > 0) list.append(el('li', { class: 'muted small', text: `${pf} failed password attempt(s) on this page in the last 24 h.` }));
}

function renderSecurity() {
  const fails = state.security.code_failures;
  const b = $('security-banner');
  if (!fails.length) {
    b.hidden = true;
    return;
  }
  b.hidden = false;
  b.textContent = `Warning: in the last 7 days someone entered your correct owner password with a wrong code ${fails.length} time(s) (latest ${clock(fails[0].at)} from ${fails[0].ip}). If that was not you, your owner password has leaked: rotate it (see docs/02-server-setup.md).`;
}

function render() {
  $('logout').hidden = false;
  $('session-left').textContent = `session ${mmss(state.session_expires_at - serverNow())}`;
  $('view-login').hidden = true;
  $('view-main').hidden = false;
  const box = $('devices');
  box.replaceChildren(...state.devices.map(renderDevice));
  $('no-devices').hidden = state.devices.length > 0;
  renderSecurity();
  renderHistory();
}

// ------------------------------------------------------------ data refresh

async function refresh() {
  const t0 = Date.now();
  state = await api('/api/state');
  clockOffset = state.now - Math.round((t0 + Date.now()) / 2);
  render();
  const busy = state.commands.some((c) => ACTIVE.has(c.status));
  schedulePoll(busy ? 3000 : 20000);
}

function schedulePoll(ms) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(() => refresh().catch(() => schedulePoll(10000)), ms);
}

function showLogin(message) {
  clearTimeout(pollTimer);
  state = null;
  closeSheet();
  $('logout').hidden = true;
  $('view-main').hidden = true;
  $('view-login').hidden = false;
  const err = $('login-error');
  err.hidden = !message;
  err.textContent = message || '';
}

// ------------------------------------------------------------------- sheet

function openSheet(title, ...body) {
  $('sheet-title').textContent = title;
  $('sheet-body').replaceChildren(...body);
  $('sheet-backdrop').hidden = false;
  document.body.classList.add('sheet-open');
}

function closeSheet() {
  if (sheetArmed) {
    const id = sheetArmed;
    sheetArmed = null;
    api('/api/cancel', { command_id: id }).catch(() => {}).finally(() => state && refresh().catch(() => {}));
  }
  $('sheet-backdrop').hidden = true;
  $('sheet-body').replaceChildren();
  document.body.classList.remove('sheet-open');
}

function passphraseField(id) {
  return el('label', {}, 'Wipe passphrase',
    el('input', { id, type: 'password', autocomplete: 'off', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', required: true }));
}

function errorLine() {
  return el('p', { class: 'error', role: 'alert', hidden: true });
}

function setError(node, msg) {
  node.hidden = !msg;
  node.textContent = msg || '';
}

function busy(button, label) {
  const old = button.textContent;
  button.disabled = true;
  button.textContent = label;
  return () => {
    button.disabled = false;
    button.textContent = old;
  };
}

// ------------------------------------------------------------------- ping

function openPing(deviceId) {
  const d = deviceById(deviceId);
  const err = errorLine();
  const send = el('button', { class: 'btn primary', type: 'submit' }, 'Send ping');
  const form = el('form', { onsubmit: async (e) => {
    e.preventDefault();
    setError(err, '');
    const done = busy(send, 'Signing…');
    try {
      const key = await keyFor($('ping-pass').value, d);
      const armed = await api('/api/arm', { device_id: d.id, cmd: 'ping' });
      const mac = await signCommand(key, d, armed);
      await api('/api/confirm', { command_id: armed.command_id, mac });
      closeSheet();
      await refresh();
    } catch (ex) {
      setError(err, ex.message);
      done();
    }
  } },
  el('p', { text: `Sends a harmless test command to ${d.name}, signed with your wipe passphrase. Proves the passphrase, server and agent all work. Nothing is erased.` }),
  passphraseField('ping-pass'),
  err,
  el('div', { class: 'actions' }, send, el('button', { class: 'btn', type: 'button', onclick: closeSheet }, 'Close')));
  openSheet(`Test ping: ${d.name}`, form);
  $('ping-pass').focus();
}

// ------------------------------------------------------------------- wipe

function openWipe(deviceId) {
  const d = deviceById(deviceId);
  const h = d.health || {};
  const err = errorLine();
  const armBtn = el('button', { class: 'btn danger', type: 'button' }, 'Arm wipe');
  const bullets = el('ul', { class: 'warnlist' },
    el('li', {}, d.platform === 'macos'
      ? `On macOS this deletes the encrypted volumes you listed and powers ${d.name} off. Erasing the system disk needs Find My (see the docs).`
      : `This destroys the disk-encryption keys on ${d.name}. Everything on it becomes permanently unreadable, to you as well. Make sure you have backups.`),
    el('li', { text: `If ${d.name} is offline or switched off, the wipe waits on the server and runs only when it next connects. Until then, disk encryption is what protects your data.` }),
    el('li', { text: `Two steps: arm it now, then type the laptop's name and your wipe passphrase to release it. After release you have ${state.config.wipe_grace_seconds} s to cancel.` }),
    h.mode !== 'live' ? el('li', { class: 'strong', text: `${d.name} is in DRY-RUN mode: the agent will only report what it would have done.` }) : null,
    h.ready === false ? el('li', { class: 'strong', text: 'The agent reported problems in its readiness checks, so the wipe may fail. Check them first.' }) : null);

  armBtn.addEventListener('click', async () => {
    setError(err, '');
    const done = busy(armBtn, 'Arming…');
    try {
      const armed = await api('/api/arm', { device_id: d.id, cmd: 'wipe' });
      sheetArmed = armed.command_id;
      showWipeConfirm(d, armed);
    } catch (ex) {
      setError(err, ex.message);
      done();
    }
  });
  openSheet(`Wipe ${d.name}?`, bullets, err,
    el('div', { class: 'actions' }, armBtn, el('button', { class: 'btn', type: 'button', onclick: closeSheet }, 'Back')));
}

function showWipeConfirm(d, armed) {
  const err = errorLine();
  const nameInput = el('input', { id: 'wipe-name', type: 'text', autocomplete: 'off', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', placeholder: d.name });
  const release = el('button', { class: 'btn danger solid', type: 'submit', disabled: true }, 'Release wipe');
  nameInput.addEventListener('input', () => {
    release.disabled = nameInput.value.trim() !== d.name;
  });
  const form = el('form', { onsubmit: async (e) => {
    e.preventDefault();
    if (nameInput.value.trim() !== d.name) return;
    setError(err, '');
    const done = busy(release, 'Signing…');
    try {
      const key = await keyFor($('wipe-pass').value, d);
      const mac = await signCommand(key, d, armed);
      await api('/api/confirm', { command_id: armed.command_id, mac });
      sheetArmed = null; // queued now: closing the sheet must not cancel it
      closeSheet();
      await refresh();
    } catch (ex) {
      setError(err, ex.message);
      done();
      release.disabled = nameInput.value.trim() !== d.name;
    }
  } },
  el('p', { class: 'armed-line' }, el('strong', { text: 'ARMED. ' }), countdown(armed.arm_expires_at, 'Expires in ', '.')),
  el('label', {}, 'Type the laptop name to confirm: ', el('strong', { class: 'selectable', text: d.name }), nameInput),
  passphraseField('wipe-pass'),
  err,
  el('div', { class: 'actions' }, release, el('button', { class: 'btn', type: 'button', onclick: closeSheet }, 'Disarm')));
  openSheet(`Confirm wipe: ${d.name}`, form);
  nameInput.focus();
}

async function cancelCommand(id) {
  try {
    await api('/api/cancel', { command_id: id });
  } catch (ex) {
    alert(ex.message);
  }
  await refresh().catch(() => {});
}

// --------------------------------------------------------------- enrollment

async function createEnrollCode() {
  const btn = $('enroll-btn');
  const done = busy(btn, 'Creating…');
  try {
    const r = await api('/api/enroll-code', {});
    $('enroll-out').hidden = false;
    $('enroll-code').textContent = r.code;
    $('enroll-exp').replaceChildren(countdown(r.expires_at, '(expires in ', ')'));
    $('enroll-cmd').textContent = `python3 killswitch_agent.py enroll \\\n  --server ${location.origin} \\\n  --code ${r.code} \\\n  --name "My laptop" \\\n  --target <encrypted device, see docs>`;
  } catch (ex) {
    alert(ex.message);
  } finally {
    done();
  }
}

// --------------------------------------------------------------------- boot

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('login-submit');
  const done = busy(btn, 'Signing in…');
  setError($('login-error'), '');
  try {
    await api('/api/login', { password: $('login-password').value, code: $('login-code').value });
    $('login-password').value = '';
    $('login-code').value = '';
    await refresh();
  } catch (ex) {
    setError($('login-error'), ex.message);
  } finally {
    done();
  }
});

$('logout').addEventListener('click', async () => {
  await api('/api/logout', {}).catch(() => {});
  showLogin('Signed out.');
});

$('enroll-btn').addEventListener('click', createEnrollCode);
$('sheet-backdrop').addEventListener('click', (e) => {
  if (e.target === $('sheet-backdrop')) closeSheet();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !$('sheet-backdrop').hidden) closeSheet();
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state) refresh().catch(() => {});
});

refresh().catch(() => showLogin(''));
