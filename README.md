# Killswitch

A manual, remote anti-theft kill switch for **your own laptop**. From your phone you
send a signed command; the next time the laptop checks in, it **destroys its
disk-encryption key material** and powers off. Everything on the disk becomes
permanently unreadable in seconds, with no file-by-file overwrite needed.

Plain software, small and auditable: a ~570-line Cloudflare Worker, a static phone
page, and a single-file Python agent that uses only the standard library. No AI or ML
anywhere, and no automatic triggers of any kind.

```
  phone page ──HTTPS──▶  your server (Cloudflare Worker + D1, free)  ◀──HTTPS── laptop agent
  signs the command      stores + relays it; cannot forge one           checks in every 60 s,
  with your wipe                                                        verifies the signature,
  passphrase                                                            erases keys, powers off
```

## Read this first (the honest part)

- **Full-disk encryption is the real protection.** If the laptop is offline, off, or
  never connects again, **the wipe just waits on the server and never lands.** Your
  data is then exactly as safe as your encryption and its boot password or PIN. Set
  that up first: [docs/01-full-disk-encryption.md](docs/01-full-disk-encryption.md).
- **It fires only when you deliberately send it.** No timeouts, no dead-man switch, no
  "missed check-ins" rule. To fire, you sign in (password + TOTP), **arm**, type the
  laptop's exact name + your wipe passphrase, **release**, and a 30-second cancel
  window still follows. New laptops start in **dry-run** until you switch them to
  live on the laptop itself.
- **What gets destroyed depends on the OS:**
  - **Linux / LUKS:** every keyslot is erased; strongest.
  - **Windows / BitLocker:** all protectors are replaced by one random recovery key
    that is never shown or stored. Shut down, and no key you own opens it.
  - **macOS:** no script can destroy the FileVault system key, so use **Find My →
    Erase This Device** for that. The agent powers the Mac off (re-locking FileVault)
    and deletes any extra encrypted volumes you list.
- **It is permanent for you too.** Have encrypted backups off the laptop.
- Testing status: Linux erase was tested end to end on real LUKS containers. The
  Windows and macOS logic is tested with simulated output, and the BitLocker
  PowerShell is syntax-checked and partly exercised. **Do the dummy-data tests in
  [docs/05-safe-testing.md](docs/05-safe-testing.md) on your OS before trusting it.**

Full details: [docs/threat-model.md](docs/threat-model.md).

## Setup, in order

1. [Full-disk encryption](docs/01-full-disk-encryption.md): verify or enable it for
   your OS.
2. [Server](docs/02-server-setup.md): deploy the Worker to Cloudflare's free tier
   (~10 minutes).
3. [Agent](docs/03-agent-install.md): install on the laptop and enroll; it starts in
   dry-run.
4. [Phone](docs/04-phone-trigger.md): add the page to your home screen; how to send,
   cancel, and read statuses.
5. [Safe testing](docs/05-safe-testing.md): dry-run → offline queue → real wipe of
   dummy data → full rehearsal in a VM → go live.

## Security design in one screen

- **Commands are signed on the phone.** Your wipe passphrase → PBKDF2-SHA256 (600k
  rounds, per-laptop salt) → HMAC key. The phone signs
  `device | command id | command | time`; the laptop verifies with its copy of the
  key. The server never sees the passphrase or key, so a leaked database or a server
  bug cannot produce a wipe.
- **Replay-proof:** the laptop remembers handled command ids, re-enrolling rotates the
  key, and going live rejects anything signed before the switch.
- **Owner sign-in:** password + one-time TOTP code, per-network throttling (no global
  lockout a stranger could use against you), `HttpOnly; Secure; SameSite=Strict`
  session cookie, origin checks, strict CSP. The page loads nothing from third
  parties.
- **The agent** runs as root/SYSTEM but only makes outbound HTTPS requests to your
  server (no listening ports, no redirects followed). It reports a readiness check
  that the phone shows (LIVE / DRY-RUN / NOT READY).

The one thing to guard: **your Cloudflare account.** Whoever controls it can change the
page your phone runs and capture your passphrase the next time you type it. Use a
passkey or 2FA.

## Repository layout

```
server/                 Cloudflare Worker (API + phone page)
  src/index.js          the whole server
  public/               phone page: index.html, app.js (signing), style.css, icons
  migrations/           D1 schema
  tools/make-secrets.mjs  generates owner password hash + TOTP secret
  test/api.test.mjs     end-to-end API tests (against `wrangler dev`)
agent/
  killswitch_agent.py   the laptop agent (Linux LUKS / Windows BitLocker / macOS)
  install/              systemd, launchd and Task Scheduler installers
  tests/test_agent.py   unit tests, incl. real luksErase on dummy LUKS containers
docs/                   setup, testing and threat model
```

## Running the tests

```sh
python3 -m unittest discover -s agent/tests -v     # 34 tests; LUKS tests need cryptsetup, no root
cd server && npm install && npm test               # needs `wrangler dev` running, see docs/02
```
