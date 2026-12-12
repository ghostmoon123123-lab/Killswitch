# 2. Server setup (Cloudflare Workers, free)

The server is a small Cloudflare Worker with a D1 (SQLite) database. It holds commands
until your laptop checks in and serves the phone page. Cloudflare's free plan covers
it with a lot of room to spare:

| Free-plan limit | This project uses (one laptop, 60 s check-ins) |
|---|---|
| 100,000 requests/day | ~1,500 |
| D1: 100,000 row writes/day | ~1,500 |
| 10 ms CPU per request | well under; the login's password hash is kept cheap on purpose |

You get HTTPS, a public URL (`https://killswitch.<you>.workers.dev`) and no machine to
patch. Other hosts would work too (the Worker is ~570 lines of plain JavaScript), but
this guide uses Cloudflare.

## Before you start

- A Cloudflare account (free). **Protect it with a passkey or 2FA.** Whoever controls
  the account can change the page your phone loads, and so could capture your wipe
  passphrase the next time you type it (see [threat model](threat-model.md)).
- Node.js 18 or newer on any computer (it does not have to be the laptop).

## Deploy

```sh
cd server
npm install                                   # installs wrangler (Cloudflare's CLI) locally
npx wrangler login                            # opens a browser to authorize

npx wrangler d1 create killswitch             # prints a database_id
#   -> paste that id into wrangler.toml, replacing 00000000-0000-0000-0000-000000000000

npx wrangler d1 migrations apply killswitch --remote

node tools/make-secrets.mjs                   # generates your owner password + TOTP key
npx wrangler secret put OWNER_PASSWORD_HASH   # paste the pbkdf2-sha256$... line it printed
npx wrangler secret put TOTP_SECRET           # paste the 32-character setup key

npx wrangler deploy                           # prints https://killswitch.<you>.workers.dev
```

`make-secrets.mjs` prints things you need to save. Nothing is sent anywhere.

1. **Owner password**, random by default. Save it in your password manager. To choose
   your own (16+ characters), run it with `--password`.
2. **TOTP setup key**. Add it to an authenticator app (Apple Passwords, Google
   Authenticator, 1Password, Aegis…) via "enter setup key". Also keep a copy
   somewhere you can reach **without your phone** (your password manager is fine).
   If the phone is stolen along with the laptop, you'll be signing in from a
   borrowed device.

Open the printed URL, sign in, and you should see "No laptops enrolled yet."

## Settings

In `wrangler.toml` under `[vars]`; run `npx wrangler deploy` again after changing them.

| Variable | Default | Meaning |
|---|---|---|
| `ARM_WINDOW_SECONDS` | 300 | After you tap **Arm**, how long you have to confirm |
| `WIPE_GRACE_SECONDS` | 30 | After you confirm, the wipe is held this long so you can cancel a mistake. After that it stays cancellable until the laptop actually picks it up |
| `SESSION_MINUTES` | 15 | Phone sign-in lifetime |

## How the login is protected

- Password **and** a 6-digit TOTP code. Each code works once.
- 10 failed attempts from one network blocks that network for 15 minutes. There is
  deliberately **no global lockout** for wrong passwords: a stranger hammering your
  URL must not be able to lock you out at the moment you need it.
- A wrong code after a **correct** password means someone has your password. The
  page then shows a red warning and, after 5 of those, code entry pauses for 15
  minutes.
- Sessions are an `HttpOnly; Secure; SameSite=Strict` cookie, and every state-changing
  request must come from the page's own origin.
- Even a fully signed-in attacker **cannot send a wipe** without your wipe passphrase.
  Commands are signed on the phone, and the server can't create a signature.

## Maintenance

```sh
npx wrangler tail                                    # live server logs
npx wrangler d1 execute killswitch --remote --command "SELECT name, last_seen FROM devices"
```

**Rotate the owner password or TOTP key** (do this at once if the page ever shows the
"correct password, wrong code" warning): run `node tools/make-secrets.mjs` again and
`npx wrangler secret put` both values. Secrets take effect immediately; no redeploy
needed.

**Custom domain (optional):** Workers & Pages → your Worker → Settings → Domains &
Routes. If you also put Cloudflare Access in front of it, exclude `/api/agent/*`,
or the laptop can no longer check in.

## Local testing (optional)

```sh
cd server
node tools/make-secrets.mjs --dev-vars          # throwaway secrets for local use only
npx wrangler d1 migrations apply killswitch --local
npx wrangler dev                                # http://localhost:8787
# API tests, against a fresh local database, in another terminal:
KS_URL=http://127.0.0.1:8787 KS_PASSWORD='...' KS_TOTP_SECRET='...' npm test
```

(Run `npx wrangler dev --var WIPE_GRACE_SECONDS:3` for the tests so they don't wait
30 seconds.) The agent accepts `http://localhost` / `http://127.0.0.1` for this;
anything else must be `https://`.

Next: [3. Install the agent](03-agent-install.md)
