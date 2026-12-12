# 4. Using it from your phone

The trigger is the Worker's own web page. There is no app to install; it works in any
modern browser.

## Put it on your home screen

- **iPhone (Safari):** open `https://killswitch.<you>.workers.dev` → Share →
  **Add to Home Screen**.
- **Android (Chrome):** open the URL → ⋮ → **Add to Home screen** / **Install app**.

It opens full-screen like an app. Let your password manager save the owner password
for that URL.

Also write the URL down somewhere you'll have **without this phone**. If the phone
goes in the same bag as the laptop, you'll be doing this from a friend's phone or a
library computer. You'll need the URL, the owner password, your TOTP key (or a backup
authenticator) and the wipe passphrase.

## What you see

Each laptop gets a card:

- **Online / Offline**, last check-in time, the IP address it last checked in from and
  Cloudflare's rough location for it. (That location is where the laptop's internet
  connection appears to be, not GPS.)
- **Mode banner:**
  - **LIVE** (red): a wipe really destroys the keys.
  - **DRY-RUN** (amber): a wipe is only simulated.
  - **NOT READY**: the agent's own checks failed, e.g. the target is missing, it's
    not running as root, or the disk is not fully encrypted. Open **Readiness checks**
    for details and warnings.
- **Send test ping:** a harmless signed command. The laptop answers "pong" with its
  current readiness. Use it to check that the passphrase, the server and the agent
  all work.
- **Wipe…**

## Sending a wipe

1. **Wipe…** shows what will happen. Read it, then **Arm wipe**.
2. **Armed.** You now have 5 minutes. Type the laptop's **name exactly** (the
   *Release wipe* button stays disabled until it matches) and your **wipe
   passphrase**.
3. **Release wipe.** Your phone derives the key from the passphrase and checks it
   against a check value from the laptop. A typo is caught right there, so you never
   send a wipe the laptop would reject. Then it signs the command and sends only the
   signature.
4. **Queued.** For 30 s (configurable) it is held back so you can **Cancel**. After
   that it waits for the laptop's next check-in, and you can still cancel until the
   laptop picks it up.
5. **Delivered → executing → WIPE DONE.** The agent reports right before and right
   after destroying the keys, then powers off. If it stays at "executing", the laptop
   most likely powered off before it could send the final report.

Closing the sheet or tapping **Disarm** before releasing cancels the armed wipe.

## If the laptop is offline or off

The wipe **waits on the server** as "Queued. Waiting for <name> to check in" for as
long as it takes. There is no expiry and no automatic anything. It runs the next
time the agent gets online (within one check-in interval of the laptop reaching the
internet). If the laptop never comes online again, the wipe never runs, and **disk
encryption is what protects your data**. That is why step 1 of this project is
encryption, not this page.

A thief who knows about this can keep the laptop offline (no Wi-Fi, Faraday bag) or
boot another OS. The agent can't run in either case. Your data is then exactly as
safe as your disk encryption and its boot-time password or PIN.

## Statuses in "Recent activity"

| Status | Meaning |
|---|---|
| Pong | Ping answered; the agent verified your signature |
| Dry-run finished | Wipe verified; nothing erased; the detail lists exactly what live mode would do |
| WIPE DONE | Key material destroyed (detail says what was verified, e.g. "0 keyslots remain") |
| FAILED | The agent tried, but something did not complete (details included). It powered off anyway |
| Rejected | The laptop refused the command: bad signature, or a command older than when live mode was switched on |
| Cancelled / Expired | Never reached the laptop |

Next: [5. Test it safely](05-safe-testing.md)
