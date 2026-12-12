# Threat model and honest limitations

## What it is

A **manual** remote trigger that destroys your laptop's disk-encryption key material,
so the data becomes permanently unreadable. It is not a tracker and not an alarm.
Nothing in it is automatic, and it contains no AI or ML anywhere: it is plain
deterministic code.

## The core limitation

**The wipe only happens if the laptop runs the agent and reaches the internet after
you send it.** If the laptop is off, asleep, offline, in a Faraday bag, or booted from
a USB stick, the signal waits on the server, possibly forever. In all those cases your
protection is the **disk encryption** plus whatever is needed to unlock it at boot.
That is why [step 1](01-full-disk-encryption.md) is encryption with a pre-boot
password or PIN.

When the wipe does land, it adds real protection in these situations:

| Situation | Encryption alone | + Killswitch wipe |
|---|---|---|
| Stolen while off or locked, thief doesn't know your password or PIN | protected | (same) |
| Stolen while **unlocked / logged in** | exposed | protected once it checks in: keys erased, powered off |
| Thief **learns your password** (shoulder-surfing, a note in the bag) | exposed | protected if the wipe lands before they use it |
| TPM-only auto-unlock (no PIN) + a future login-screen or TPM attack | exposed | protected if the wipe lands first |
| Laptop never goes online again | protected only by encryption | nothing added |

## Guarantees about not wiping by accident

- **No automatic triggers.** The code has no timeout, dead-man switch, missed-check-in
  rule, geofence or tamper trigger. Network loss, server errors, malformed replies,
  crashes: all mean "do nothing". Tests cover these.
- **One code path wipes:** `Agent.execute_wipe()`. It is reached only from a
  server-delivered command whose HMAC-SHA256 signature verifies with the key on the
  laptop.
- **New laptops start in DRY-RUN**, and leave it only through `set-mode live` on the
  laptop itself (typed confirmation). The phone always shows which mode each laptop
  is in.
- **On the phone:** sign-in (password + TOTP) → **Arm** → type the laptop's exact name
  + wipe passphrase → **Release** → 30 s cancel window (and cancellable until the
  laptop picks it up). A stray tap can't get through that.
- The phone checks the passphrase against the laptop's check value **before** sending,
  so a typo is not silently rejected later.

## Who can send a wipe

A wipe needs a signature made with a key derived (PBKDF2-SHA256, 600k rounds, per-laptop
random salt) from your **wipe passphrase**. The signature covers
`device id | command id | command | issued-at`, so it can't be moved to another
laptop, turned from "ping" into "wipe", or replayed:

- the laptop remembers every command id it has handled;
- re-enrolling makes a new salt, so old signatures die;
- switching to live mode rejects any wipe signed **before** the switch. This stops
  a captured dry-run test from being replayed later.

| Attacker has… | Can they wipe your laptop? | Can they block a wipe? |
|---|---|---|
| Your server URL only | No | No |
| Your owner password + TOTP (a full session) | **No** (no passphrase) | Yes: cancel it before delivery, or remove the laptop |
| A copy of the database (backup leak, D1 read access) | **No** | No |
| Network position between laptop and server | No (TLS, and signatures) | Yes (drop traffic) |
| **Control of your Cloudflare account / the Worker's code** | Only after you next type your passphrase into the page they serve, which they could capture | Yes |
| Root on the stolen, running laptop | Could read the key, but it is only good for wiping that same laptop | Yes: kill the agent or cut the network |

So: protect the Cloudflare account like a bank account (passkey or 2FA), keep the wipe
passphrase unique, and remember that the server is trusted to **deliver** commands,
never to **authorize** them.

**Offline guessing.** Someone holding the database (salt + check value + signed
commands) can try to guess the wipe passphrase offline. At 600k PBKDF2 rounds a
5-6 random-word passphrase is far out of reach; a short or reused one is not. That is
why enrollment requires 20+ characters.

## What "destroy the key" means on each OS

### Linux (LUKS1/LUKS2): strongest
`cryptsetup luksErase --batch-mode` overwrites every keyslot. The volume key exists
nowhere on disk afterwards; the agent verifies that 0 keyslots remain. The running
system keeps the key in RAM (the disk stays readable while it runs), so the agent
powers off immediately (`systemctl poweroff --force --force`, falling back to the
kernel's emergency power-off).

Caveats:
- **SSDs** may keep old copies of overwritten blocks in spare flash. A keyslot copy is
  itself encrypted with your passphrase (argon2id/PBKDF2), so recovering one needs
  lab work **and** your passphrase.
- **LUKS header backups** made earlier can restore everything with your passphrase.
- **Hardware-OPAL LUKS2** (an opt-in feature in cryptsetup 2.7+) takes a different
  erase path that wants the OPAL admin PIN; the agent cannot supply it. Plain
  software LUKS (the default everywhere) is unaffected.

### Windows (BitLocker): strong, with caveats
Windows has no supported "destroy the volume key" call for a running system drive. The
agent does the closest equivalent through the official BitLocker WMI interface:

1. add one new random 48-digit recovery password that is never displayed, logged or
   stored;
2. re-enable protection if it was suspended (removes any clear key);
3. delete **every other** protector: TPM, TPM+PIN, startup keys, old recovery
   passwords (including the one backed up to your Microsoft account);
4. shut down.

The volume key is then wrapped only by a 128-bit secret that nobody has. Next boot
shows the BitLocker recovery screen, and no key you own opens it.

Caveats:
- As with LUKS, old metadata copies may survive in SSD spare flash. They would also
  need the old protector's secret, e.g. your escrowed recovery key.
- **Check in a VM (testing stage 4)** that Windows does not back up the new recovery
  password to your Microsoft account / Entra ID on your setup. If it did, whoever
  controls that account could undo the wipe.
- The PowerShell was syntax-checked and partly exercised, but the BitLocker calls
  themselves can only run on Windows: do stages 3 and 4 of the testing guide.

### macOS: no script can destroy the system key
macOS offers no supported command-line way to destroy the FileVault key of the startup
disk. Apple's **Find My → Erase This Device** does exactly that, by Secure Enclave key
erasure on Apple silicon / T2, and it is free, manual-only and queued until online,
like this project. Use it for the system disk. The agent on a Mac:

- deletes encrypted, role-less APFS volumes you list (it refuses System, Data, Preboot,
  Recovery and VM volumes and anything mounted at `/`), which destroys their keys;
- powers off, so FileVault locks again and the key leaves RAM.

This backend is the least tested (logic tested with simulated `diskutil` output). Run
testing stage 3 on a Mac before relying on it.

## Other things to know

- **It is permanent for you too.** Keep encrypted, off-laptop backups.
- **Location** shown on the page is Cloudflare's estimate for the laptop's public IP,
  not GPS. The IP itself may be useful to the police.
- **Admin rights matter.** If you use an admin account day to day and the laptop is
  stolen unlocked, the thief can stop the agent with one UAC click or `sudo` and your
  password. Prefer a standard account; lock the screen quickly.
- **Sleep vs. off.** Asleep, the disk key is in RAM. Shut down or hibernate when you
  travel.
- **Check-in interval** (60 s default) is the worst-case delay once the laptop is
  online. Shorter intervals cost a little battery and server quota.
