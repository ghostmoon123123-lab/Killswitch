# 1. Full-disk encryption first

Encryption is the real protection. The kill switch only works on top of it, so set
this up before you install anything else.

- **If the laptop is stolen while off or locked**, encryption alone protects your
  data, whether or not the wipe ever arrives.
- **The kill switch adds protection for three cases:** the laptop is stolen while
  it is unlocked, the thief learns your password (shoulder-surfing, a sticky note),
  or someone finds a way around the lock screen later. In those cases destroying
  the key turns "encrypted" into "permanently unreadable."
- **The wipe only means something if the disk is encrypted.** It destroys the key,
  so if there is no key, it achieves nothing.

The encryption is only as strong as what unlocks it at boot. A disk that unlocks
itself (TPM-only on Windows or Linux) boots a stolen laptop straight to the login
screen, and the data is then protected by the login screen alone. Each section
below says how to require a PIN or password before the OS starts.

Do the steps for your OS, then do the "everyone" checklist at the end.

---

## macOS (FileVault)

### Check

```sh
fdesetup status                 # want: "FileVault is On."
uname -m                        # arm64 = Apple silicon
system_profiler SPiBridgeDataType | grep -i "model name"   # Intel Macs: "Apple T2" means a T2 chip
```

You can also check in System Settings → Privacy & Security → FileVault.

### Enable

1. System Settings → Privacy & Security → FileVault → **Turn On…**
2. Choose how to recover. "Create a recovery key and do not use my iCloud account"
   keeps your Apple Account from being a way to unlock the disk. Store the key in
   your password manager, **not** on the Mac.
3. Leave the Mac on power until encryption finishes. On Apple silicon and T2 Macs
   this is near-instant because the storage is already hardware-encrypted.
   FileVault adds the requirement for your password.

### Turn on Find My Mac: this is the macOS kill switch for the system disk

macOS does not let a script destroy the FileVault key of the startup disk, so the
Killswitch agent cannot do it (details in the threat model). Apple's **Find My →
Erase This Device** can. On Apple silicon and T2 Macs it is a cryptographic erase
by the Secure Enclave, and it also keeps Activation Lock on. Like this project, it
is manual and waits until the Mac is online.

- System Settings → *your name* → iCloud → **Find My Mac: On**.
- To use it: icloud.com/find (any browser) or the Find My app → your Mac → **Erase
  This Device**.

On a Mac, the Killswitch agent complements Find My. It powers the Mac off on your
signal, so FileVault locks again and the key leaves memory, and it can delete extra
encrypted APFS volumes that you keep sensitive data on.

### Harden

- System Settings → Lock Screen → require password **Immediately** after sleep or
  screen saver.
- Use a strong login password. On a FileVault Mac it *is* the disk password.

---

## Windows (BitLocker / Device Encryption)

### Check

In an **elevated** PowerShell or Command Prompt:

```powershell
manage-bde -status C:
```

| Line | You want | Notes |
|---|---|---|
| Conversion Status | `Fully Encrypted` (or `Used Space Only Encrypted`) | anything else: not done yet |
| Protection Status | `Protection On` | `Off` with Fully Encrypted means **suspended**: the key sits in the clear on the disk. Run `manage-bde -protectors -enable C:` |
| Key Protectors | `TPM And PIN` + `Numerical Password` | `TPM` alone works, but see "pre-boot PIN" below |
| Encryption Method | `XTS-AES 128/256` | "Hardware Encryption" means it relies on the SSD's own encryption. Prefer software BitLocker |

### Enable

- **Windows 11/10 Pro, Enterprise, Education:** Control Panel → System and Security →
  BitLocker Drive Encryption → **Turn on BitLocker** for C:. Choose **Encrypt entire
  drive** if the laptop already had data on it, so old deleted files in free space
  get encrypted too.
- **Windows Home:** Settings → Privacy & security → **Device encryption** → On (only
  on supported hardware, and it needs a Microsoft account sign-in). If that page
  does not exist, Home cannot encrypt the system drive with BitLocker. Upgrade to
  Pro; the agent needs BitLocker.

Where your recovery key is kept: account.microsoft.com/devices/recoverykey (Device
Encryption backs it up there automatically). Anyone with access to that account can
unlock the disk, so protect the account with a passkey or 2FA. After a Killswitch
wipe, that saved key no longer works, because its protector is deleted. Testing
confirms this (see [05-safe-testing.md](05-safe-testing.md)).

### Pre-boot PIN (strongly recommended; Pro and higher)

With TPM-only BitLocker, a powered-off laptop unlocks itself at boot and shows the
Windows login. A PIN makes the disk unreadable until someone types it.

1. Run `gpedit.msc`, then go to Computer Configuration → Administrative Templates →
   Windows Components → BitLocker Drive Encryption → Operating System Drives →
   **Require additional authentication at startup** → Enabled → "Configure TPM
   startup PIN: **Require startup PIN with TPM**".
2. Elevated: `manage-bde -protectors -add C: -TPMAndPIN`. It asks for the PIN and
   replaces the TPM-only protector.
3. Reboot to check that it asks for the PIN.

### Harden

- Use a **standard (non-admin) account** day to day. If the laptop is stolen
  unlocked, a thief can't stop the agent with a single "Yes" on a UAC prompt.
- Prefer **Shut down** or **Hibernate** to Sleep when you travel.

---

## Linux (LUKS)

### Check

```sh
lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS
```

You want a partition with `FSTYPE crypto_LUKS` whose child (`TYPE crypt`, perhaps
with LVM below it) holds `/`. For example:

```
nvme0n1p3            part  crypto_LUKS
└─dm_crypt-0         crypt LVM2_member
  └─ubuntu--vg-root  lvm   ext4        /
```

Then:

```sh
sudo cryptsetup luksDump /dev/nvme0n1p3 | head -20   # Version: 2 is ideal; 1 also works
swapon --show                                         # swap should be inside the encrypted volume, or zram
```

The agent's `detect` command does this for you and marks the partition that holds
your system disk: `sudo killswitch-agent detect`.

### Enable

There is no safe one-click way to encrypt an existing Linux install in place. The
reliable path is:

1. Back everything up.
2. Reinstall with encryption on:
   - **Ubuntu:** "Advanced features" → "Use LVM and encryption".
   - **Fedora:** tick "Encrypt my data".
   - **Debian:** "Guided – use entire disk and set up encrypted LVM".
3. Restore your files.

(`cryptsetup reencrypt --encrypt` can convert in place from a live USB. It works,
but a power cut in the middle can cost you the disk, so back up first and only do
it if you are comfortable with that.)

### Harden

- If you set up TPM auto-unlock (`systemd-cryptenroll --tpm2-device`), the disk opens
  by itself at boot, so add `--tpm2-with-pin=yes` or keep using a passphrase.
- **LUKS header backups** (`cryptsetup luksHeaderBackup`) undo a wipe for whoever
  holds the file plus a valid passphrase. Either don't keep one, or keep it offline
  on purpose as your own "undo" (see the testing guide).
- LUKS2 with `argon2id` (the default on modern distros) makes passphrase guessing
  expensive.

---

## Everyone

- [ ] Encryption is on and complete (`fdesetup status`, `manage-bde -status`, or `lsblk`).
- [ ] The disk needs a password or PIN **before the OS starts** (FileVault always
      does; Windows and Linux only if you set it up).
- [ ] The recovery key is stored off the laptop (password manager) and that place is
      protected.
- [ ] **Backups that live off the laptop and are encrypted.** A Killswitch wipe is
      permanent for you too. Without backups, your data dies with the key.
- [ ] Short auto-lock; shut down or hibernate rather than sleep when you travel
      (asleep, the key stays in RAM).

Next: [2. Server setup](02-server-setup.md)
