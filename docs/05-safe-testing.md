# 5. Testing safely, before you trust it

Work through the stages in order, and don't skip ahead. Each stage proves one more
link in the chain with nothing real at stake. The laptop stays in **DRY-RUN** until
stage 5.

Golden rules:

- **Back up first.** A real wipe is permanent for you too.
- **Never point a live wipe at a disk you care about "just to see".** On the real
  laptop the live path is proven on dummy data (stage 3) and on a twin (stage 4),
  never on the real disk.
- **Real wipes in testing get their own throwaway enrollment** with its own name and
  config file. The real laptop's config never points at test data, and vice versa.

---

## Stage 1: plumbing (real laptop, dry-run, nothing can be erased)

After [installing](03-agent-install.md), the agent is in dry-run mode.

1. `sudo killswitch-agent check` (Windows: `& $py $ks check`). Every check should be
   `[ok]` and the server reachable. Read the warnings.
2. Phone: the card shows **Online**, **DRY-RUN**, and readiness checks are green.
   Check that the **target listed is the disk you mean** (`detect` marks the one
   holding your system).
3. **Send test ping** with a **wrong** passphrase. The phone must refuse it ("That is
   not the wipe passphrase…") and nothing gets queued.
4. **Send test ping** with the right one. You should see **Pong** within one interval.
5. **Wipe…** → Arm → type the name + passphrase → Release. You should see **Dry-run
   finished. Nothing was erased.** Read the detail: it lists exactly what live mode
   would do, with your real device names. **This is the moment to catch a wrong
   target.**
6. Arm and release another wipe, then **Cancel** during the grace period. It shows
   *Cancelled* and the laptop never sees it.
7. Arm a wipe and close the sheet without releasing. It shows *Cancelled*.

## Stage 2: the offline queue (still dry-run)

1. Turn the laptop's Wi-Fi off (or shut it down).
2. Send a ping and a (dry-run) wipe. Both sit at **Queued, waiting for … to check
   in**, and nothing times out.
3. Turn Wi-Fi back on / boot. Within about a minute both complete, and the "wipe"
   says *Dry-run finished*.
4. Reboot the laptop and confirm it checks in again without you logging in (the
   service starts at boot).

This is the behaviour you get for real: no network, no wipe; the signal waits.

## Stage 3: a real wipe against dummy data, on the real laptop

This tests the actual destructive code path on your OS, aimed at a throwaway
encrypted container, using a **separate test enrollment** with power-off disabled. Run
it in the foreground with `run --once` (not as a service).

### Linux: dummy LUKS file

```sh
sudo -i
truncate -s 64M /root/ks-dummy.img
cryptsetup luksFormat --type luks2 /root/ks-dummy.img        # type YES, set a dummy passphrase
cryptsetup open --test-passphrase /root/ks-dummy.img && echo "opens"   # dummy passphrase -> "opens"
```

Phone: create an enrollment code, then:

```sh
killswitch-agent --config /root/ks-test.json enroll --server https://killswitch.<you>.workers.dev \
  --code XXXX-XXXX-XXXX-XXXX --name "Dummy" --target /root/ks-dummy.img --no-power-off
killswitch-agent --config /root/ks-test.json run --once      # card "Dummy" appears, DRY-RUN
killswitch-agent --config /root/ks-test.json set-mode live   # type LIVE (only this test config!)
```

Phone: wipe **Dummy**. Wait out the grace period, then:

```sh
killswitch-agent --config /root/ks-test.json run --once
cryptsetup open --test-passphrase /root/ks-dummy.img         # must now FAIL: "No usable keyslot is available"
cryptsetup luksDump /root/ks-dummy.img | sed -n '/Keyslots:/,/Tokens:/p'   # empty
```

The phone shows **WIPE DONE … 0 keyslot(s) remain**. Clean up: **Remove from server**
on the "Dummy" card, then `rm /root/ks-test.json /root/state.json /root/ks-dummy.img`.

### Windows (Pro): BitLocker-encrypted virtual disk

Elevated PowerShell:

```powershell
@"
create vdisk file=C:\ks-dummy.vhdx maximum=512 type=expandable
attach vdisk
create partition primary
format fs=ntfs quick label=KSDUMMY
assign letter=T
"@ | Set-Content $env:TEMP\ks.txt ; diskpart /s $env:TEMP\ks.txt
manage-bde -on T: -Password            # choose a dummy password
manage-bde -protectors -add T: -RecoveryPassword   # note the 48 digits (dummy data, it's fine)
manage-bde -status T:                  # wait for "Fully Encrypted" (seconds on a small disk)
```

Then, from the repo folder (`$py`, `$ks` as in the install guide):

```powershell
& $py $ks --config C:\ProgramData\Killswitch\test.json enroll --server https://killswitch.<you>.workers.dev `
    --code XXXX-XXXX-XXXX-XXXX --name "Dummy" --target T: --no-power-off --state-file C:\ProgramData\Killswitch\test-state.json
& $py $ks --config C:\ProgramData\Killswitch\test.json set-mode live
```

Phone: wipe **Dummy**, wait out the grace period, then
`& $py $ks --config C:\ProgramData\Killswitch\test.json run --once`.

Verify:
- `manage-bde -status T:` shows the drive **locked**, and `manage-bde -protectors -get T:`
  lists exactly one numerical password, one you have never seen.
- `manage-bde -unlock T: -Password` with the dummy password **fails**.
- `manage-bde -unlock T: -RecoveryPassword <the 48 digits you noted>` **fails**.

Clean up: **Remove from server**, detach the VHDX in Disk Management, delete
`C:\ks-dummy.vhdx` and the two test files.

(Windows Home can't put BitLocker on a data drive; skip to stage 4 with a VM.)

### macOS: a throwaway encrypted APFS volume

```sh
diskutil apfs list | grep "APFS Container Reference"     # e.g. disk3
sudo diskutil apfs addVolume disk3 APFS KSDummy -passprompt    # dummy password
diskutil apfs list | grep -B2 -A12 KSDummy               # note its identifier, e.g. disk3s7; "FileVault: Yes"
sudo killswitch-agent --config /var/root/ks-test.json enroll --server https://killswitch.<you>.workers.dev \
  --code XXXX-XXXX-XXXX-XXXX --name "Dummy" --target disk3s7 --no-power-off
sudo killswitch-agent --config /var/root/ks-test.json set-mode live
```

Phone: wipe **Dummy**, wait out the grace period, then
`sudo killswitch-agent --config /var/root/ks-test.json run --once`. `diskutil apfs list`
should no longer show KSDummy. Clean up the test config + state in `/var/root` and
**Remove from server**.

## Stage 4: full rehearsal on a twin (recommended)

Stage 3 proves the erase code; stage 4 proves the **whole** thing on the system disk,
including the power-off and what a thief would see at the next boot.

- **Linux:** a VM (GNOME Boxes, VirtualBox, UTM, …), installed with "Use LVM and
  encryption".
- **Windows:** a VM with a virtual TPM (Hyper-V "Enable Trusted Platform Module",
  VMware, VirtualBox 7+), BitLocker on C:, ideally with a PIN.

Inside it: install the agent exactly as on the real laptop, target the system
partition, keep **power-off on**, `set-mode live`, add a few dummy files. From your
phone, wipe it. Expect:

- The VM powers off within one check-in interval of the release.
- **Linux:** at boot the passphrase prompt rejects your passphrase ("No key available
  with this passphrase").
- **Windows:** the BitLocker recovery screen asks for a key with an ID you have never
  seen. Your recovery key from account.microsoft.com doesn't work. On
  account.microsoft.com/devices/recoverykey, check that **no new key ID** appeared for
  that machine. If one does on your setup, the wipe can be undone by anyone with that
  account; tell yourself now, not after a theft.

If the VM behaves exactly like that, you have seen the real thing.

## Stage 5: go live on the real laptop

```sh
sudo killswitch-agent check                 # all ok; "Power-off after wipe is DISABLED" must NOT appear
sudo killswitch-agent set-mode live         # type LIVE
```

The phone card turns red: **LIVE. A wipe destroys the disk-encryption keys.** Send a
**test ping** (never a wipe) to confirm it answers LIVE + ready.

From now on:

- Ping it every month or so, and after OS upgrades run `check`.
- Re-check the target after you repartition or reinstall. The agent re-validates its
  targets every 10 minutes and the card goes NOT READY if a target vanishes.
- If you ever want to pause it (lending the laptop, repairs): `set-mode dry-run`.

### About "undo"

On Windows and macOS, there is none: that is the point. On Linux, a LUKS header backup
(`cryptsetup luksHeaderBackup --header-backup-file hdr.img /dev/…`) kept **offline**
(not on the laptop) plus your passphrase restores a wiped disk with
`cryptsetup luksHeaderRestore`. It is a deliberate trade: a safety net for you if
you wipe by mistake, and a risk if the backup and passphrase ever end up in the same
hands. Decide on purpose.
