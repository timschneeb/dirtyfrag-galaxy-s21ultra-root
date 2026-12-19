# S21 Ultra Root — DFRoot + KernelSU for SM-G998B (GXDH)

Ephemeral root for the Samsung Galaxy S21 Ultra 5G (**SM-G998B / p3s**, Android 14,
build **G998BXXSBGXDH**, kernel **5.4.242-28575149-abG998BXXSBGXDH**) using the
DirtyFrag page-cache exploit (CVE-2026-43284), a patched KernelSU LKM, and a
working KernelSU manager + root shell.

<img src="docs/ss.jpeg" width="270" alt="KernelSU manager Superuser list on SM-G998B">

Based on [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot) and the S21 port.
This repository contains the S21 Ultra (p3s/GXDH) port, patched KernelSU LKM,
manager, deployment helpers, and live SELinux policy batches.

> [!WARNING]
> Research/self-use only; no warranty. Root is **ephemeral** and disappears on
> reboot. Do **not** flash boot/bootloader partitions for this method. Keep
> backups and use at your own risk.

## Status

Verified on SM-G998B (`p3s`), `G998BXXSBGXDH`, Android 14:

- DirtyFrag exploit chain loads the patched KernelSU LKM (`kernelsu` in
  `/proc/modules`) via `insmod <carrier> nokprobe=1 allow_shell=1 nopolicy=1`.
- KernelSU manager (`me.weishu.kernelsu`, versionCode 32601) reports
  **Working `<LKM>` [Jailbreak mode]**.
- **Superuser** tab loads the app list (743 packages during testing);
  **Module** and **Settings** screens work.
- KernelSU userland is deployed to `/data/adb/ksu`; root shell works via
  `/data/adb/ksu/bin/su` and the manager root shell (uid 0).
- Installed apps (including third-party apps such as Revolut) are left intact.

This is a non-GKI Samsung vendor kernel: no GKI ABI, KASLR disabled on this
build, CFI/PAC/RKP/DEFEX enforced, and SELinux is always enforcing
(`CONFIG_ALWAYS_ENFORCE`; `policydb.permissive_map` is inert). The port is
specific to this firmware/kernel.

## How it works

1. **DirtyFrag exploit** (`app/src/main/jni/exp.c`):
   - Patches `/apex/com.android.runtime/bin/crash_dump64` with a 1,392-byte
     `splicehelper` page-cache writer.
   - Overwrites `/vendor/lib64/libbodyid.arcsoft.so` with the embedded KKO
     (`kernelsu.ko`, 510,584 bytes) and verifies sampled blocks.
   - Patches the libc++ hook; the stage worker execs `/vendor/bin/insmod` in
     SELinux context `u:r:vendor_modprobe:s0` with
     `nokprobe=1 allow_shell=1 nopolicy=1`.
   - KKO loads as module `kernelsu`.
2. **Root/SELinux setup**:
   - KKO exposes `KSU_IOCTL_GRANT_ROOT` (magic reboot fd) and
     `KSU_IOCTL_SET_SEPOLICY`.
   - `dfdeploy2` pre-reads `/data/local/tmp/ksu/*` while still shell UID,
     gains uid 0 / SID `u:r:init:s0`, and writes the KernelSU userland to
     `/data/adb/ksu`.
   - `dfpol` applies the combined live SELinux policy batch
     (`helper/policy/pol_all.bin`) via `KSU_IOCTL_SET_SEPOLICY`.
   - KKO's SELinux snapshot reads stock policy with temporary `u:r:adbd:s0`
     creds; policy publish swaps `policydb` directly (stock policy has no
     `security:load_policy` allow for any domain).
3. **Manager**:
   - libsu `RootService` (`KsuService`) launches `app_process64` from the
     root shell; SELinux rules in `pol_all.bin` allow the root shell to stay
     in `u:r:init:s0`, the `zygote` transition for `RootServerMain`, package
     manager/service manager access, and manager ↔ root-process binder IPC.

## Quick start

### Requirements

- SM-G998B on **G998BXXSBGXDH** (Android 14, kernel `5.4.242-28575149`).
- Locked bootloader is fine; do not flash boot partitions.
- Phone unlocked, screen on, Wireless debugging/ADB enabled.
- NDK at `/home/tim/Android/Sdk/ndk/29.0.14206865/` (or edit paths in build
  scripts for your setup).
- GXDH kernel build tree for rebuilding KKO; `scripts/build-kko-gxdh.sh` uses
  `ROOT=/home/tim/exploit/old/gxdh-build` and expects `gxdh-make.sh` there.

### Build

```sh
./build.sh                              # builds dirtyfrag.apk (v3.0)
bash scripts/build-kko-gxdh.sh          # rebuilds KKO, updates app assets/jni
```

`scripts/build-kko-gxdh.sh` rebuilds via the GXDH kernel tree and installs the
same KKO binary into `kernel-ksu/kernelsu.ko`,
`app/src/main/jni/kko-kernelsu.ko`, and `app/src/main/assets/kko`.

Helpers are static aarch64 binaries; build them with the NDK:

```sh
CC=/home/tim/Android/Sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang
for f in dfdeploy2 dfchmod dfpol dfkq dfapptest; do
  "$CC" -static -O2 -Wall -Wextra -o "/tmp/$f" "helper/$f.c"
done
```

### Install and push helpers

```sh
adb install -r dirtyfrag.apk

adb push /tmp/dfdeploy2 /tmp/dfchmod /tmp/dfpol /tmp/dfkq /data/local/tmp/
adb push helper/policy/pol_all.bin /data/local/tmp/
adb shell 'chmod 755 /data/local/tmp/dfdeploy2 /data/local/tmp/dfchmod /data/local/tmp/dfpol /data/local/tmp/dfkq'

# First-time userland deployment only (dfdeploy2 expects these before grant):
adb shell mkdir -p /data/local/tmp/ksu
for f in busybox ksud ksudrain ksuev su mrun.sh ksudshim.sh; do
  adb push "app/src/main/assets/$f" /data/local/tmp/ksu/
done
```

Also install a KernelSU manager 32601 APK built from `manager/` (or an
existing matching manager package `me.weishu.kernelsu`) whose signing
certificate matches KKO's expected signature (`KSU_EXPECTED_SIZE=0x57a`,
hash `9dc9433be550b8c9e45b4f538e3411d2b3574fcb9ebea438745e6c74248c7248`).

### Run the exploit

1. Open **DFRoot** (`df.root`), keep it **foreground and visible**, keep the
   phone awake, and avoid touching/relaunching it for ~6–8 minutes.
2. Tap **Launch Root**.
3. Wait until `/proc/modules` contains `kernelsu` (the app logs
   `stage: insmod exit 0` / `SUCCESS`). The exploit pauses and retries writes
   if the app loses foreground; KKO verification can take a second patch round
   if page-cache pages revert.
4. Deploy userland (once; `/data/adb` persists across reboots):

   ```sh
   adb shell /data/local/tmp/dfdeploy2
   adb shell 'cat /sdcard/dfdeploy2_status.txt'   # expect DONE bad=0
   adb shell /data/local/tmp/dfchmod
   adb shell 'cat /sdcard/dfchmod1.txt'           # expect nerr=0
   ```

5. Apply the live SELinux policy batch (required after **every** reboot):

   ```sh
   adb shell /data/local/tmp/dfpol /data/local/tmp/pol_all.bin all
   adb shell 'cat /sdcard/dfpol_all.txt'          # expect set_sepolicy_ioctl_rc=650 errno=0
   ```

6. Relaunch the KernelSU manager so its root shells are created under the
   updated policy:

   ```sh
   adb shell am force-stop me.weishu.kernelsu
   adb shell am start -W -n me.weishu.kernelsu/.ui.MainActivity
   ```

7. Root shell:

   ```sh
   adb shell -t -t '/data/adb/ksu/bin/su'
   ```

   or use the manager's root shell. `/data/adb/ksu/bin/su` works with or
   without a PTY and gives uid 0.

### After a reboot

KKO and all live SELinux policy changes are lost; `/data/adb` (userland) and
`/data/local/tmp` helpers persist. To regain root:

1. Run the DFRoot exploit again (keep it foreground until KKO loads).
2. Apply the combined policy batch:
   `adb shell /data/local/tmp/dfpol /data/local/tmp/pol_all.bin all`
3. Relaunch the manager.

`pol_all.bin` is 43,384 bytes, sha256
`83cf6bb380fef5d8a3b470e207df0288f260ba60cc41005ab3158d43e71617cb`.
If the helpers were removed, push them again as above.

## Repository layout

- `app/` — Android exploit app `df.root` (foreground guard, IPsec setup,
  `exp.c` page-cache writer, patched `kko-kernelsu.ko`, staged `ksud`/`su`/etc.).
- `kernel-ksu/` — patched KernelSU LKM source for GXDH (SELinux snapshot/publish
  patches in `compat/`, init/root domain changes, manager identity checks).
- `manager/` — KernelSU manager 32601 source (customized for this port).
- `dfmod/` — DirtyFrag carrier/stager module sources (legacy modules included).
- `helper/` — init-SID deployment/debug helpers:
  - `dfdeploy2.c` — deploy `/data/adb/ksu` userland and status file.
  - `dfchmod.c` — recursive permission fix for `/data/adb` (umask issue).
  - `dfpol.c` — send live SELinux policy batch via `KSU_IOCTL_SET_SEPOLICY`.
  - `dfkq.c` — query KKO info, manager appid, safemode, feature support.
  - `dfapptest.c` — reproduce libsu `RootServerMain` launch for diagnostics.
  - `dfdeploy.c` — minimal first-proof root/deploy helper.
- `helper/policy/` — SELinux binary policy batches and generators:
  - `pol_all.bin` — combined 650-command batch (apply after every boot).
  - `pol_fix.bin`, `pol_appfix.bin`, `pol_binderfix.bin`, `pol_svcfix.bin`,
    `pol_apkfix.bin`, `pol_shelltrans.bin`, `pol_shelltrans2.bin`,
    `pol_binderfix2.bin` — individual stages used during bring-up.
  - `gen_pol_fix.py`, `gen_pol_svcfix.py` — batch generators/examples.
- `scripts/` — kernel/KKO build wrappers.
- `docs/` — technical notes (`docs/gxdh-findings.md`), manager screenshot.
- `lkm/` — legacy DirtyFrag module sources.

## Known limitations

- **Ephemeral root**: reboot clears KKO and live SELinux changes. Re-run the
  exploit and `pol_all.bin` after reboot.
- **Exploit stays foreground**: backgrounding the app makes its UID cached;
  Samsung's cgroup egress BPF then drops the UDP-encapsulated splice path
  (`splice pipe->udp: 40 expected 56`). The code pauses/retries in foreground,
  and the UI enforces single-flight runs, but do not touch/relaunch the phone
  while patching. Keep DFRoot awake; duplicate/overlapping runs corrupt the
  carrier page cache (reboot to recover).
- **Do not change KKO flags**: `nopolicy=1` is required. `nopolicy=0` / init-time
  policy publishing hard-resets this firmware; `nokprobe=0` uses RKP-guarded
  kprobe text patching. Live updates via `KSU_IOCTL_SET_SEPOLICY` after load
  are the supported path.
- **KKO init marker**: `/dev/dfINIT` is not created because KKO init runs in
  `vendor_modprobe` SID; this is harmless for loading/use.
- **Manager fallback shell**: `/system/bin/su` does not exist; manager libsu
  falls back to `sh` (root via manager bypass). Use `/data/adb/ksu/bin/su` or
  the manager shell.
- **No Zygisk**; **no overlayfs near `/system`** (hardlockup/watchdog reset).
- **Firmware-specific**: fixed kernel addresses/offsets, patched KKO and
  SELinux rules target G998BXXSBGXDH; do not expect drop-in behavior on other
  builds.

See [`docs/gxdh-findings.md`](docs/gxdh-findings.md) for detailed technical
notes, RKP constraints, and the SELinux policy batch breakdown.
