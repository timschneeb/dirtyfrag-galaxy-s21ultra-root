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
- KernelSU manager (`com.gxdh.kernelsu`, versionCode 32601, built from
  `manager/`) reports **Working `<LKM>` [Jailbreak mode]**.
- **Superuser** tab loads the app list (743 packages during testing);
  **Module** and **Settings** screens work.
- KernelSU userland is deployed to `/data/adb/ksu`; root shell works via
  `/data/adb/ksu/bin/su` and the manager root shell (uid 0).
- Installed apps (including third-party apps such as Revolut) are left intact.
- KernelSU bootstrap is automatic: DFRoot waits for KKO, closes its native
  window, and launches the manager; the manager applies its embedded SELinux
  policy batch and deploys `/data/adb/ksu` before any libsu shell starts.
- The exploit runs under a foreground service + partial wake lock, so switching
  away from DFRoot no longer pauses or aborts it (completion notification opens
  the manager).

This is a non-GKI Samsung vendor kernel: no GKI ABI, KASLR enabled (the
runtime slide changes every boot and is derived from the exported `system_wq`
symbol), and CFI/PAC/RKP/DEFEX enforced. Production GXDH user builds are
compiled with `CONFIG_ALWAYS_ENFORCE`, so `policydb.permissive_map` is inert.
The fast stager instead computes the runtime KASLR slide and temporarily
clears the live `selinux_enforcing` global (`0xffffffc011f68538 + slide`);
the second-stage hook restores Enforcing through `/sys/fs/selinux/enforce`
as soon as KKO loads. The port is specific to this firmware/kernel.

## How it works

1. **DirtyFrag exploit** (`app/src/main/jni/exp.c`, fast two-stage stager):
   - Patches `/apex/com.android.runtime/bin/crash_dump64` with a 1,392-byte
     `splicehelper` page-cache writer.
   - On Android 14 / kernel 5.4 (SM-G998B/GXDH), overwrites
     `/vendor/lib64/libbodyid.arcsoft.so` with the embedded 9,536-byte
     stripped `df_fast_stage.ko` (not the 512 KB KKO), verifies it, and
     **skips the old ~7-minute 512 KB page-cache KKO patch**.
   - Patches the libc++ hook; the worker execs `/vendor/bin/insmod` in SELinux
     context `u:r:vendor_modprobe:s0` twice: first the small stager, then
     `/data/user_de/0/df.root/kko` with `nokprobe=1 allow_shell=1 nopolicy=1`.
     After the second insmod succeeds, the hook writes `1` to
     `/sys/fs/selinux/enforce` (restoring Enforcing and calling
     `avc_ss_reset`) before marking success.
   - The stager's init computes the runtime KASLR slide from `system_wq` and
     writes `0` to the live `selinux_enforcing` global; it performs no file
     I/O, no workqueue copy and no permissive-map mutation. The second-stage
     hook loads the app-staged 513,384-byte KKO directly from
     `/data/user_de/0/df.root/kko` (readable private storage; no external
     mirror is needed).
   - KKO loads as module `kernelsu`; non-5.4 targets keep the legacy
     single-stage/page-cache KKO path.
2. **Automatic root/SELinux setup** (`exploit-gxdh` flow):
   - KKO exposes `KSU_IOCTL_GRANT_ROOT` (magic reboot fd) and
     `KSU_IOCTL_SET_SEPOLICY`.
   - DFRoot's native code confirms KKO is live, closes the serve window, waits
     for cleanup, and launches the manager.
   - `com.gxdh.kernelsu` embeds `pol_all.sepolicy` (the combined 650-command
     SELinux batch) and the KernelSU userland binaries as APK assets.
   - On startup (and as a defensive retry in `MainActivity.onCreate`), the
     manager's `ManagerBootstrap`:
     1. Applies the embedded policy directly via `KSU_IOCTL_SET_SEPOLICY`
        using the manager-process `[ksu_driver]` fd injected by KKO.
     2. Calls native `deployUserland`, which forks, requests `GRANT_ROOT` on
        the same driver fd, becomes uid 0 / `u:r:init:s0`, and writes the seven
        embedded binaries and `/data/adb/ksu` directory tree directly (the same
        result as `dfdeploy2`/`dfchmod`).
     3. Only then starts libsu / `SuperUserViewModel.loadAppList()`, so the
        manager no longer crashes with `Unable to create a shell`.
   - The older `/data/local/tmp/dfdeploy2`, `dfchmod`, and `dfpol` helpers
     remain useful for manual recovery/debugging but are **not required** for a
     normal run.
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

# Manager (includes embedded policy + userland assets; keep the gxdh signer)
cd manager
KSU_MANAGER_VERSION_CODE=32601 ./gradlew :app:assembleRelease \
  -PKEYSTORE_FILE=/home/tim/exploit/keys/gxdh-manager.jks \
  -PKEYSTORE_PASSWORD=gxdh123456 -PKEY_ALIAS=gxdh -PKEY_PASSWORD=gxdh123456
cd ..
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

### Install

```sh
adb install -r dirtyfrag.apk
adb install -r manager/app/build/outputs/apk/release/KernelSU_o1s-HZC2-v3-6-g7ca27f8_32601-release.apk
```

The manager APK is signed with the gxdh manager key (certificate SHA-256
`9097533fa9dfb7992485776a783ecea7d0421b9ed82ad9d30c0bebd4a5d5b1d9`), matching
KKO's expected signer.

### Manual recovery helpers (optional)

The automatic bootstrap replaces these for normal use, but they are still
handy for debugging or recovery:

```sh
adb push /tmp/dfdeploy2 /tmp/dfchmod /tmp/dfpol /tmp/dfkq /data/local/tmp/
adb push helper/policy/pol_all.bin /data/local/tmp/
adb shell 'chmod 755 /data/local/tmp/dfdeploy2 /data/local/tmp/dfchmod /data/local/tmp/dfpol /data/local/tmp/dfkq'

# First-time userland deployment only (dfdeploy2 expects these before grant):
adb shell mkdir -p /data/local/tmp/ksu
for f in busybox dfnsenter ksud ksudrain ksuev su mrun.sh ksudshim.sh; do
  adb push "app/src/main/assets/$f" /data/local/tmp/ksu/
done
```

### Run the exploit

1. Open **DFRoot** (`df.root`), grant notification permission if asked, keep
   the phone awake/unlocked, and tap **Launch Root**.
2. You can switch to another app while it runs: DFRoot starts a foreground
   service (`ExploitService`, `specialUse`) plus a partial wake lock, and the
   native page-cache writer stays active. Do **not** swipe DFRoot away from
   Recents or force-stop it.
3. Wait until `/proc/modules` contains `kernelsu` (the app logs
   `stage: insmod exit 0` / `SUCCESS`). The native writer can take a second
   patch round if page-cache pages revert.
4. DFRoot closes the native window, waits for cleanup, then launches
   `com.gxdh.kernelsu`. The manager automatically applies `pol_all.sepolicy`
   and deploys `/data/adb/ksu` from its embedded assets before libsu starts.
   - If you are still in DFRoot, the manager opens directly.
   - If you switched away, tap the **“DFRoot: KernelSU ready”** notification
     (or reopen DFRoot) to open the manager.
5. Root shell:

   ```sh
   adb shell -t -t '/data/adb/ksu/bin/su'
   ```

   or use the manager's root shell. `/data/adb/ksu/bin/su` works with or
   without a PTY and gives uid 0.

### After a reboot

KKO and all live SELinux policy changes are lost; `/data/adb` persists. To
regain root, just run DFRoot's **Launch Root** again: KKO loads, and the
manager on launch re-applies its embedded policy and redeploys userland if
needed. No manual `dfdeploy2`/`dfchmod`/`dfpol` steps are needed.

`pol_all.bin` is 43,384 bytes, sha256
`83cf6bb380fef5d8a3b470e207df0288f260ba60cc41005ab3158d43e71617cb`.
The manager copy is packaged as `assets/pol_all.sepolicy` (the `.bin` suffix
is excluded by release packaging).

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
- `docs/` — technical notes (`docs/gxdh-findings.md`,
  `docs/fast-stager.md`), manager screenshot.
- `lkm/` — legacy DirtyFrag module sources.

## Known limitations

- **Ephemeral root**: reboot clears KKO and live SELinux changes. Re-run the
  exploit and `pol_all.bin` after reboot.
- **Backgrounding / process lifetime**: without a foreground service,
  backgrounding the app makes its UID cached and Samsung's cgroup egress BPF
  drops the UDP-encapsulated splice path (`splice pipe->udp: 40 expected 56`).
  DFRoot now uses `ExploitService` (`specialUse` foreground service + partial
  wake lock) and keeps the native foreground guard true while the service is
  running, so switching apps is supported. Keep the phone powered on and keep
  notification permission enabled for the “KernelSU ready” prompt. Do not
  force-stop DFRoot, swipe it from Recents, or launch overlapping runs; the
  service is not sticky and a killed process loses the active exploit.
- **Background test status**: this automation/background path is built locally
  but needs an on-device verification run after approval (see
  `docs/background-bootstrap.md`).
- **Do not change KKO flags**: `nopolicy=1` is required. `nopolicy=0` / init-time
  policy publishing hard-resets this firmware; `nokprobe=0` uses RKP-guarded
  kprobe text patching. Live updates via `KSU_IOCTL_SET_SEPOLICY` after load
  are the supported path.
- **Fast stager enforcing window**: the carrier clears the live
  `selinux_enforcing` global at init so the second-stage direct KKO insmod is
  allowed. Once step 2 succeeds, the libc++ hook writes `1` to
  `/sys/fs/selinux/enforce` (which restores Enforcing and calls
  `avc_ss_reset`) before creating the success markers. If step 2 fails, the
  carrier stays loaded and SELinux remains permissive until reboot; there is
  no delayed-restore worker (the earlier ebitmap/permissive_map restore path
  hung and reset the device). Module `df_fast_stage` remains loaded until
  reboot.
- **KKO init marker**: `/dev/dfINIT` is not created because KKO init runs in
  `vendor_modprobe` SID; this is harmless for loading/use.
- **Manager fallback shell / classic su**: `/system/bin/su` has no on-disk
  file. Classic `su` support relies on KKO's `su_compat` tracepoint: exec of
  `/system/bin/su` or `/system/xbin/su` by an allowlisted/superuser UID is
  redirected to `/data/adb/ksud` and receives a root grant. Since 2026-12-26
  the sys_enter tracepoint also redirects `stat`/`access` lookups of those
  paths to `/system/bin/sh`, so shell PATH lookup (`sh -c 'su ...'`) works
  without a `/system/bin/su` file. This requires the rebuilt KKO
  (`49e7b8f9...`, with the `u:r:su:s0` default root domain); the manager
  setting is enabled via `supported`. See
  `docs/classic-su.md`. Manager libsu can still fall back to `sh` (root via
  manager bypass); `/data/adb/ksu/bin/su` also works directly.
- **No Zygisk**; **no overlayfs near `/system`** (hardlockup/watchdog reset).
- **Firmware-specific**: fixed kernel addresses/offsets, patched KKO and
  SELinux rules target G998BXXSBGXDH; do not expect drop-in behavior on other
  builds.

See [`docs/gxdh-findings.md`](docs/gxdh-findings.md) for detailed technical
notes, RKP constraints, and the SELinux policy batch breakdown.
