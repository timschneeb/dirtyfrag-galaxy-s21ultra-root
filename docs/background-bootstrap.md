# Automatic KernelSU bootstrap + background exploit (2026-12-24)

This document records why `com.gxdh.kernelsu` was force-closing after DFRoot
loaded KKO, what manual steps used to be required, and the automation/background
support added to the app. **No device changes or installs were made while
writing this; verification on the phone is pending explicit approval.**

## Why the manager crashed

After DFRoot loads KKO, the KernelSU manager needs two extra pieces of state
before libsu can create a root shell:

1. The live SELinux policy batch must be applied via
   `KSU_IOCTL_SET_SEPOLICY` (`helper/policy/pol_all.bin`, 650 commands,
   43,384 bytes, sha256
   `83cf6bb380fef5d8a3b470e207df0288f260ba60cc41005ab3158d43e71617cb`).
   This is **every boot** because the policy is only changed in live kernel
   memory.
2. `/data/adb/ksu` must contain the KernelSU userland (`ksud`, `su`,
   `ksudrain`, `ksuev`, `busybox`, `dfnsenter`, `mrun.sh`, `ksudshim.sh`) with mode 0755
   and the `/data/adb/ksud` symlink. This normally persists across reboots,
   but must exist after a first install/wipe.

Without the policy, `KsuCli.createRootShell()` fails inside libsu with
`Unable to create a shell!` / `Created process is not a shell` / EPIPE, and
`MainActivity.onCreate()` crashes at `install()`. The manual workaround was:

- once: `adb shell /data/local/tmp/dfdeploy2` then `/data/local/tmp/dfchmod`;
- every boot: `adb shell /data/local/tmp/dfpol /data/local/tmp/pol_all.bin all`;
- force-stop and relaunch the manager.

## Automatic manager bootstrap

The manager now embeds both the policy and the userland binaries:

- `manager/app/src/main/assets/pol_all.sepolicy`
- `manager/app/src/main/assets/{ksud,su,ksudrain,ksuev,busybox,dfnsenter,mrun.sh,ksudshim.sh}`

`ManagerBootstrap.ensureReady()` runs synchronously at the start of
`KernelSUApplication.onCreate()` (after user unlock, before
`SuperUserViewModel.loadAppList()`) and defensively in
`MainActivity.onCreate()` before `Natives.isManager`/`install()`:

1. Applies the embedded policy via `Natives.setSepolicy(bytes)` with a short
   retry loop for manager driver-fd injection (expected return `650`).
2. Calls `Natives.deployUserland(files)`. The new JNI function in
   `manager/app/src/main/cpp/jni.cc` and `userland.cc`:
   - scans the manager process for the KKO-injected `[ksu_driver]` fd;
   - forks and calls `KSU_IOCTL_GRANT_ROOT`;
   - becomes uid/gid 0 in `u:r:init:s0` via KKO's root profile;
   - creates `/data/adb/ksu` tree and writes the seven embedded files
     (0755) plus the `/data/adb/ksud` symlink, mirroring `dfdeploy2`.
3. Only then lets libsu / `SuperUserViewModel.loadAppList()` run.

A per-boot marker in device-protected SharedPreferences uses
`/proc/sys/kernel/random/boot_id` so successful policy/deploy steps are not
repeated every process start during the same boot. Failed steps are not
cached and retry on the next start.

## Automatic DFRoot flow

- `exp.c` now exposes `nativeKkoLive()` and `nativeIsDone()` (volatile
  `g_kko_live` / `g_native_done`). `g_kko_live` is set when the native stage
  confirms `/dev/dfr0` + `/dev/dfm0`; `g_native_done` is set only after native
  cleanup has completed.
- `ExploitRunner.loadKsu()` waits for KKO live, closes the native serve
  window, waits for native cleanup, and then:
  - if DFRoot is foreground: launches
    `com.gxdh.kernelsu/me.weishu.kernelsu.ui.MainActivity` directly;
  - if DFRoot is background: stores a pending launch and posts a
    high-priority “DFRoot: KernelSU ready” notification. Tapping it reopens
    DFRoot with `EXTRA_OPEN_MANAGER`, and `onResume` launches the manager.
    Returning to DFRoot manually also consumes the pending launch.
- The old `/dev/dfINIT` wait is no longer used as the readiness signal. The
  foreground wait/abort checks in `MainActivity.runFullChain()` were removed.

## Background exploit operation

- New `app/src/main/java/df/root/ExploitService.java` is a foreground service
  (`android:foregroundServiceType="specialUse"`, permission
  `FOREGROUND_SERVICE_SPECIAL_USE`) with an ongoing low-importance
  notification and a 60-minute partial `WakeLock` (45+ min headroom for the
  ~8-minute KKO page-cache patch and cleanup).
- `MainActivity` starts it from **Launch Root** / autoboot before starting the
  exploit and stops it in `runFullChain()`'s `finally`.
- `MainActivity.onPause()` no longer calls `ExploitRunner.setForeground(false)`
  while `runActive` or `ExploitService.isRunning()`, so native
  `patch_file_cbc` does not pause its writes when the app is switched away.
- The `/dev/df` wait always sleeps 1 second per iteration (no longer shrinks
  to 200 ms when backgrounded, which had reduced the timeout from 1200 s to
  240 s).
- Completion notification: `ExploitService.notifyReady()` posts a
  high-priority notification with an explicit PendingIntent back to DFRoot;
  tapping it opens DFRoot and the manager.

This directly addresses the earlier foreground limitation noted in
`docs/gxdh-findings.md`: without a foreground service, backgrounding made the
app UID cached and Samsung's cgroup egress BPF dropped UDP splice writes.
The foreground service keeps the process out of the cached state and the wake
lock keeps the CPU running. Keep the phone powered, keep notification
permission granted, and do not force-stop/swipe DFRoot or start overlapping
runs.

## Build artifacts produced locally (2026-12-24)

- DFRoot: `app/build/outputs/apk/release/dirtyfrag.apk` and `./dirtyfrag.apk`
  (15,440,592 bytes), certificate SHA-256
  `3fa44f89df88f23d6f4fd8dc960ab5274fe9e6584a1506617b447c9a0ad79062`
  (matches installed `df.root`, so `adb install -r` is signature-compatible).
  Manifest includes `df.root.ExploitService` with special-use FGS type and
  both FGS permissions.
- Manager:
  `manager/app/build/outputs/apk/release/KernelSU_o1s-HZC2-v3-6-g7ca27f8_32601-release.apk`
  (~6.9 MB), certificate SHA-256
  `9097533fa9dfb7992485776a783ecea7d0421b9ed82ad9d30c0bebd4a5d5b1d9`
  (matches installed `com.gxdh.kernelsu` and KKO expected signer).
  Verified embedded assets include `assets/pol_all.sepolicy` and all seven
  userland binaries.

Build commands:

```sh
cd /home/tim/exploit/dfroot-gxdh
./build.sh
cd manager
KSU_MANAGER_VERSION_CODE=32601 ./gradlew :app:assembleRelease \
  -PKEYSTORE_FILE=/home/tim/exploit/keys/gxdh-manager.jks \
  -PKEYSTORE_PASSWORD=gxdh123456 -PKEY_ALIAS=gxdh -PKEY_PASSWORD=gxdh123456
```

## On-device test incident and fixes (2026-12-24 21:22-21:28)

First on-device test after installing both APKs:

- Manager bootstrap **worked**: once the user opened `com.gxdh.kernelsu`,
  logcat showed `KsuDFRoot: policy applied: ret=650 commands` and
  `KsuDFRoot: userland deployed to /data/adb/ksu`. KKO was already live from
  an earlier run in the same boot.
- DFRoot background run **failed at ~5 min**:
  - `ExploitRunner.loadKsu()` waited only 1800×100 ms = **180 s** for
    `nativeKkoLive()`. The throttled 510,592-byte KKO page-cache patch was
    still progressing (`327680/510592` at 21:28:01) and needs roughly
    **8 minutes**.
  - At 21:26:00 the 180 s wait expired; `loadKsu` closed the window, waited
    another 120 s for cleanup, then threw `KKO not loaded` at 21:28:01.330.
  - `runFullChain`'s `finally` then stopped `ExploitService` while
    `patch_kko()` was still writing. With the FGS gone, the app UID became
    cached and Samsung's cgroup egress BPF started truncating loopback UDP
    `splice()` writes (`splice pipe->udp: 40 expected 56`, `errno=88`),
    so the remaining KKO patch failed.
  - The user still had working KernelSU because KKO was already loaded from
    before this run (same boot ID `fd8f1401-e5eb-481a-be55-b7b76a4d9a95`,
    uptime ~2.4 days). Re-running the exploit in the same boot unnecessarily
    re-patches KKO; do a real reboot for a clean fresh-boot test.

Also diagnosed the **blank log after re-entering**:

- Android destroyed and recreated `df.root.MainActivity` while it was in the
  background. The running exploit thread held the old Activity instance and
  kept calling `report()` on its old `binding`; the new Activity's
  `outputView` was never populated. Short backgrounding kept the same
  instance, so the log survived.

Fixes applied (DFRoot rebuilt at 21:32, 15,441,732 bytes, same cert):

- `ExploitRunner.loadKsu()` now waits up to **1800 s** for
  `nativeKkoLive()`, stops waiting immediately if `nativeIsDone()` reports a
  terminal native failure, and only then calls `nativeCloseWindow()`.
  It no longer uses the unreadable `/sys/module/kernelsu` / `/proc/modules`
  fallback from an app UID.
- `ExploitService` wake lock extended from 30 to **60 minutes** so the
  foreground service outlives the 8-minute KKO patch and cleanup.
- `MainActivity` mirrors `trace.log`:
  - `onResume` refreshes the log view from device-protected
    `/data/user_de/0/df.root/trace.log` and polls it every second while
    `runActive` or `ExploitService.isRunning()`.
  - `report()` still writes every line to `trace.log`, so recreated
    activities show continuing progress; `onCreate`/`onResume` restores it.
  - Starting a new run truncates `trace.log` (`resetTrace()`) and clears the
    output view.
- Do not stop the foreground service while `nativeRunAll` is still patching;
  a clean fresh-boot run needs ~8-10 minutes before KKO is live and cleanup
  completes.

## ADB Root deployment fix (2026-12-26)

The manager exposes ADB Root as supported (KSU feature `adb_root`), which
makes KKO launch `adbd` with `LD_PRELOAD=/data/adb/ksu/lib/libadbroot.so` and
root credentials. On device the feature could not be enabled because
`/data/adb/ksu/lib/libadbroot.so` was absent:

- `ManagerBootstrap` deployed the seven userland binaries but not
  `libadbroot.so`.
- `KsuCli.install()` calls `ksudshim.sh install --libadbroot <path>`, but the
  shim had no `install` handler.
- `mrun.sh hint` looked up the old manager package `me.weishu.kernelsu`
  instead of `com.gxdh.kernelsu`.

Fixes:

- `ManagerBootstrap` now reads the manager APK's own
  `nativeLibraryDir/libadbroot.so`, passes it as an eighth file to
  `Natives.deployUserland()`, and native `userland.cc` writes it to
  `/data/adb/ksu/lib/libadbroot.so` (mode 0755) in the same granted-root
  child. The bootstrap revision is bumped (2), so an existing same-boot
  prefs `ready_boot` marker forces the one-time redeploy after upgrading.
- `jni.cc` `deployUserland` accepts the eighth file; `ksudshim.sh` accepts
  the legacy `install --libadbroot <path>` call and copies it best-effort
  (the native bootstrap remains authoritative).
- `mrun.sh hint` now queries `com.gxdh.kernelsu` and can also refresh the
  copy from the manager native library directory.

## Pending on-device verification (requires approval)

1. `adb -s 192.168.178.58:5555 install -r dirtyfrag.apk` and install the
   rebuilt manager APK.
2. Launch DFRoot, grant notification permission, run **Launch Root**, switch
   to another app while it runs, and wait for the “DFRoot: KernelSU ready”
   notification.
3. Confirm `/proc/modules` contains `kernelsu`, DFRoot output shows native
   cleanup complete, and the manager opens without `Unable to create a shell`.
4. Confirm manager Superuser/Modules work and a root shell gives uid 0, and
   test a fresh-boot run (KKO absent, `/data/adb/ksu` perhaps present or
   removed) to verify self-bootstrap.

## On-device background/bootstrap test (2026-12-26)

Fresh reboot (`980e3a19-4dd1-4296-9747-603708283417`, no KKO), rebuilt APKs
installed. Launched DFRoot, tapped **Launch Root** at 20:03:54, switched to
launcher at 20:04:05:

- Native KKO patch completed and KKO went live at 20:11:13 (~7m19s); the 30s
  polling freeze previously seen with the old 1800 s wait no longer applies.
- Foreground service stayed `isForeground=true` throughout; `g_kko_live`
  triggered `KKO live; closing native window (service keeps cleanup active)`
  and cleanup completed at 20:11:19 (`run: DONE`, ~65 ms of writes).
- Background path posted `df.root` notification ID `57105`,
  `channel=dfroot_ready`, title **DFRoot: KernelSU ready**, text **Tap to open
  KernelSU manager**, with `PendingIntent` back to `df.root`.
- Tapping the notification brought DFRoot forward and launched
  `com.gxdh.kernelsu/me.weishu.kernelsu.ui.MainActivity` (PID 14680) within
  ~1 s. Manager logs:
  - `KsuDFRoot: policy applied: ret=650 commands`
  - `KsuDFRoot: userland + libadbroot deployed to /data/adb/ksu`
- Manager Home: **Working**, version `32601-2`, Superuser 16, Module 2.
  `com.gxdh.kernelsu` and `df.root` had no crash-buffer entries.
- Classic su validation is recorded in `docs/classic-su.md`:
  `/system/bin/sh -c "su -c id"` → uid 0, `ls -l /system/bin/su` resolves via
  the new stat redirect to `/system/bin/sh`.
- `/data/adb/ksu/lib/libadbroot.so` now exists (9,800 bytes, root 0755).
- Temp 30-minute `screen_off_timeout` used for testing was restored to 30,000 ms.

## Module install nsenter fix (2026-12-27)

Installing/updating modules from the manager failed right after
`mrun: entering init mountns` with exit code 1.

Root cause: the manager's libsu shell inherits the app's mount namespace, so
`mrun.sh ensure_init_ns()` must switch to init's mount namespace. On this
firmware:

- stock Android 14 toybox `nsenter` misparses `-t PID` with namespace flags and
  attempts to open `/proc/0/ns/mnt`;
- the bundled managed busybox has `unshare` but no `nsenter` applet.

Fix:

- Added `helper/dfnsenter.c` (static aarch64 helper, NDK r29), deployed as
  `/data/adb/ksu/bin/dfnsenter` (the ninth manager userland file; bootstrap
  revision 5).
- `mrun.sh` uses `dfnsenter` for all mount-namespace switches: init-ns entry,
  `peel_mount` for zygote/app namespaces, APEX cacerts injection, and the adbd
  namespace check.
- Updated `ManagerBootstrap.kt`, `jni.cc`, `userland.cc`, manual deploy helpers
  (`dfdeploy2`, `dfchmod`, `deploy.sh`), and asset lists.

Verified on the current rooted boot after installing the rebuilt manager APK
(`KernelSU_o1s-HZC2-v3-13-gbd0923a_32601-release.apk`):
`KsuDFRoot: userland + libadbroot deployed to /data/adb/ksu`,
`/data/adb/ksu/bin/dfnsenter` present (418,432 bytes, 0755), and invoking
`mrun.sh install /nonexistent_mrun_probe.zip` from the manager's mount
namespace logged `mrun: entering init mountns` followed by
`! Zip not found: /nonexistent_mrun_probe.zip` instead of the previous
`nsenter` exit 1.

## Module installer busybox PATH fallback (2026-12-27)

After the nsenter fix, `frida-ksu` install still failed during `customize.sh`
with `! network unreachable, using fallback 17.24.3` and then a download
error. The installer's `lib.sh` only tests for `curl`/`wget` (for API lookup
and download) and `xz`/`unxz`/`7z` (for extraction) in `PATH`.

On this firmware `/system_ext/bin` does not exist and the default `PATH`
contains no `curl`, `wget`, `xz`, or `unxz`. The bundled managed
`/data/adb/ksu/bin/busybox` (BusyBox v1.36.1-osm0sis) does provide `wget`,
`xz`, and `unxz` applets, but `/data/adb/ksu/bin` is not in `PATH` and only
real helper binaries live there.

Fix:

- `mrun.sh` and `ksudshim.sh` now call `setup_busybox_path()` at startup:
  if `/data/adb/ksu/bin/busybox` exists, it atomically populates
  `/data/adb/ksu/busybox-bin` via `busybox --install -s` (symlinks back to
  the managed busybox; avoids clobbering real `su`/`ksud` helpers in
  `/data/adb/ksu/bin`) and appends that directory to `PATH`.
- Because both the module installer (`mrun.sh`) and module action shim
  (`ksudshim.sh`) export this `PATH`, `customize.sh`, `install.sh`, and
  `action.sh` can use `wget`/`xz`/`unxz`.
- `ManagerBootstrap.kt` bootstrap revision bumped to 6 so the updated scripts
  are redeployed on the same boot.

Verified after installing the rebuilt manager APK
(`KernelSU_o1s-HZC2-v3-14-gb00e4b4_32601-release.apk`, SHA-256
`d906e3460e2e2ba0b0a940063376a57dc9174ce44ef8b3fe881f7278721698fc`):
`KsuDFRoot: userland + libadbroot deployed to /data/adb/ksu`; deployed
`mrun.sh`/`ksudshim.sh` match the workspace; `/data/adb/ksu/busybox-bin`
contains 353 applet symlinks (including `wget`, `xz`, `unxz`); and the
`frida-ksu` v17.24.3 module zip installed successfully, producing
`/data/adb/modules/frida-ksu/system/bin/frida-server` (85,826,152 bytes).
