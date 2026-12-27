# Classic SU command support (SM-G998B / GXDH)

Date: 2026-12-26

## Symptom

Manager Settings showed **Classic SU command** greyed out (`suCompatStatus =
"unsupported"`), even though root apps commonly invoke `su` through a shell
(`Runtime.exec("su ...")`, `sh -c 'su -c ...'`) and failed to gain root.

## Root causes

1. **UI hardcoded unsupported.** `SettingsRepositoryImpl.getSuCompatStatus()`
   returned `"unsupported"` based on an older note that the KKO feature flag
   was dead. Both Compose settings screens enable the dropdown only when the
   status is `"supported"`.
2. **Feature handler was not registered under `nokprobe=1`.** KKO is loaded
   with `nokprobe=1`. In the RKP dispatcher-unavailable init path,
   `samsung_sucompat_hook_init()` returned immediately when `ksu_no_kprobe`
   was set, before calling `ksu_sucompat_init()`. As a result
   `KSU_FEATURE_SU_COMPAT` had no handler, so `Natives.isSuEnabled()` and
   `Natives.setSuEnabled()` could not read/write the flag.
3. **Shell PATH lookup failed before `execve`.** The RKP-safe direct su path
   lives in `ksu_su_grant_on_exec()` (sys_enter tracepoint): an allowlisted
   process executing `/system/bin/su` has its filename rewritten to
   `/data/adb/ksud` and gets an async root grant. This worked when a process
   called `execve("/system/bin/su")` directly (verified with
   `/data/adb/ksu/bin/busybox sh -c "/system/bin/su -c id"` → uid 0), but
   `/system/bin/sh -c 'su ...'` first stats each PATH directory. Because
   `/system/bin/su` has no on-disk file and the dispatcher/kprobes are
   disabled, the stat returned ENOENT and the shell never reached `execve`.
   The old `mrun.sh ensure_path_su` mirror could not help because
   `/system/system_ext/bin` does not exist on this firmware.
4. **The feature flag did not gate the direct path.** `ksu_su_grant_on_exec`
   and the LSM `bprm` hook granted SU paths regardless of
   `ksu_su_compat_enabled`, so the settings modes could not actually disable
   classic su.

## Fixes

### Kernel (KKO rebuild required)

- `kernel-ksu/hook/syscall_hook_manager.c`:
  - `samsung_sucompat_hook_init()` now calls `ksu_sucompat_init()` in the
    `ksu_no_kprobe` branch, registering `KSU_FEATURE_SU_COMPAT` after
    `ksu_feature_init()`.
  - `ksu_sys_enter_handler()` calls the new stat rewrite helper for
    `__NR_newfstatat`, `__NR_faccessat`, `__NR_statx` (and
    `__NR_faccessat2` when defined).
- `kernel-ksu/feature/sucompat.c` / `sucompat.h`:
  - New `ksu_sucompat_rewrite_stat()`: for allowlisted UIDs and paths
    `/system/bin/su` or `/system/xbin/su`, rewrites only the lookup path
    argument to `/system/bin/sh` using the user stack (same nofault pattern
    as the exec redirect). The shell now sees an executable entry and then
    calls `execve("/system/bin/su")`, which is redirected to ksud and gets
    the deferred root grant.
  - `ksu_su_grant_on_exec()` skips su paths (`SU_BIN_PATH`, `SU_ALIAS1..3`)
    when `ksu_su_compat_enabled` is false, while keeping internal paths
    (zygisk bless, sulog drainer, ksuev, adb-root shell) working.
  - `ksu_bprm_su_hook()` also checks `ksu_su_compat_enabled` before granting
    the real `/data/adb/ksu/bin/su`.
- New KKO: 512,512 bytes, SHA-256
  `d678b74eb3cf77a16a85a35bb703a04e701bd8bab084882b65e13ea5819812c3`.
  Superseded 2026-12-27 by the 513,384-byte KKO, SHA-256
  `49e7b8f946ce4a79b45ad05498014dfa98c33163eef84785772180b4b840c4fe`,
  adding the `u:r:su:s0` default root domain and ADB-root transition fix.

### Manager / shim

- `SettingsRepositoryImpl.getSuCompatStatus()` now returns `"supported"`.
- `SettingsViewModel` derives the initial dropdown mode from the persisted
  `su_compat_mode` pref first, then the live KKO value, so mode 1 ("Disable
  until reboot") and mode 2 ("Always disable") display correctly.
- `ManagerBootstrap` re-applies mode 2 (`Natives.setSuEnabled(false)`) on
  manager startup; modes 0/1 rely on KKO's default `true` at boot (mode 1 is
  persisted as pref 0, so it becomes enabled again after a reboot).
- `ksudshim.sh` accepts `feature save` / other feature calls as success
  no-ops; live feature values still come from the direct KSU driver ioctls.

## Build artifacts (local, 2026-12-26)

- DFRoot: `dirtyfrag.apk` 15,443,464 bytes, cert SHA-256
  `3fa44f89df88f23d6f4fd8dc960ab5274fe9e6584a1506617b447c9a0ad79062`
  (matches installed `df.root`).
- Manager: `manager/app/build/outputs/apk/release/KernelSU_o1s-HZC2-v3-8-g76b5049_32601-release.apk`
  7,227,000 bytes, cert SHA-256
  `9097533fa9dfb7992485776a783ecea7d0421b9ed82ad9d30c0bebd4a5d5b1d9`
  (matches installed `com.gxdh.kernelsu` and KKO expected signer).
- `app/src/main/assets/kko` and `app/src/main/jni/kko-kernelsu.ko` updated
  to the rebuilt KKO.

## On-device verification (2026-12-26 20:03–20:13 CET)

Rebooted into fresh boot ID `980e3a19-4dd1-4296-9747-603708283417` (no KKO),
installed both rebuilt APKs, launched DFRoot, tapped **Launch Root** at
20:03:54 and immediately switched to the launcher to exercise the background
path.

- KKO (new 512,512-byte asset) finished patching and loaded at 20:11:13
  (~7m19s); native cleanup completed at 20:11:19 (`run: DONE`).
- The FGS stayed foreground the whole run and stopped cleanly after cleanup.
- Background completion posted notification `df.root id=57105`
  (`channel=dfroot_ready`): **“DFRoot: KernelSU ready / Tap to open KernelSU
  manager”**. Tapping it at 20:12:38 opened DFRoot → manager `MainActivity`.
- Manager bootstrap logs: `KsuDFRoot: policy applied: ret=650 commands` and
  `KsuDFRoot: userland + libadbroot deployed to /data/adb/ksu` at 20:12:59.
  `/data/adb/ksu/lib/libadbroot.so` exists (9,800 bytes, root 0755).
- Manager Home shows **Working**, version `32601-2`, Superuser 16, Module 2.
- Manager Settings → **Classic SU command** is enabled (not greyed) and shows
  **Enable (Default)**. Since the UI derives this from the live feature,
  `KSU_FEATURE_SU_COMPAT` is registered and reports enabled.
- From adb shell UID 2000:
  - `/system/bin/sh -c "su -c id"` → `uid=0(root) gid=0(root)`.
  - `/system/bin/sh -c "/system/bin/su -c id"` → `uid=0(root)`.
  - `ls -l /system/bin/su` shows the redirected `/system/bin/sh` stat
    (312,056 bytes) and `command -v su` returns `/system/bin/su`, confirming
    the tracepoint stat rewrite.
- No crash-buffer entries for `df.root` or `com.gxdh.kernelsu`; manager stayed
  in the foreground. Temporary 30-minute screen timeout was restored to
  30,000 ms afterward.

The three modes were not toggled during this run; the underlying feature
ioctl, `getSuCompatStatus=supported`, live enabled readback, and the
exec/stat classic su flows were all exercised.
