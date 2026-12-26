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

## On-device verification (requires installing both APKs and loading new KKO)

The currently loaded KKO is the old one, so live stat rewrite / feature
handler cannot be exercised until a reboot + DFRoot exploit run loads the new
KKO. Test plan after approval:

1. Install rebuilt DFRoot + manager APKs.
2. Reboot, launch DFRoot, wait for KKO live + manager ready notification.
3. Open manager Settings → **Classic SU command** should be enabled
   (`supported`), default **Enable (Default)**.
4. As an allowlisted/superuser app run `Runtime.exec("su -c id")` and
   `Runtime.exec("sh -c 'su -c id'")`; both should return uid 0.
5. From adb shell (`uid 2000`, allowed by `allow_shell=1`) test
   `/system/bin/sh -c 'su -c id'` → uid 0 (old KKO currently fails).
6. Select the three modes and verify live disable/enable and post-reboot
   behavior.
