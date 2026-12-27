# Scene root failure: SELinux root domain fix (2026-12-26)

## Symptom

Scene (`com.omarea.vtools` N1 2026.09 Alpha5) was stuck logging:

```
E Scene: Daemon [onConnectFail]
```

No `scene-daemon` stayed running on Scene's configured port, and the UI
reported `setWorkingMode(root) Fail!`.

## Root cause

The KKO build loaded by DFRoot used `u:r:init:s0` as the default root-profile
SELinux domain (`KSU_DEFAULT_SELINUX_DOMAIN` and the manager's `use_default`
profiles). On this Samsung policy, the root shell in `init` is heavily
restricted and toybox children transition to `toolbox`:

- `touch /cache/USER-NAME` (Scene's root check) fails because `toolbox` cannot
  write `cache_file`.
- `dumpsys`, `cmd appops`, `am` run as `init` but binder `call` to
  `servicemanager` is denied.
- Scene's `up.sh` therefore takes the non-root fallback branch, copies
  `scene-daemon` to `/data/local/tmp`, runs it as UID 2000 in `shell`, where
  `fs_bpf` access and root operations are denied.
- `adb shell` `su` suffered from the same `u:r:init:s0`/`toolbox` limitations.

Scene's actual TCP port in this version is `14754` from
`com.omarea.a.C0150a` (`DaemonConfig(port=14754, "4.0.0", "2026.09.08 00:55")`),
which overwrites p90's initial default `8788` in `p90.H0()`.

## Fix

Samsung's stock policy already defines `type su` as a domain (`su` is in the
`domain` type attribute and authorized for role `r`), but leaves it with
almost no permissions. We populate it dynamically without creating a new type:

- `helper/policy/gen_su_domain.py` generates
  `helper/policy/su_domain.bin` (37 commands; also packaged as
  `manager/app/src/main/assets/su_domain.sepolicy`):
  - `type_state permissive su` (kept for upstream parity; it is inert on
    production GXDH because `CONFIG_ALWAYS_ENFORCE` makes `permissive_map`
    unused — the allow-all rules below are what actually grant root powers)
  - adds `su` to `mlstrustedsubject`, `netdomain`, `bluetoothdomain`
  - `allow su` all classes/permissions, plus reciprocal Magisk/KSU rules
    (servicemanager, logd, hwservicemanager, fd/fifo/unix, binder,
    system_server, init). The `memfd_file` class does not exist in this
    Samsung policy, so those five rules are intentionally omitted.
  - `allowxperm su` for `blk_file`, `fifo_file`, `chr_file`, `file` ioctls
  - reuses the stock `su` type; no `TYPE` command is needed (lower risk than
    adding a new policydb type live).
- `ManagerBootstrap.kt` (BOOTSTRAP_REVISION=3, POLICY_REVISION=2):
  - concatenates `pol_all.sepolicy` (650 commands) + `su_domain.sepolicy`
    (37 commands) and applies both in one `setSepolicy` call (687 total).
  - migrates existing `.allowlist` entries with `allow_su=true` to a custom
    root profile: `rootUseDefault=false`, uid/gid 0, supplementary group 0,
    full capabilities `0..40`, `context="u:r:su:s0"`, template
    `o1s.fullroot`, preserving non-root settings.
- KernelSU KKO source for the next load:
  - `KSU_DEFAULT_SELINUX_DOMAIN` changed to `u:r:su:s0` so `allow_shell`,
    manager, and any new `use_default` root grants use the `su` domain.
  - `KERNEL_SU_CONTEXT` remains `u:r:init:s0` for late-load init/KSU cred
    setup before the manager publishes policy.
  - `escape_to_root_for_adb_root()` now tries `KSU_ROOT_DOMAIN_CONTEXT`
    (`u:r:su:s0`) first and falls back to `u:r:init:s0` only on failure.
  - `is_task_ksu_domain()` accepts both `u:r:init:s0` and `u:r:su:s0`, so
    sucompat, DEFEX and root-UCL checks work in the `su` domain.
  - Rebuilt KKO with `u:r:su:s0` default and the ADB-root transition fix
    (513,384 bytes, SHA-256
    `49e7b8f946ce4a79b45ad05498014dfa98c33163eef84785772180b4b840c4fe`)
    embedded in the DFRoot APK; loaded and verified on 2026-12-27.

## On-device verification (current boot)

- Installed updated manager
  `KernelSU_o1s-HZC2-v3-10-gd97f3f2_32601-release.apk` (cert SHA-256
  `9097533f...d5b1d9`).
- Manager bootstrap log:
  - `policy applied partially: ret=687 expected=692` on the earlier 42-command
    build; kernel dmesg showed only commands #676–#680 (`memfd_file`, missing
    class) failed. Those five rules were removed; the final batch has 37
    commands and expects ret=687.
  - `root profiles -> u:r:su:s0: updated=15 failed=0 total=15`.
- Verified as Scene's UID via `busybox setuidgid 10553 ... su -M -c ...`:
  - `id` -> `uid=0(root) gid=0(root) context=u:r:su:s0`
  - `cmd appops get com.omarea.vtools RUN_IN_BACKGROUND` -> `allow`
  - `touch /cache/dfroot_probe` / `ls` / `rm` all succeed in `u:r:su:s0`
- Started Scene's own `up.sh` through `su -M` with `export port=14754`:
  - `Scene-Daemon OK!`
  - one root `scene-daemon` process runs as `u:r:su:s0`, root
  - app log switched from `Daemon [onConnectFail]` to
    `Daemon [onConnected]` at 21:00:03; no further connect failures.
- Follow-up 2026-12-27: loaded the rebuilt KKO (513,384 bytes, `49e7...`)
  via the fast exploit on fresh boot `51e318c5-4ff5-4c4d-8612-1740a97b79bf`;
  manager policy applied ret=687, 15 root profiles, `su -c
  "cat /proc/self/attr/current"` -> `u:r:su:s0`, `su -c id` -> uid 0 with
  context `u:r:su:s0`, and `/sys/fs/pstore` was readable via `su`.

## Follow-up

- After the next fresh reboot + DFRoot run, confirm:
  - `adb shell` `su -c` context is `u:r:su:s0` and `cmd appops get` works.
  - Manager log on fresh policy reports `policy applied: ret=687 commands`.
  - Scene root mode starts and connects without the ADB fallback.
