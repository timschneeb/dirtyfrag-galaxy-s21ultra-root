# GXDH (SM-G998B, 5.4.242-28575149) findings — 2026-10-18

Status of the p3s/GXDH port against the v3.0 master base. Everything below was
verified on the device (`R3CR60K6RSL`, G998BXXSBGXDH, locked BL).

## What works

- **Exploit chain**: DirtyFrag page-cache writes → libc++ stage (abstract
  `@sud` socket, fork-per-client) → carrier (`/vendor/lib64/libbodyid.arcsoft.so`)
  → grandchild insmod (`vendor_modprobe` transition) → `dfr0` + `dfm0`.
- **Carrier stager**: `dfmod/df_self_v4b.c` (import-free; raw
  `selinux_enforcing` store; no file I/O in init — file I/O from module init
  panics on this kernel).
- **KernelSU LKM (v3.0 with dpolicy)**: builds for GXDH
  (`scripts/build-kko-gxdh.sh`; empty `__versions` = upstream artifact shape),
  loads via the stage `'K'` command with
  `insmod <carrier> nokprobe=1 allow_shell=1 nopolicy=1`
  → `kernelsu` in `/proc/modules`, `/proc/ksu_dpi` present.
- **KSU supercall interface**: `ksud` (3.2.5) works from the shell uid
  (`allow_shell=1`): `ksud dep debug su` yields a **uid=0 root shell**
  (`ksud kernel`/`feature`/`profile`/`sepolicy` commands all functional),
  `ksud insmod <ko>` loads modules kernel-side, bypassing SELinux
  `module_load` (the caller is killed afterwards — one-shot semantics).
- **Manager 32601**: matches the KKO's expected signature; displays
  kernel/device info. Its RootService crashes with
  `Secure dex '/data/user_de/0/me.weishu.kernelsu/cache/main.jar' not allowed`
  (ART writable-dex check; unrelated to KSU state).

## What is blocked (RKP on this firmware)

The HZC2/fork design leans on runtime SELinux permissiveness
(`selinux.c: "transive_to_domain: stubbed (permissive carries)"`).
On GXDH that permissiveness cannot be obtained:

| route | result |
|---|---|
| raw store to `selinux_enforcing` (0xffffffc011f68538) | read back 1 immediately (RKP) |
| `/sys/fs/selinux/enforce` write (uid 0 shell) | write rc=0, value stays 1; tight-loop race loses |
| text patch `avc_has_perm*` / `task_defex_*` via `aarch64_insn_patch_text` (process context, stager) | **device hard-reset** |
| LSM hook-slot edit (`selinux_hooks[]` → allow stubs, `set_memory_rw`) from the stager | **device hard-reset** |
| KKO policy publish (`insmod ... nopolicy=0`, init-time `apply_kernelsu_rules`) | **device hard-reset** |
| `ksud sepolicy apply` (KKO `handle_sepolicy` snapshot path) | task killed, no effect |

Consequences: no `ksu` SELinux domain ⇒ escapes keep the caller's domain
(shell/app); `/data/adb` stays unreachable (SELinux `search` denial even as
uid 0); the userland cannot be deployed by a root shell (only by an
init-domain actor, i.e. the exploit stage — which has no shell ladder: the
GXDH libc++ code cave is 1248 B and the current stage is 1244 B).

`ksud insmod` module inits run in an **atomic context**: any sleeping call
(`filp_open`, stop_machine, `set_memory_*`) kills the task and the module is
not loaded. Only no-sleep inits work there (e.g. `df_self_v4b`).

## App-side gap

The app (untrusted_app) cannot connect to the stage's abstract `@sud` socket
(`'K' command send FAILED`, `probe: CONNECT FAILED`) — SELinux
`connectto` check. The shell uid can (`/data/local/tmp/sudc 'K'`). So the
KKO load currently needs one adb-side send; making the stage auto-insmod the
carrier with flags at trigger time (grandchild argv += flags) would remove
the dependency.

## Known-good flag set (GXDH)

`insmod <carrier> nokprobe=1 allow_shell=1 nopolicy=1`

Do NOT drop `nopolicy=1` (policy publish → device reset) and do not pass
`nokprobe=0` (kprobe text patches are RKP-guarded).

## Next options

1. Stage rebuild (space-trimmed) that runs `deploy.sh` from the init-domain
   worker (master's ladder) — the only route proven to deploy the userland
   on HZC2; needs ~60 bytes of cave savings.
2. Grandchild-with-flags design: KKO in the carrier from the start, flags in
   argv → no socket needed for the load; stager patch `set_mem_ro`-free.
3. Manager/RootService writable-dex fix (fixes the manager's install UI).
