# GXDH (SM-G998B / S21 Ultra) port — technical findings

Target device: **Samsung Galaxy S21 Ultra 5G, SM-G998B (`p3s`), Android 14,
build `G998BXXSBGXDH`, kernel `5.4.242-28575149-abG998BXXSBGXDH`**.
Verified on a locked-bootloader device. Root is ephemeral per boot.

> **2026-12-24 update:** the steps below were the original manual bring-up
> (helpers + `dfpol` on every boot). The app now automates them: DFRoot waits
> for KKO, closes its native window, and launches the manager
> (`com.gxdh.kernelsu`), which applies embedded `pol_all.sepolicy` and deploys
> `/data/adb/ksu` itself via `KSU_IOCTL_GRANT_ROOT` before libsu starts. DFRoot
> also runs the exploit under a `specialUse` foreground service + wake lock,
> so switching away no longer pauses/aborts the run. See
> `README.md` and `docs/background-bootstrap.md`. The historical findings
> below still describe the underlying exploit/policy behavior.

## Current status (working)

- **Exploit chain**: DirtyFrag page-cache writes → `crash_dump64` splicehelper
  → carrier overwrite (`/vendor/lib64/libbodyid.arcsoft.so`) with patched KKO
  → libc++ hook → stage grandchild `insmod` in `u:r:vendor_modprobe:s0` with
  `nokprobe=1 allow_shell=1 nopolicy=1` → `kernelsu` live in `/proc/modules`.
- **Userland deployment**: `/data/adb/ksu` populated by `dfdeploy2`
  (`sid_after=u:r:init:s0`, status `DONE bad=0`), permissions fixed by
  `dfchmod` (`ndirs=25 nfiles=141 nerr=0`).
- **Live SELinux policy**: `dfpol` + `pol_all.bin` (650 commands) returns
  `set_sepolicy_ioctl_rc=650 errno=0`; device stays alive.
- **KernelSU manager**: version 32601 (`o1s-HZC2-v2-4-ga28b16b`) reports
  `Working <LKM> [Jailbreak mode]`. Superuser app list loads (743 packages
  observed: `KsuService: getUserIds: [0]`, `getPackages: 743`,
  `SuperUserRepository: load cost: 94`); Module and Settings screens work.
- **Root shell**: `/data/adb/ksu/bin/su` works with or without a PTY and gives
  uid 0; manager libsu root shells are children of the manager process with
  `/proc/<pid>/attr/current` = `u:r:init:s0`. External commands run in the
  `toolbox` domain via the normal init → toolbox transition.
- Installed apps are left untouched (Revolut remains installed).

Verified artifacts from the last successful run:

| Artifact | Size | SHA-256 |
|---|---:|---|
| `dirtyfrag.apk` (v3.0) | 15,433,796 | `fa4be44f3f59e60beb28d56f9c095685407df0ddbfd0fffbcc41bf247485d3d0` |
| `kko` / `kernelsu.ko` | 510,584 | `442f25d49e6e9fe9ff7847b244ce97775880c40b5116945f48562b0e868bacde` |
| `helper/policy/pol_all.bin` | 43,384 | `83cf6bb380fef5d8a3b470e207df0288f260ba60cc41005ab3158d43e71617cb` |

## Platform constraints

- Non-GKI Samsung vendor kernel; **KASLR is enabled** and the runtime slide
  changes every boot. Runtime addresses are derived from an exported-symbol
  anchor (`&system_wq - 0xffffffc011b6f180UL`). KKO still resolves symbols at
  runtime via its custom resolver.
- **Corrected 2026-12-27:** production GXDH user builds **are** compiled with
  `CONFIG_ALWAYS_ENFORCE` (Samsung's SELinux Makefile forces
  `-DCONFIG_ALWAYS_ENFORCE=true`). Disassembly of the actual stock kernel from
  `other/boot.img` at `avc_denied` (`0xffffffc01069521c`) shows it only loads
  the `selinux_enforcing` global (`0xffffffc011f68538`) and ORs the
  `AVC_STRICT` bit; it never tests `AVD_FLAGS_PERMISSIVE` (which compiles to
  `0x0000`). `security_compute_av` calls `ebitmap_get_bit` on
  `policydb.permissive_map` but discards the result. The earlier note that
  permissive bits are honored was wrong: `policydb.permissive_map` is inert
  on production GXDH.
- `selinux_enforcing` itself is plain writable memory once the KASLR slide is
  applied. Writing `0` to `0xffffffc011f68538 + slide` works (SELinux becomes
  permissive and `getenforce` reads `Permissive`); the carrier uses this
  briefly, and the hook restores enforcement by writing `1` to
  `/sys/fs/selinux/enforce` (selinuxfs calls `enforcing_set()` and
  `avc_ss_reset()`, and this write succeeds while enforcing is cleared).
- Stock policy has **no** `security:load_policy` allow for any domain and only
  `adbd` has `security:read_policy` on `/sys/fs/selinux/policy`.

### Routes tested on GXDH

| Route | Result |
|---|---|
| Raw store to `selinux_enforcing` at the dynamic slide | **works**: write `0` -> Permissive (carrier); earlier read-back `1` was due to stale unslid addresses |
| `/sys/fs/selinux/enforce` write as root | write `1` works and restores Enforcing (`avc_ss_reset`); write `0` is forced back to `1` by `CONFIG_ALWAYS_ENFORCE` |
| kprobe/text patch of `avc_has_perm*` / `task_defex_*` | **device hard reset** (unnecessary now) |
| LSM hook-slot edit (`selinux_hooks[]`) | **device hard reset** |
| KKO policy publish at module init (`nopolicy=0`) | loads, then **kernel panic / reset** (tested 2026-12-27) |
| Plain-text `ksud sepolicy apply sp.txt` | task killed / no effect |

Consequences for the implementation:

- KKO must be loaded with `nokprobe=1 allow_shell=1 nopolicy=1`.
- SELinux changes are applied **after KKO load** through KKO's
  `KSU_IOCTL_SET_SEPOLICY` using the binary batch format (`dfpol`).
- KKO was patched so its snapshot/publish path works under the stock policy
  (see below).

## KKO patches for GXDH

1. **Root/SELinux context** (`selinux/selinux.h`, `policy/allowlist.c`,
   `selinux/selinux.c`):
   `KERNEL_SU_CONTEXT` remains `u:r:init:s0` for init/KSU-credential setup;
   `KSU_DEFAULT_SELINUX_DOMAIN` and `KSU_ROOT_DOMAIN_CONTEXT` are
   `u:r:su:s0`. ManagerBootstrap migrates allowlisted app root profiles to
   `u:r:su:s0`, while shell UID 2000 uses KKO's `default_root_profile`.
   `is_task_ksu_domain()` accepts both `init` and `su` contexts, and
   `escape_to_root_for_adb_root()` now tries `u:r:su:s0` with fallback to
   `u:r:init:s0`.
   The 2026-12-27 rebuilt KKO (513,384 bytes, SHA-256
   `49e7b8f946ce4a79b45ad05498014dfa98c33163eef84785772180b4b840c4fe`) verified
   `su -c id` -> `context=u:r:su:s0` and readable `/sys/fs/pstore`; the
   previous 512,512-byte KKO shipped with the `init` default and dropped
   shell `su` children into `toolbox`.
2. **Policy snapshot** (`compat/selinux_snapshot_54.c`):
   - `/sys/fs/selinux/policy` open/read requires `security:read_policy`, which
     only `adbd` has in stock policy.
   - Snapshot now prepares a temporary cred with `ksu_b_prepare_creds()`,
     applies `setup_selinux("u:r:adbd:s0", reader_cred)`, and uses
     `override_creds(reader_cred)` around the open/read of
     `/sys/fs/selinux/policy`; restores creds and aborts the temporary cred on
     all exit paths.
3. **Policy publish** (`compat/selinux_publish_54.c`):
   - Opens `/sys/fs/selinux/load` and locks the selinuxfs mutex under
     `override_creds(ksu_cred)` as before.
   - Skips the explicit `security:load_policy` `avc_has_perm()` check (no
     domain can satisfy it on stock policy), then validates
     `latest_granting` / `same_context_schema`, swaps `ss->policydb` under
     `policy_rwlock`, and runs `avc_ss_reset` + selinuxfs/netlink/xfrm
     notifications.
4. **Manager signature constants** (`scripts/build-kko-gxdh.sh`):
   `KSU_EXPECTED_SIZE=0x57a`,
   `KSU_EXPECTED_HASH=9dc9433be550b8c9e45b4f538e3411d2b3574fcb9ebea438745e6c74248c7248`,
   `KSU_GIT_VERSION=2601`, `KSU_MANAGER_PACKAGE=me.weishu.kernelsu`.
   The shipped KKO is built with empty `__versions` to match the loadable
   artifact shape used on this kernel.

## Exploit details

### Chain and flags

- `exp.c` verifies 16-byte blocks with CBC write primitives over an IPsec
  transport transform using UDP encapsulation (`openUdpEncapsulationSocket`).
- `patch #1`: `crash_dump64` ← 1,392-byte `splicehelper`.
- **Current fast two-stage path (2026-12-27, Android 14 / 5.4):**
  `patch_ko` writes the 9,536-byte stripped `df_fast_stage.ko` (SHA-256
  `7f8af8ec6fe12e34c65ae6df40cd2ca869791076178e49d7ee6f84fc5a0e11e5`) into the
  vendor carrier and verifies it; the old 512 KB KKO page-cache loop
  (`patch_kko`, ~7 min at 300 ms/512 B throttle plus per-block helper execs)
  is skipped. `libcxx.S` first insmods the carrier without flags, then
  insmods `/data/user_de/0/df.root/kko` directly with
  `nokprobe=1 allow_shell=1 nopolicy=1`; after step 2 succeeds it writes `1`
  to `/sys/fs/selinux/enforce` to restore Enforcing before creating the
  success markers (the hook still fits within the 1,248-byte cave). The
  carrier computes the runtime KASLR slide and clears the live
  `selinux_enforcing` global (`0xffffffc011f68538 + slide`); it does no file
  I/O, workqueue copying or permissive-map editing. The loaded module is
  `kernelsu`; the shipped classic-su/root-domain KKO is 513,384 bytes,
  SHA-256 `49e7b8f946ce4a79b45ad05498014dfa98c33163eef84785772180b4b840c4fe`.
- **Legacy single-stage path** (non-5.4 or `loadKko=false`): an older
  carrier/KOO is patched into the vendor file and `libcxx.S` mode byte 0
  insmods the carrier directly with the KKO flags. See `docs/fast-stager.md`.
- KKO marks `/dev/dfINIT` during init, but init runs in `vendor_modprobe` SID
  and cannot create that device node; the marker is therefore usually absent.
  `ExploitRunner.loadKsu` now uses native `nativeKkoLive()` (`dfr0` + `dfm0`
  markers) instead, then closes the window, waits for cleanup, and launches the
  manager.

### Why `splice pipe->udp: 40 expected 56` happened

- `do_one_write_cbc` queues 3 pipe buffers: ESP header (24) + ciphertext (16)
  + ICV (16) = 56 bytes, then `splice()`s them to a connected UDP socket.
- The first two buffers are sent with `MSG_MORE`/`MSG_SENDPAGE_NOTLAST` (40
  bytes). The third pushes the datagram through `ip_finish_output` →
  `BPF_CGROUP_RUN_PROG_INET_EGRESS`.
- When the app UID becomes cached/background (e.g. Recents gesture), Samsung's
  cgroup egress BPF drops/errors the skb. `udp_sendpage` fails after the first
  40 bytes; `__splice_from_pipe` returns the partial positive count 40 and
  hides the error.
- Fixes in `exp.c` / `MainActivity.java`:
  - `patch_file_cbc` waits while `!g_foreground` before each block and retries
    the same block if a write fails while backgrounded.
  - `do_one_write_cbc` logs FIONREAD `pipe_before`/`pipe_after` and errno on
    splice failures.
  - Updated 2026-12-24: the activity now starts `ExploitService` (foreground
    service + partial wake lock), keeps `g_foreground` true while the service
    runs, and no longer aborts the `/dev/df` wait or load when backgrounded.
    An explicit background test on the phone is still pending; see
    `docs/background-bootstrap.md`.
  - The earlier manual rule was: keep DFRoot foreground/awake and do not
    launch a second run; overlapping runs corrupted the carrier page cache in
    earlier testing.

### Carrier page-cache eviction / retry

- In run 9, round 0 patched all chunks but sampled verification reported
  `43/499 bad`; page-cache pages had reverted over the ~6.6 minute round.
- `patch_kko` re-patches `crash_dump64` before every 32 KiB chunk, samples one
  16-byte block every 1,024 bytes (499 samples), and retries from offset 0 up
  to 5 rounds. Round 1 achieved `0/499 bad`, followed by
  `KKO: patched ok — ready for shell insmod`, `* triggering...`,
  `stage: insmod exit 0`, `***SUCCESS***`.

## KKO supercalls and root grant

- `KSU_INSTALL_MAGIC1=0xDEADBEEF`, `KSU_INSTALL_MAGIC2=0xCAFEBABE`:
  `syscall(__NR_reboot, magic1, magic2, 0, &fd)` causes KKO's syscall-entry
  tracepoint to install a `[ksu_driver]` anon-inode fd via task_work.
- `KSU_IOCTL_GRANT_ROOT = _IOC(_IOC_NONE, 'K', 1, 0)` has perm check
  `allowed_for_su`; with `allow_shell=1`, a shell UID caller is allowed.
  It calls `escape_with_root_profile()` → uid 0, full caps, SID
  `u:r:init:s0`.
- After the SID transition, ioctls on the original fd fail with `EACCES`
  (fd use from init context); calling the magic reboot a **second** time yields
  a fresh init-owned driver fd (`fd2=4`) for `SET_SEPOLICY` etc.
- Observed KKO info: version `32601`, flags `0x5` (LKM | LATE_LOAD), features
  `5`, uapi `2`, manager appid `10473`. Feature support:
  `su_compat=0`, `kernel_umount=0`, `sulog=1(0)`, `adb_root=1(0)`,
  `selinux_hide=1(0)`. `su_bprm` LSM hook is installed; explicit
  `/data/adb/ksu/bin/su` exec grants root via that hook once the file is
  accessible.

## Live SELinux policy batches

### Binary batch format (`handle_sepolicy`)

- `KSU_IOCTL_SET_SEPOLICY = _IOC(_IOC_READ | _IOC_WRITE, 'K', 4, 0)`;
  `struct ksu_set_sepolicy_cmd { __u64 data_len; __aligned_u64 data; }`.
- Payload is a sequence of commands:
  `struct { u32 cmd; u32 subcmd; }`, followed by `argc(cmd)` strings each
  encoded as `[u32 len][len bytes][NUL]`, where `len == 0` means `ALL`/NULL
  (encoded as a single NUL byte). `NORMAL_PERM` has 4 args:
  `src type`, `target type`, `class`, `one permission` (or empty = all).
- Commands:

  | cmd | name | argc | subcommands / meaning |
  |---:|---|---:|---|
  | 1 | `NORMAL_PERM` | 4 | 1=allow, 2=deny, 3=auditallow, 4=dontaudit |
  | 2 | `XPERM` | 5 | ioctl/range rules |
  | 3 | `TYPE_STATE` | 1 | permissive/enforce |
  | 4 | `TYPE` | 2 | add type |
  | 5 | `TYPE_ATTR` | 2 | add typeattribute |
  | 6 | `ATTR` | 1 | add attribute |
  | 7 | `TYPE_TRANSITION` | 5 | src, tgt, cls, default type, object (empty = process/type rule) |
  | 8 | `TYPE_CHANGE` | 4 | type_change/member |
  | 9 | `GENFSCON` | 3 | genfs path context |

- `handle_sepolicy()` snapshots current policy into a private copy, applies the
  batch (logging failures per command and continuing), then
  `ksu_policy_54_publish()` serializes/reparses, verifies the context schema,
  swaps the policydb, and resets AVC. Its return value is the number of
  accepted commands (positive) or negative errno if the batch header/parse
  fails. All rule batches below returned their exact accepted command counts.

### Batches (`helper/policy/`)

| Batch | Size | Commands | Purpose |
|---|---:|---:|---|
| `pol_fix.bin` | 10,629 | 177 | Core fd/fifo/unix/process pairs (`init`, `untrusted_app`, `sec_system_init_shell`), `init`/`sec_system_init_shell`↔`adbd`/`shell`, `adb_data_file`/`shell_data_file` access for shell/untrusted_app/init/sec_system_init_shell/toolbox, `fuse`, `system_file`/`toolbox_exec`, toolbox IPC |
| `pol_appfix.bin` | 1,326 | 26 | `init` and `zygote` access to `app_data_file` (dir/file/lnk), `init`↔`zygote` fd/fifo/unix + process perms (main.jar read and pipe capture) |
| `pol_binderfix.bin` | 463 | 8 | `zygote` binder call/transfer + fd to `servicemanager`, `surfaceflinger`, `system_server` |
| `pol_svcfix.bin` | 30,255 | 426 | `zygote` `service_manager:find` for all service types (union of `system_server_service`, `app_api_service`, `service_manager_type`) |
| `pol_apkfix.bin` | 299 | 6 | `zygote` access to `apk_data_file` (dir/file/lnk) and `zygote`→`adbd` fd/fifo/unix |
| `pol_shelltrans.bin` | 58 | 1 | `TYPE_TRANSITION` override: `init` + `shell_exec` + `process` → `init` (instead of `sec_system_init_shell`) |
| `pol_shelltrans2.bin` | 118 | 2 | `allow init shell_exec:file { entrypoint execute_no_trans }` (required when transition target equals source domain) |
| `pol_binderfix2.bin` | 236 | 4 | `untrusted_app` ↔ `zygote` `binder { call transfer }` (fixes libsu `RootService` bind transaction) |
| **`pol_all.bin`** | **43,384** | **650** | Concatenation of all eight batches in the order above; apply after every boot |

`pol_all.bin` SHA-256:
`83cf6bb380fef5d8a3b470e207df0288f260ba60cc41005ab3158d43e71617cb`.

### Why the shell transition override was needed

- Stock policy has `typetransition init shell_exec -> sec_system_init_shell`.
  Manager libsu's root shell was therefore `u:r:sec_system_init_shell:s0`; it
  could not execute `app_process64` (`zygote_exec`), and its children could not
  run the manager's `RootServerMain`/`KsuService` flow.
- Overriding `init shell_exec process` to `init` keeps init-root shells in
  `u:r:init:s0`; `pol_shelltrans2.bin` supplies the required `entrypoint`
  permission for same-domain exec. Subsequent `app_process64` exec takes the
  normal `init zygote_exec -> zygote` transition, where the `pol_appfix`,
  `pol_binderfix`, `pol_svcfix`, and `pol_apkfix` rules provide the runtime
  access `RootServerMain` needs.
- Manager → root process binder transactions then need
  `untrusted_app ↔ zygote binder call/transfer` (`pol_binderfix2.bin`),
  because `RootServiceServer.connect()` sends a `Messenger` binder across.

## Manager / libsu RootService debugging summary

Manager `KsuCli.createRootShell()` tries `/system/bin/su` (ENOENT), `su`
(EPIPE), then falls back to `sh`. With the policy fixes, that fallback shell
runs with uid 0 and SID `u:r:init:s0`; `KsuCli` root commands via
`/data/adb/ksu/ksudshim.sh` and libsu work.

libsu 6.0.0 `RootServiceManager.startRootProcess()` dumps `main.jar` to the
manager's device-encrypted cache
(`/data/user_de/0/me.weishu.kernelsu/cache/main.jar`) and launches (via the
root shell):

```
CLASSPATH=<main.jar> /system/bin/app_process64 -Xnoimage-dex2oat \
  --nice-name=me.weishu.kernelsu:root:0 /system/bin \
  com.topjohnwu.superuser.internal.RootServerMain \
  'me.weishu.kernelsu/me.weishu.kernelsu.ui.KsuService' 10473 start
```

`RootServerMain` (`RootServiceServer`) broadcasts its binder over
`com.topjohnwu.superuser.RECEIVER_BROADCAST`; the manager's receiver calls
`IRootServiceManager.connect(m.getBinder())` and binds the service. Steps that
were fixed:

1. `main.jar` unreadable / `ClassNotFoundException: RootServerMain` from
   init/zygote → `pol_appfix.bin`.
2. Binder to servicemanager failed (`FAILED BINDER TRANSACTION`, parcel 92) →
   `pol_binderfix.bin`.
3. `IPackageManager` null → `service_manager find` rules → `pol_svcfix.bin`.
4. `Application package me.weishu.kernelsu not found` / APK I/O error →
   `pol_apkfix.bin`.
5. `app_process64` inaccessible from `sec_system_init_shell` / root shell
   domain → shell transition override (`pol_shelltrans*.bin`).
6. Manager `IRootServiceManager.connect()` binder failed (`FAILED BINDER
   TRANSACTION`, parcel 152, `DeadObjectException`) → `pol_binderfix2.bin`.

Successful log sequence observed:

```
RootServerMain: Calling main entry ...
KsuService: getUserIds: [0]
KsuService: getInstalledPackagesAll: 0
KsuService: getPackages: 743
SuperUserRepository: load cost: 94
```

The root service exits after 10 seconds idle if no client remains bound; this
is normal libsu single-shot behavior.

## Helper tools

All helpers are static aarch64 binaries built with NDK r29
(`aarch64-linux-android29-clang -static -O2`), run from adb shell UID 2000,
and write their status to `/data/media/0/<unique>.txt`, readable as
`/sdcard/<unique>.txt` (init SID has complete `media_rw_data_file` access,
while shell cannot read `/data/media/0` directly). Use unique status filenames
when retesting; the FUSE view can show stale content if a filename is reused.

- **`dfdeploy2`**: pre-reads `/data/local/tmp/ksu/*` into memory **before**
  `GRANT_ROOT` because init SID cannot read `shell_data_file` contents
  (`/data/local/tmp`); then requests magic reboot fd + `GRANT_ROOT`, creates
  `/data/adb` tree, writes:
  - `/data/adb/ksu/bin/{ksud,su,ksudrain,ksuev,busybox,dfnsenter}` (0755)
  - `/data/adb/ksu/{mrun.sh,ksudshim.sh}` (0755)
  - directories `ksu/{log,profile/selinux,profile/templates,module_configs}`,
    `modules`, `modules_update`, `mirror`
  - symlink `/data/adb/ksud -> /data/adb/ksu/bin/ksud`
  - status `/data/media/0/dfdeploy2_status.txt` → `/sdcard/dfdeploy2_status.txt`
- **`dfchmod`**: fix DAC modes after deployment (`umask 077` made `/data/adb`
  mode 0700); recursively sets dirs 0755, files with any exec bit to 0755,
  others 0644, skips symlinks; writes `/sdcard/dfchmod1.txt`.
- **`dfpol`**: `<payload> <tag>`; reads payload before grant; magic reboot →
  `GRANT_ROOT` → uid 0/SID init → second magic reboot for fresh fd2; optionally
  tests direct `/sys/fs/selinux/policy` read (EACCES expected from init); calls
  `KSU_IOCTL_SET_SEPOLICY`; writes `/data/media/0/dfpol_<tag>.txt` with
  `set_sepolicy_ioctl_rc` and errno.
- **`dfkq`**: query KKO `GET_INFO`, `GET_MANAGER_APPID`, `CHECK_SAFEMODE`,
  `GET_FEATURE` IDs 0–4; writes status file.
- **`dfapptest`**: diagnostic helper that reproduces libsu's `RootServerMain`
  launch under init SID, captures child status/output, stats/xattrs/reads
  `main.jar`; useful for debugging SELinux/ART errors without the manager.
- **`dfdeploy`**: minimal first-proof helper (magic reboot + `GRANT_ROOT` +
  write `/data/adb/ksu/dfdeploy_ok`).

## Build and test notes

- Kernel build tree used: `/home/tim/exploit/old/gxdh-build` with
  `gxdh-make.sh`; `scripts/build-kko-gxdh.sh` has `ROOT` hardcoded and needs
  editing for another tree. KKO build uses NDK llvm-objcopy to force an empty
  `__versions` section (upstream artifact shape; modpost warnings accepted).
- APK build: `./build.sh` → `dirtyfrag.apk`.
- Manager 32601 is now installed as `com.gxdh.kernelsu` (custom port package,
  signing cert SHA-256 `9097533f...` matching KKO's expected signer); earlier
  logs in this file mention `me.weishu.kernelsu` from the pre-port build.
- Device testing status channel:
  `run-as df.root` reads app trace in `/data/user_de/0/df.root/trace.log`;
  `dumpsys window`, `/proc/modules`, `logcat`, and `/sdcard/*.txt` status files
  provide verification.
- Avoid overlapping runs; background switching is now supported by
  `ExploitService` (see `docs/background-bootstrap.md`), but force-stopping or
  swiping the app away during a run can still kill the exploit.

## Known issues / limitations

- Reboot loses KKO and all live SELinux changes; re-run DFRoot's exploit
  (manager auto-applies its embedded policy/userland on launch).
- `/dev/dfINIT` marker never appears due KKO init running as `vendor_modprobe`;
  harmless for root functionality.
- Bare `/system/bin/su` does not exist on this firmware; use
  `/data/adb/ksu/bin/su` or manager root shell.
- No Zygisk; no overlayfs near `/system`.
- SELinux live policy publishing is safe when done from an init-SID helper
  with valid batches, but avoid `nopolicy=0` at KKO load and avoid malformed
  batches; all batches in `helper/policy/` were validated individually.
