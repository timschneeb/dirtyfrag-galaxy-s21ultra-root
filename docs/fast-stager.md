# Fast two-stage DirtyFrag stager (verified 2026-12-27)

## Why

The legacy slow path patched the full 512 KB `kko-kernelsu.ko` into the
vendor carrier through the CBC/splice page-cache primitive:

- hard throttle: 300 ms per 32 blocks (512 bytes) -> ~304 s;
- per-block `crash_dump64` helper execs -> ~100 s;
- helper re-patches -> ~5 s;
- total measured trace: **437.9 s (~7m18s)** plus cleanup/delay.

If DFRoot left the foreground during that long write, its UID became cached
and Samsung's cgroup egress BPF dropped the UDP-encapsulated splice writes
(`40 expected 56`, errno 88). DFRoot now runs the exploit from a `specialUse`
foreground service with a partial wake lock.

## Fast two-stage design

1. `app/src/main/jni/exp.c` embeds `ko/df_fast_stage.ko` (9,536 bytes,
   SHA-256 `7f8af8ec6fe12e34c65ae6df40cd2ca869791076178e49d7ee6f84fc5a0e11e5`).
   On Android 14 / kernel 5.4 it patches that carrier into
   `/vendor/lib64/libbodyid.arcsoft.so` and skips the 512 KB KKO page-cache
   patch. Patching ~9.5 KB with the normal primitive takes a few seconds.
2. `app/src/main/jni/libcxx.S` uses stage mode `1` (two-stage):
   - step 1: `/vendor/bin/insmod <vendor carrier>` (no flags), which loads
     `df_fast_stage`;
   - if step 1 exits nonzero, the hook marks `/dev/dfr1` and stops;
   - step 2: `/vendor/bin/insmod /data/user_de/0/df.root/kko nokprobe=1
     allow_shell=1 nopolicy=1`;
   - if step 2 exits 0, the hook writes `1` to `/sys/fs/selinux/enforce`
     (restoring Enforcing and calling `avc_ss_reset`) and then creates
     `/dev/dfr0`; if it exits nonzero it creates `/dev/dfr1`;
   - finally it creates `/dev/dfm0`.
   The hook stays within libc++'s 1,248-byte cave and runs from the trigger
   process's init-context worker (`getuid()==0`, `gettid()==1`); each insmod
   child changes its SELinux exec context to `u:r:vendor_modprobe:s0`.
3. `dfmod/df_fast_stage.c` is a tiny carrier with **no file I/O, no workqueue
   and no permissive-map mutation**:
   - Its init computes the runtime KASLR slide from the module-resolved
     exported symbol:
     `kslide = (unsigned long)&system_wq - 0xffffffc011b6f180UL`.
   - It writes `0` to the live SELinux enforcing global:
     `*(volatile u32 *)(0xffffffc011f68538UL + kslide) = 0`.
   - It returns 0 and stays loaded as `df_fast_stage` until reboot.
4. The app stages the KKO asset (currently the classic-su/root-domain build,
   513,384 bytes SHA-256 `49e7b8f946ce4a79b45ad05498014dfa98c33163eef84785772180b4b840c4fe`)
   to device-protected private storage `/data/user_de/0/df.root/kko` and
   makes it world-readable; the hook insmods that file directly. There is no
   `/dev/k.ko` copy and no external media mirror.

## Corrected SELinux facts (verified 2026-12-27)

- Production GXDH user builds **do** have `CONFIG_ALWAYS_ENFORCE`:
  Samsung's SELinux Makefile forces `-DCONFIG_ALWAYS_ENFORCE=true`.
  `AVD_FLAGS_PERMISSIVE` therefore compiles to `0x0000`.
- Disassembly of the actual stock kernel (`other/boot.img`) confirms:
  - `avc_denied` (`0xffffffc01069521c`) loads `selinux_enforcing`
    (`0xffffffc011f68538`) and ORs only the `AVC_STRICT` argument bit; it
    never tests a permissive flag.
  - `security_compute_av` calls `ebitmap_get_bit` on
    `policydb.permissive_map` but discards the return value.
  - Therefore writing `policydb.permissive_map` (the previous stager design)
    had **no effect**; an all-bits map left SELinux effectively enforcing.
- The `selinux_enforcing` global itself is ordinary writable memory once the
  KASLR slide is applied. Clearing it turns SELinux permissive immediately
  (verified by `getenforce` reading `Permissive` and by the direct KKO insmod
  succeeding).
- The userspace `setenforce 0` path remains forced to `1` by
  `CONFIG_ALWAYS_ENFORCE`, but writing `1` to `/sys/fs/selinux/enforce` works
  as the restore step: `sel_write_enforce()` calls `enforcing_set(1)` and
  `avc_ss_reset()`. The hook does this right after step 2 succeeds, while
  still running from its init-context worker.

## Safety notes / limitations

- SELinux is permissive only from carrier init until the hook writes
  `/sys/fs/selinux/enforce = 1` after a successful step 2 (normally well
  under a second).
- If step 2 fails, the hook marks `/dev/dfr1`; the carrier remains loaded
  and SELinux stays permissive until reboot. There is no delayed restore
  worker: an earlier design that restored `policydb.permissive_map` from a
  delayed workqueue hung/hard-lockup-reset the device. Reboot after a failed
  run.
- The exploit uses a one-shot `/dev/df` mutex; run it on a fresh boot.
- Do not change the KKO insmod flags: `nopolicy=1` is required (init-time
  policy publication resets this kernel); `nokprobe=1` avoids text-patching
  kprobes; `allow_shell=1` is part of the classic su flow.
- The carrier must be built with empty `__versions`
  (`llvm-objcopy --update-section __versions=/tmp/opencode/empty.versions`)
  to avoid multi-symbol CRC rejection; vermagic must be
  `5.4.242-28575149-abG998BXXSBGXDH SMP preempt mod_unload modversions aarch64`.

## Verified end-to-end result (I2, 2026-12-27)

- Fresh boot `97686e2f-2762-41b5-ad14-b6bdd6265511`; tap-to-manager-run
  window was ~20 s (trigger at 01:47:31.749; manager policy log at 01:47:52).
- Trace: carrier patched/verified; hook patched; `stage: insmod exit 0`;
  `***KKO LIVE*** kernelsu loaded`; cleanup restored libc++ and dropped
  `crash_dump64`; automatic manager launch; `run: DONE`.
- After completion: `getenforce` = **Enforcing**;
  `/proc/modules` = `kernelsu` + `df_fast_stage` loaded;
  manager log `KsuDFRoot`: `policy applied: ret=687 commands`,
  userland/libadbroot deployed to `/data/adb/ksu`, 15 root profiles updated;
  `su -c id` -> `uid=0(root) gid=0(root) groups=0(root)
  context=u:r:toolbox:s0` (with the earlier 512,512-byte KKO whose default
  root domain was still `init`; the current 513,384-byte KKO uses
  `u:r:su:s0`).
- Manager package `com.gxdh.kernelsu` unchanged (version `o1s-HZC2-v3-10-gd97f3f2`).

## Root-domain follow-up (2026-12-27)

- Fresh boot `51e318c5-4ff5-4c4d-8612-1740a97b79bf` with `SU_fix.apk`
  (SHA-256 `2e9f3fe2a416d5e058ee23b8f18e415d4055853469368c97c12ea73e106bd815`;
  KKO 513,384 bytes `49e7b8f9...`): same fast trace (`stage: insmod exit 0`,
  `***KKO LIVE***`), Enforcing restored, manager `policy applied: ret=687
  commands`, userland deployed, 15 root profiles.
- `su -c "cat /proc/self/attr/current"` -> `u:r:su:s0`; `su -c id` -> uid 0,
  gid 0, context `u:r:su:s0`.
- `/sys/fs/pstore` is readable via `su` (`dmesg-ramoops-0` and
  `pmsg-ramoops-0`); the recovered `dmesg-ramoops-0` from the `nopolicy=0`
  crash begins at `Panic#1 Part1` (debug-snapshot task dump), with the Oops
  header already overwritten.
