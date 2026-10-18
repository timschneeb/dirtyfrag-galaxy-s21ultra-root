// SPDX-License-Identifier: GPL-2.0
/* df_perm_v5 — SELinux permissive + DEFEX defeat for SM-G998B/GXDH (5.4.242).
 *
 * Why not the raw store: df_self_v4b/v4c proved that stores to the live
 * global selinux_enforcing (0xffffffc011f68538, the SEC_SELINUX_PORTING
 * "change to use RKP" variable) land and read back 0, yet getenforce never
 * flips — the value is restored within <1s (RKP / hypervisor). This module
 * stops fighting the variable and patches the permission check functions
 * themselves to always return 0 — the diabl0w/DFRoot technique
 * (lkm/dfroot.c, permissive code credited there to polygraphene/DFReroot):
 *
 *   avc_has_perm, avc_has_perm_noaudit, avc_has_perm_flags,
 *   avc_has_extended_perms                   -> every SELinux check passes
 *   task_defex_enforce, task_defex_user_exec -> DEFEX defeated
 *
 * Text is patched with the kernel's own patcher aarch64_insn_patch_text()
 * (stop_machine_cpuslocked — the ftrace/livepatch primitive, RKP-friendly).
 *
 * avc_has_perm_noaudit (Samsung variant) has a 7th arg `struct av_decision
 * *avd` in x6; we zero its first 16 bytes (allowed/auditallow/auditdeny/
 * seqno) before returning so the audit helpers see a clean decision vector
 * and no spurious avc audit records are generated.
 *
 * Symbol resolution: kprobe on kallsyms_lookup_name (the upstream trick;
 * the symbol is in KALLSYMS_ALL but not exported) with a hardcoded fallback
 * table from the stock GXDH kallsyms dump. KASLR is off on this device —
 * df_self_v4b/v4c raw-stored the hardcoded selinux_enforcing address
 * successfully across reboots.
 *
 * Console safety: pr_info() only (KERN_INFO is below this ROM's console
 * loglevel; visible printk can hang the dead PL011 console). init() always
 * returns 0 so /vendor/bin/insmod stays silent — a nonzero exit would make
 * insmod print to init's console fds (hang). The module stays loaded
 * (dfr0 marker + /proc/modules proof); the patches persist regardless.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/types.h>

typedef unsigned long (*kln_t)(const char *name);
typedef int (*insn_patch_t)(void *addrs[], u32 insns[], int cnt);

/* Stock GXDH (G998BXXSBGXDH / 5.4.242-28575149-abG998BXXSBGXDH) fallbacks. */
#define A_INSN_PATCH_TEXT      0xffffffc010f2335cUL
#define A_AVC_HAS_PERM         0xffffffc0106953d8UL
#define A_AVC_HAS_PERM_NOAUDIT 0xffffffc0106952a0UL
#define A_AVC_HAS_PERM_FLAGS   0xffffffc010695574UL
#define A_AVC_HAS_EXT_PERMS    0xffffffc01069489cUL
#define A_DEFEX_ENFORCE        0xffffffc0106c3d50UL
#define A_DEFEX_USER_EXEC      0xffffffc0106c4a58UL

/* aarch64 instruction words (verified with llvm-mc). */
#define I_BTI_C   0xD503245FU   /* bti c            (NOP when BTI not enforced) */
#define I_MOV0    0xD2800000U   /* mov x0, #0                                */
#define I_RET     0xD65F03C0U   /* ret                                       */
#define I_STP_XX6 0xA9007CDFU   /* stp xzr, xzr, [x6]  (zero avd->allowed..)  */

/* Accepted silently so the stage 'K' flag set (nokprobe=1 allow_shell=1
 * nopolicy=1, KernelSU's) does not trigger an "unknown parameter" pr_warn
 * (console-visible -> PL011 hang risk). */
static bool nokprobe;
static bool allow_shell;
static bool nopolicy;
module_param(nokprobe, bool, 0644);
module_param(allow_shell, bool, 0644);
module_param(nopolicy, bool, 0644);
static bool use_kprobe;
module_param_named(kprobe_path, use_kprobe, bool, 0644);

static kln_t kls;
static insn_patch_t insn_patch;

static unsigned long sym(const char *name, unsigned long fb)
{
	unsigned long a = kls ? kls(name) : 0;

	return a ? a : fb;
}

/* Rewrite the function entry to: bti c; [stp xzr,xzr,[x6];] mov x0,#0; ret */
static __nocfi int patch_ret0(unsigned long fn, bool zero_x6)
{
	void *addrs[4];
	u32 insns[4];
	int i = 0;

	if (!fn || !insn_patch)
		return -EINVAL;

	addrs[i] = (void *)fn;
	insns[i++] = I_BTI_C;
	if (zero_x6) {
		addrs[i] = (void *)(fn + 4);
		insns[i++] = I_STP_XX6;
	}
	addrs[i] = (void *)(fn + 4 * i);
	insns[i++] = I_MOV0;
	addrs[i] = (void *)(fn + 4 * i);
	insns[i++] = I_RET;

	return insn_patch(addrs, insns, i);
}

static int __init df_perm_v6_init(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	unsigned long avc, avc_na, avc_fl, avc_xp, dx_en, dx_ux, pf;
	int ok = 0;

	/* v6: no kprobe by default (register_kprobe patches text -> RKP
	 * hang risk on this ROM). Hardcoded stock addresses are valid (KASLR
	 * off). Pass kprobe_path=1 to try the kprobe route anyway. */
	if (use_kprobe && register_kprobe(&kp) == 0) {
		kls = (kln_t)(unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	pr_info("df_perm_v6: symbol source: %s\n", kls ? "kprobe" : "hardcoded");

	pf = sym("aarch64_insn_patch_text", A_INSN_PATCH_TEXT);
	insn_patch = (insn_patch_t)pf;
	if (!pf) {
		pr_info("df_perm_v6: aarch64_insn_patch_text missing, inert\n");
		return 0;
	}

	/* ── SELinux -> permissive ─────────────────────────────────────── */
	avc    = sym("avc_has_perm",            A_AVC_HAS_PERM);
	avc_na = sym("avc_has_perm_noaudit",    A_AVC_HAS_PERM_NOAUDIT);
	avc_fl = sym("avc_has_perm_flags",      A_AVC_HAS_PERM_FLAGS);
	avc_xp = sym("avc_has_extended_perms",  A_AVC_HAS_EXT_PERMS);

	if (patch_ret0(avc, false) == 0)    ok++; else
		pr_info("df_perm_v6: avc_has_perm patch FAILED\n");
	if (patch_ret0(avc_na, true) == 0)  ok++; else
		pr_info("df_perm_v6: avc_has_perm_noaudit patch FAILED\n");
	if (patch_ret0(avc_fl, false) == 0) ok++; else
		pr_info("df_perm_v6: avc_has_perm_flags patch FAILED\n");
	if (patch_ret0(avc_xp, false) == 0) ok++; else
		pr_info("df_perm_v6: avc_has_extended_perms patch FAILED\n");

	/* ── Samsung DEFEX -> defeated ─────────────────────────────────── */
	dx_en = sym("task_defex_enforce",      A_DEFEX_ENFORCE);
	dx_ux = sym("task_defex_user_exec",    A_DEFEX_USER_EXEC);

	if (patch_ret0(dx_en, false) == 0)  ok++; else
		pr_info("df_perm_v6: task_defex_enforce patch FAILED\n");
	if (patch_ret0(dx_ux, false) == 0)  ok++; else
		pr_info("df_perm_v6: task_defex_user_exec patch FAILED\n");

	pr_info("df_perm_v6: %d/6 patches applied (avc %px/%px/%px/%px defex %px/%px)\n",
		ok, (void *)avc, (void *)avc_na, (void *)avc_fl, (void *)avc_xp,
		(void *)dx_en, (void *)dx_ux);

	/* stay loaded: /proc/modules proof + silent insmod exit 0 (dfr0) */
	return 0;
}

static void __exit df_perm_v6_exit(void)
{
	pr_info("df_perm_v6: exit (patches persist)\n");
}

module_init(df_perm_v6_init);
module_exit(df_perm_v6_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dfroot-s21 GXDH port");
MODULE_DESCRIPTION("SELinux permissive + DEFEX defeat (no-kprobe hardcoded variant)");
