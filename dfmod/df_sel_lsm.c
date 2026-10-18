// SPDX-License-Identifier: GPL-2.0
/* df_sel_lsm — behavioral SELinux allow-all via LSM hook-slot data edits
 * for SM-G998B/GXDH (5.4.242-28575149-abG998BXXSBGXDH).
 *
 * Why not the usual two routes on this firmware:
 *  - selinux_enforcing (0xffffffc011f68538) is RKP-restored: a store (raw
 *    or via /sys/fs/selinux/enforce) reads back 1 within microseconds
 *    (verified: write rc=0, loop-write race, cat immediately after = 1).
 *  - kernel text patching (aarch64_insn_patch_text / kprobes) kills the
 *    calling task (df_perm_v6 load: insmod "Killed", module never appears
 *    in /proc/modules) - text is RKP-guarded.
 *
 * What works instead (the fork's own technique - hook/lsm_hook.c): the
 * selinux_hooks[] entries registered in security_hook_heads are ordinary
 * data. Replace the selinux entry's hook pointer for the checks we need
 * with a stub that returns 0 ("allow").
 *
 * Scope v1: filesystem path hooks (permission/create/unlink/mkdir/rename/
 * link/symlink/setattr/getattr + file_permission). Not touched: bprm
 * (KSU owns selinux_bprm_set_creds and chains the original - exec checks
 * still apply), network, ptrace.
 *
 * No kprobes, no text patch. init() always returns 0 (silent insmod).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/lsm_hooks.h>
#include <linux/mm.h>
#include <linux/set_memory.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/mm_types.h>

/* Stock GXDH addresses (KASLR off; from the kallsyms dump). */
#define A_SEC_HOOK_HEADS     0xffffffc011910f30UL
#define A_INODE_PERMISSION   0xffffffc01069a9d8UL
#define A_FILE_PERMISSION    0xffffffc01069c018UL
#define A_INODE_CREATE       0xffffffc010699f44UL
#define A_INODE_LINK         0xffffffc010699f64UL
#define A_INODE_UNLINK       0xffffffc01069a0ecUL
#define A_INODE_SYMLINK      0xffffffc01069a270UL
#define A_INODE_MKDIR        0xffffffc01069a290UL
#define A_INODE_RMDIR        0xffffffc01069a2b0UL
#define A_INODE_RENAME       0xffffffc01069a4acUL
#define A_INODE_SETATTR      0xffffffc01069abd8UL
#define A_INODE_GETATTR      0xffffffc01069add0UL
#define A_SB_STATFS          0xffffffc010698ff8UL
/* set_memory_rw/ro are not exported in this tree: call by address
 * (stock GXDH kallsyms; KASLR off) - same convention as the KKO bridges. */
#define A_SET_MEMORY_RW      0xffffffc0102059a0UL
#define A_SET_MEMORY_RO      0xffffffc010205760UL

typedef int (*setmem_t)(unsigned long addr, int numpages);
static setmem_t p_set_rw = (setmem_t)A_SET_MEMORY_RW;
static setmem_t p_set_ro = (setmem_t)A_SET_MEMORY_RO;

/* ── allow stubs (exact 5.4 lsm_hooks.h prototypes) ─────────────────── */
static int z_inode_permission(struct inode *inode, int mask) { return 0; }
static int z_file_permission(struct file *file, int mask) { return 0; }
static int z_inode_create(struct inode *dir, struct dentry *dentry, umode_t mode) { return 0; }
static int z_inode_link(struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry) { return 0; }
static int z_inode_unlink(struct inode *dir, struct dentry *dentry) { return 0; }
static int z_inode_symlink(struct inode *dir, struct dentry *dentry, const char *old_name) { return 0; }
static int z_inode_mkdir(struct inode *dir, struct dentry *dentry, umode_t mode) { return 0; }
static int z_inode_rmdir(struct inode *dir, struct dentry *dentry) { return 0; }
static int z_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
                          struct inode *new_dir, struct dentry *new_dentry) { return 0; }
static int z_inode_setattr(struct dentry *dentry, struct iattr *attr) { return 0; }
static int z_inode_getattr(const struct path *path) { return 0; }
static int z_sb_statfs(struct dentry *dentry) { return 0; }

static int replaced;

/* Replace the slot whose current value == target inside an LSM head.
 * hook offsets: union members are all at offset 0 (RANDSTRUCT off). */
static __nocfi int replace_slot(struct hlist_head *head, unsigned long target,
                        void *repl, const char *name)
{
    struct security_hook_list *e;

    hlist_for_each_entry(e, head, list) {
        void **slot = (void **)&e->hook;
        unsigned long addr;

        if ((unsigned long)(*slot) != target)
            continue;
        addr = (unsigned long)slot;
        if (p_set_rw(addr & PAGE_MASK, 1))
            return -2;
        WRITE_ONCE(*slot, repl);
        smp_wmb();
        p_set_ro(addr & PAGE_MASK, 1);
        replaced++;
        return 0;
    }
    pr_info("df_sel_lsm: slot %s not found (head ok)\n", name);
    return -3;
}

#define REPLACE(member, addr, fn) \
    replace_slot(&heads->member, (addr), (void *)(fn), #member)

static int __init df_sel_init(void)
{
    struct security_hook_heads *heads =
        (struct security_hook_heads *)A_SEC_HOOK_HEADS;

    REPLACE(inode_permission, A_INODE_PERMISSION, z_inode_permission);
    REPLACE(file_permission,  A_FILE_PERMISSION,  z_file_permission);
    REPLACE(inode_create,     A_INODE_CREATE,     z_inode_create);
    REPLACE(inode_link,       A_INODE_LINK,       z_inode_link);
    REPLACE(inode_unlink,     A_INODE_UNLINK,     z_inode_unlink);
    REPLACE(inode_symlink,    A_INODE_SYMLINK,    z_inode_symlink);
    REPLACE(inode_mkdir,      A_INODE_MKDIR,      z_inode_mkdir);
    REPLACE(inode_rmdir,      A_INODE_RMDIR,      z_inode_rmdir);
    REPLACE(inode_rename,     A_INODE_RENAME,     z_inode_rename);
    REPLACE(inode_setattr,    A_INODE_SETATTR,    z_inode_setattr);
    REPLACE(inode_getattr,    A_INODE_GETATTR,    z_inode_getattr);
    REPLACE(sb_statfs,        A_SB_STATFS,        z_sb_statfs);

    pr_info("df_sel_lsm: %d/12 slots replaced\n", replaced);
    return 0;
}

static void __exit df_sel_exit(void)
{
    pr_info("df_sel_lsm: exit (edits persist)\n");
}

module_init(df_sel_init);
module_exit(df_sel_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dfroot-s21 GXDH port");
MODULE_DESCRIPTION("GXDH SELinux allow-all via LSM hook-slot data edits (no text patch)");
