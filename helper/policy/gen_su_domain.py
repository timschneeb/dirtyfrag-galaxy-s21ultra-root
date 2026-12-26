#!/usr/bin/env python3
"""Build the SELinux batch that turns Samsung's existing `su` type into a
full root domain (the stock policy defines `type su` + `su_exec` but leaves
the domain without useful permissions).

The batch is appended to pol_all.bin by the manager bootstrap. It does not
create a new type; `su` is already a valid domain in plat_sepolicy.cil
(`(typeattributeset domain (... su ...))` and `(roletype r domain)`).
"""

import struct

KSU_SEPOLICY_CMD_NORMAL_PERM = 1
KSU_SEPOLICY_CMD_XPERM = 2
KSU_SEPOLICY_CMD_TYPE_STATE = 3
KSU_SEPOLICY_CMD_TYPE_ATTR = 5

SUBCMD_ALLOW = 1
SUBCMD_PERMISSIVE = 1
SUBCMD_XPERM_ALLOW = 1

DOMAIN = "su"


def s(value):
    b = value.encode() if isinstance(value, str) else value
    return struct.pack("<I", len(b)) + b + b"\x00"


cmds = []


def add(cmd, subcmd, *args):
    cmds.append(struct.pack("<II", cmd, subcmd) + b"".join(s(a) for a in args))


def allow(src, tgt, cls="", perm=""):
    add(KSU_SEPOLICY_CMD_NORMAL_PERM, SUBCMD_ALLOW, src, tgt, cls, perm)


def allowxperm(src, tgt, cls, op, rng):
    add(KSU_SEPOLICY_CMD_XPERM, SUBCMD_XPERM_ALLOW, src, tgt, cls, op, rng)


def typeattr(src, attr):
    add(KSU_SEPOLICY_CMD_TYPE_ATTR, 0, src, attr)


# Same shape as KernelSU's apply_kernelsu_rules(), but on the existing `su`
# type instead of creating ksu/ksu_file. `permissive` is harmless on this
# CONFIG_ALWAYS_ENFORCE kernel; the allow-all rule is what grants access.
add(KSU_SEPOLICY_CMD_TYPE_STATE, SUBCMD_PERMISSIVE, DOMAIN)
typeattr(DOMAIN, "mlstrustedsubject")
typeattr(DOMAIN, "netdomain")
typeattr(DOMAIN, "bluetoothdomain")

# allow su to everything (ALL is encoded as an empty string in the batch)
allow(DOMAIN, "", "", "")

# Reciprocal access used by Magisk/KernelSU's root domain.
allow("init", DOMAIN, "", "")
allow("servicemanager", DOMAIN, "dir", "search")
allow("servicemanager", DOMAIN, "dir", "read")
allow("servicemanager", DOMAIN, "file", "open")
allow("servicemanager", DOMAIN, "file", "read")
allow("servicemanager", DOMAIN, "process", "getattr")
allow("domain", DOMAIN, "process", "sigchld")
allow("logd", DOMAIN, "dir", "search")
allow("logd", DOMAIN, "file", "read")
allow("logd", DOMAIN, "file", "open")
allow("logd", DOMAIN, "file", "getattr")
allow("domain", DOMAIN, "fd", "use")
for perm in ("write", "read", "open", "getattr"):
    allow("domain", DOMAIN, "fifo_file", perm)
for perm in ("read", "write", "connectto", "getopt", "getattr"):
    allow("domain", DOMAIN, "unix_stream_socket", perm)
# NOTE: no memfd_file rules: that class does not exist in this Samsung policy.
allow("hwservicemanager", DOMAIN, "dir", "search")
allow("hwservicemanager", DOMAIN, "file", "read")
allow("hwservicemanager", DOMAIN, "file", "open")
allow("hwservicemanager", DOMAIN, "process", "getattr")
allow("domain", DOMAIN, "binder", "")
allow("system_server", DOMAIN, "process", "getpgid")
allow("system_server", DOMAIN, "process", "sigkill")

# Extended ioctl permissions for the root domain (same classes as rules.c).
for cls in ("blk_file", "fifo_file", "chr_file", "file"):
    allowxperm(DOMAIN, "", cls, "ioctl", "0-ffff")

payload = b"".join(cmds)
out = "/home/tim/exploit/dfroot-gxdh/helper/policy/su_domain.bin"
with open(out, "wb") as f:
    f.write(payload)
print("commands:", len(cmds), "bytes:", len(payload), "out:", out)
