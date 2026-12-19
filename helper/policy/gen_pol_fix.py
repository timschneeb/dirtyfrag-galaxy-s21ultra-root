import struct

def s(x):
    b = x.encode() if isinstance(x, str) else x
    return struct.pack('<I', len(b)) + b + b'\x00'

def allow(src, tgt, cls, perm=None):
    # NORMAL_PERM cmd=1, ALLOW subcmd=1; 4 args
    out = struct.pack('<II', 1, 1)
    out += s(src) + s(tgt) + s(cls) + s(perm if perm is not None else b'')
    return out

cmds = []
def A(src, tgt, cls, perm=None):
    cmds.append(allow(src, tgt, cls, perm))

# manager (untrusted_app) <-> root shell (init) fd/pipe/socket/process
for src, tgt in [('init','untrusted_app'), ('untrusted_app','init'),
                 ('sec_system_init_shell','untrusted_app'), ('untrusted_app','sec_system_init_shell'),
                 ('init','sec_system_init_shell'), ('sec_system_init_shell','init')]:
    for cls in ['fd','fifo_file','unix_stream_socket']:
        A(src, tgt, cls)
    for perm in ['sigchld','signal','getattr','getsched','getsession','getpgid','setpgid']:
        A(src, tgt, 'process', perm)

# adbd/shell fds and ptys for potential adb root / root shells
for src in ['init','sec_system_init_shell']:
    for tgt in ['adbd','shell']:
        for cls in ['fd','fifo_file','unix_stream_socket']:
            A(src, tgt, cls)
    A(src, 'devpts', 'chr_file')

# untrusted_app or raw shell access to /data/adb for bare su / helper
for src in ['shell','untrusted_app']:
    for cls in ['dir','file','lnk_file','fifo_file','sock_file']:
        A(src, 'adb_data_file', cls)
    for cls in ['dir','file','lnk_file','fifo_file','sock_file']:
        A(src, 'shell_data_file', cls)

# init root shell filesystem access
for tgt in ['adb_data_file','shell_data_file']:
    for cls in ['dir','file','lnk_file','fifo_file','sock_file']:
        A('init', tgt, cls)

# sec_system_init_shell full common storage access
for tgt in ['adb_data_file','shell_data_file']:
    for cls in ['dir','file','lnk_file','fifo_file','sock_file']:
        A('sec_system_init_shell', tgt, cls)
for cls in ['dir','file','lnk_file']:
    A('sec_system_init_shell', 'fuse', cls)
    A('init', 'fuse', cls)

# toolbox (commands spawned from init root shell transition to toolbox)
for tgt in ['adb_data_file','shell_data_file']:
    for cls in ['dir','file','lnk_file','fifo_file','sock_file']:
        A('toolbox', tgt, cls)
for tgt in ['untrusted_app','init','sec_system_init_shell','shell','adbd']:
    for cls in ['fd','fifo_file','unix_stream_socket']:
        A('toolbox', tgt, cls)
for perm in ['sigchld','signal','getattr','getsched','getsession','getpgid','setpgid']:
    A('toolbox', 'init', 'process', perm)
    A('init', 'toolbox', 'process', perm)
    A('toolbox', 'untrusted_app', 'process', perm)
    A('untrusted_app', 'toolbox', 'process', perm)

# system/toolbox exec from init and sec_system_init_shell (ALL file perms)
for src in ['init','sec_system_init_shell']:
    for tgt in ['system_file','toolbox_exec']:
        A(src, tgt, 'file')

payload = b''.join(cmds)
open('/tmp/opencode/pol_fix.bin','wb').write(payload)
print('commands:', len(cmds), 'bytes:', len(payload))
