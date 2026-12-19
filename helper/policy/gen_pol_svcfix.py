#!/usr/bin/env python3
import re, struct, hashlib, sys

CIL = '/tmp/opencode/pre.cil'
OUT = sys.argv[1] if len(sys.argv) > 1 else '/tmp/opencode/pol_svcfix.bin'
txt = open(CIL).read()

services = set()
for attr in ('system_server_service', 'app_api_service', 'service_manager_type'):
    m = re.search(r'\(typeattributeset ' + attr + r' \(([^)]*)\)\)', txt)
    if not m:
        raise SystemExit('missing attr ' + attr)
    services.update(m.group(1).split())

def enc_arg(s):
    if s is None or s == '':
        return struct.pack('<I', 0) + b'\0'
    b = s.encode()
    return struct.pack('<I', len(b)) + b + b'\0'

cmds = []
for svc in sorted(services):
    cmds.append((1, 1, ['zygote', svc, 'service_manager', 'find']))

buf = bytearray()
for cmd, sub, args in cmds:
    buf += struct.pack('<II', cmd, sub)
    for a in args:
        buf += enc_arg(a)

open(OUT, 'wb').write(buf)
print(f'wrote {OUT}: {len(cmds)} commands, {len(buf)} bytes, sha256={hashlib.sha256(buf).hexdigest()}')
