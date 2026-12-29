"""Writes tests/android_calls.h: the calls an application of Android may make, by release.

    python3 -I tools/android_calls.py DIRECTORY > tests/android_calls.h

DIRECTORY holds android<release>-release/ with libc/SYSCALLS.TXT and libc/SECCOMP_*.TXT of AOSP's bionic.
"""
import re,glob,sys
root=sys.argv[1]; R=[10,12,14,15,16,17]
def names(path):
    out=set()
    for l in open(path):
        l=l.split('#')[0].strip(); m=re.match(r'^(.*?)\((.*)\)\s*([a-z0-9_,]+)\s*$',l)
        if not m: continue
        head=m.group(1).split()[-1].lstrip('*')
        if not({'all','lp64','arm64'}&set(m.group(3).split(','))): continue
        p=head.split(':'); out.add(p[1] if len(p)>1 and p[1] else p[0].split('|')[0])
    return out
of={}
for i,r in enumerate(R):
    d=f'{root}/android{r}-release'; a=names(d+'/SYSCALLS.TXT')
    for f in glob.glob(d+'/SECCOMP_BL*'): a-=names(f)
    for f in glob.glob(d+'/SECCOMP_WHITELIST*')+glob.glob(d+'/SECCOMP_ALLOWLIST*'): a|=names(f)
    for n in a: of[n]=of.get(n,0)|1<<i
num={m.group(1) for m in re.finditer(r'#define __NR(?:3264)?_(\w+)\s+\d+',open('/usr/include/asm-generic/unistd.h').read())}|{'newfstatat','mseal'}
def rows(sel):
    line='   '; out=[]
    for n in sorted(sel):
        w=f' OF({n})'
        if len(line+w)>118: out.append(line+' \\'); line='   '
        line+=w
    out.append(line); return '\n'.join(out)
every=(1<<len(R))-1
by={}
for n,b in of.items():
    if n in num: by.setdefault(b,[]).append(n)
print('''// The system calls an application of Android may make, by release: what bionic's lists say for arm64 (AOSP,
// libc/SYSCALLS.TXT and libc/SECCOMP_*, read 2026-12-29). A call beside them raises SIGSYS there.
// A bit for each of 10, 12, 14, 15, 16, 17, the oldest first. Made by tools/android_calls.py.
#pragma once
''')
print('#define ANDROID_CALLS_ALL(OF) \\\n'+rows(by.pop(every)))
print('\n// Those that came or went between them, with their bits.\n#define ANDROID_CALLS_SOME(OF) \\')
some=sorted((n,b) for b,ns in by.items() for n in ns); line='   '; out=[]
for n,b in some:
    w=f' OF({n}, {b:#x})'
    if len(line+w)>118: out.append(line+' \\'); line='   '
    line+=w
print('\n'.join(out+[line]))
unknown=sorted(set(of)-num)
if unknown: print('not in this system\'s headers: '+' '.join(unknown),file=sys.stderr)
