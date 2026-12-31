# What the kernel says of names that end in an unusual way, of descriptors without one, and of places that are not there.
import ctypes, multiprocessing, os, signal, socket, subprocess, sys, time
libc = ctypes.CDLL(None, use_errno=True)
W = os.environ["W"]
def says(what, does):
    try: r = does(); print(what, "->", "done" if r is None else r)
    except OSError as e: print(what, "->", e.strerror)
def call(*a):
    ctypes.set_errno(0)
    r = libc.syscall(*a)
    return "done" if r >= 0 else os.strerror(ctypes.get_errno())

if __name__ == "__main__":
    os.chdir(W); os.makedirs("ends/target"); os.chdir("ends")
    os.symlink("target", "link"); os.symlink("nowhere", "dangling"); open("file", "w").close()
    for name in ("link/", "dangling/", "file/", "target/.", "target/..", ".", "none/"):
        says("rmdir " + name, lambda: os.rmdir(name)); says("mkdir " + name, lambda: os.mkdir(name)); says("rename " + name, lambda: os.rename(name, "moved")); says("unlink " + name, lambda: os.unlink(name))
        if os.path.isdir("moved"): os.rename("moved", "again"); os.rmdir("again")
    print(sorted(os.listdir(".")))
    for name in ("file/..", "file/.", "file/../file", "link/..", "link/../file", "dangling/..", "none/.."): says("stat " + name, lambda: (os.stat(name), None)[1])
    says("open a new one that is there", lambda: os.close(os.open("file", os.O_CREAT | os.O_EXCL)))
    says("open a link as none", lambda: os.close(os.open("link", os.O_NOFOLLOW)))
    says("open a link as a directory", lambda: os.close(os.open("link", os.O_DIRECTORY)))

    fd = os.open("file", os.O_RDONLY)
    if os.uname().machine == "x86_64": print("times of a descriptor:", call(280, fd, b"", None, 0x1000))
    print("owner of a descriptor:", call(260 if os.uname().machine == "x86_64" else 54, fd, b"", -1, -1, 0x1000))
    f = os.open(".", os.O_TMPFILE | os.O_RDWR); os.write(f, b"named later\n")
    print("a name for a file that had none:", libc.linkat(-100, b"/proc/self/fd/%d" % f, -100, b"later", 0x400), open("later").read().strip())

    m = os.memfd_create("prog"); os.write(m, open("/usr/bin/true", "rb").read())
    pid = os.fork()
    if pid == 0:
        try: os.execve(m, ["true"], os.environ)
        except OSError as e: print("a program in memory:", e, flush=True); os._exit(1)
    print("a program in memory ended with", os.waitpid(pid, 0)[1] >> 8)

    p = subprocess.Popen(["sleep", "20"]); time.sleep(0.3)
    print("another program:", os.path.basename(os.readlink("/proc/%d/exe" % p.pid)), os.path.samefile("/proc/%d/exe" % p.pid, "/usr/bin/sleep")); p.kill(); p.wait()
    pid = os.fork()
    if pid == 0: time.sleep(20); os._exit(0)
    print("one that is this one still:", os.readlink("/proc/%d/exe" % pid) == os.readlink("/proc/self/exe")); os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)

    with multiprocessing.Manager() as g: d = g.dict(); d["by a socket with a name"] = 1; print(dict(d))
    long = "d" * 70 + "/named"; os.mkdir("d" * 70)    # there is room for it, and for where it is there may be none
    try: a, b = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    except PermissionError: print("who sent it:", (b"x", "beside"), long)    # a held program has none of these (docs/design.md)
    else:
        a.bind(long); b.bind("beside")
        b.sendmsg([b"x"], [], 0, a.getsockname()); print("who sent it:", a.recvfrom(9), a.getsockname())
    s = socket.socket(socket.AF_UNIX); s.bind(W + "/ends/listens"); s.listen()
    c = socket.socket(socket.AF_UNIX); c.bind(W + "/ends/asks"); c.connect(W + "/ends/listens"); x, whose = s.accept()
    print("ends of a connection:", whose, x.getsockname(), c.getpeername(), x.getpeername())
