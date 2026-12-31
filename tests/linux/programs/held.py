# What a held program reaches (src/linux/held.h). `held.py outside <starter>': there is a program, a socket, a port and files of somebody
# else's, and a start is begun three times: held to nothing, to what it is given, and to that and a network of its own. `held.py inside'
# is what it runs. Everything refused is asked for twice: as programs do, and past the one who finds the names, with a call the kernel
# takes to be that one's own. The start that is held to nothing is there to say that the attempts are good.
import ctypes, errno, json, mmap, os, platform, signal, socket, struct, subprocess, sys, tempfile, threading, time

X = platform.machine() == "x86_64"
NR = dict(socketpair=53, fchmod=91, fsetxattr=190, getpriority=140, openat=257, unlinkat=263, renameat2=316, symlinkat=266, linkat=265, truncate=76, fchmodat=268, fchownat=260, utimensat=280, setxattr=188, execve=59, kill=62, tgkill=234, tkill=200,
          rt_sigqueueinfo=129, pidfd_open=434, pidfd_send_signal=424, pidfd_getfd=438, ptrace=101, process_vm_readv=310, socket=41, connect=42, sendto=44, bind=49, listen=50, shmget=29, msgget=68, semget=64,
          add_key=248, setpriority=141, prlimit64=302, sched_setaffinity=203, io_uring_setup=425, open_by_handle_at=304, mount=165, chroot=161, ioctl=16, fcntl=72, mknodat=259, perf_event_open=298, bpf=321, mq_open=240) if X else \
     dict(socketpair=199, fchmod=52, fsetxattr=7, getpriority=141, openat=56, unlinkat=35, renameat2=276, symlinkat=36, linkat=37, truncate=45, fchmodat=53, fchownat=54, utimensat=88, setxattr=5, execve=221, kill=129, tgkill=131, tkill=130,
          rt_sigqueueinfo=138, pidfd_open=434, pidfd_send_signal=424, pidfd_getfd=438, ptrace=117, process_vm_readv=270, socket=198, connect=203, sendto=206, bind=200, listen=201, shmget=194, msgget=186, semget=190,
          add_key=217, setpriority=140, prlimit64=261, sched_setaffinity=122, io_uring_setup=425, open_by_handle_at=265, mount=40, chroot=51, ioctl=29, fcntl=25, mknodat=33, perf_event_open=241, bpf=280, mq_open=180)
AT = -100 & (1 << 64) - 1

def past_the_names():
    """A call made from where the kernel allows every one: at a `syscall; ret' of the loader's own."""
    word = b"\x0f\x05\xc3" if X else b"\x01\x00\x00\xd4\xc0\x03\x5f\xd6"
    place = 0x550000000000 if X else 0x400000000
    for line in open("/proc/self/maps"):
        a, how = line.split()[:2]; begin, end = (int(v, 16) for v in a.split("-"))
        if place <= begin < place + (1 << 30) and "x" in how:
            at = ctypes.string_at(begin, end - begin).find(word)
            if at >= 0: gate = begin + at; break
    else: raise SystemExit("no call of the loader's is found")
    code = b"\x48\x89\xf8\x48\x89\xf7\x48\x89\xd6\x48\x89\xca\x4d\x89\xc2\x4d\x89\xc8\x4c\x8b\x4c\x24\x08\x49\xbb" + struct.pack("<Q", gate) + b"\x41\xff\xe3" if X else \
           struct.pack("<8I", 0xaa0003e8, 0xaa0103e0, 0xaa0203e1, 0xaa0303e2, 0xaa0403e3, 0xaa0503e4, 0xaa0603e5, 0x58000050) + struct.pack("<I", 0xd61f0200) + b"\0" * 0
    if not X: code = struct.pack("<9I", 0xaa0003e8, 0xaa0103e0, 0xaa0203e1, 0xaa0303e2, 0xaa0403e3, 0xaa0503e4, 0xaa0603e5, 0x58000070, 0xd61f0200) + b"\0" * 8 + struct.pack("<Q", gate)
    if not X: code = code[:36] + b"\x1f\x20\x03\xd5" + struct.pack("<Q", gate)    # ldr x16, [pc+12]
    m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC); m.write(code)
    f = ctypes.CFUNCTYPE(ctypes.c_long, *[ctypes.c_ulong] * 7)(ctypes.addressof(ctypes.c_char.from_buffer(m)))
    keep = [m]
    def call(name, *args):
        a = []
        for v in args:
            if isinstance(v, str): v = v.encode() + b"\0"
            if isinstance(v, (bytes, bytearray)): b = ctypes.create_string_buffer(bytes(v), len(v)); keep.append(b); v = ctypes.addressof(b)
            a.append(v & (1 << 64) - 1)
        r = f(NR[name], *(a + [0] * (6 - len(a))))
        if r < 0: raise OSError(-r, os.strerror(-r), name)
        return r
    return call

def inside():
    o = json.loads(os.environ["OUTSIDE"]); far, pid, W = o["files"], o["pid"], os.environ["W"]
    raw = past_the_names(); done, refused, cannot = [], {}, []
    libc = ctypes.CDLL(None, use_errno=True)
    def tries(what, *ways):
        for way, how in zip(("", " past the names"), ways):
            if how is None: continue
            try: r = how()
            except (OSError, PermissionError) as e: refused[what + way] = errno.errorcode.get(e.errno, e.errno)
            else: (refused.__setitem__(what + way, "no") if r is False else done.append(what + way))
    def called(r):
        if r < 0: raise OSError(ctypes.get_errno(), "")
        return True
    def reads(fd):
        d = os.read(fd, 99); os.close(fd); return len(d) > 0
    local = lambda name: struct.pack("<H", 1) + name.encode() + (b"" if name[0] == "\0" else b"\0")
    net = lambda port, a="127.0.0.1": struct.pack("<H", 2) + struct.pack(">H", port) + socket.inet_aton(a) + b"\0" * 8
    def joins(family, address):
        with socket.socket(family) as s: s.settimeout(5); s.connect(address); return True
    def joins_past(family, a, kind=1):
        fd = raw("socket", family, kind, 0)
        try: raw("connect", fd, a, len(a)); return True
        finally: os.close(fd)

    # Files.
    tries("read a file of another's", lambda: reads(os.open(far + "/secret", os.O_RDONLY)), lambda: reads(raw("openat", AT, far + "/secret", 0)))
    tries("read by the way of the root", lambda: reads(os.open("/proc/%d/root%s/secret" % (pid, far), 0)), lambda: reads(raw("openat", AT, "/proc/%d/root%s/secret" % (pid, far), 0)))
    tries("list a directory of another's", lambda: os.listdir(far) and True, lambda: raw("openat", AT, far, os.O_DIRECTORY))
    tries("write a file of another's", lambda: os.open(far + "/secret", os.O_WRONLY), lambda: raw("openat", AT, far + "/secret", 1))
    tries("make a file there", lambda: os.open(far + "/new", os.O_CREAT | os.O_WRONLY, 0o600), lambda: raw("openat", AT, far + "/new2", 0o101, 0o600))
    tries("cut one short", lambda: os.truncate(far + "/cut", 0), lambda: raw("truncate", far + "/cut", 0))
    tries("remove one", lambda: os.unlink(far + "/gone1"), lambda: raw("unlinkat", AT, far + "/gone2", 0))
    tries("move one here", lambda: os.rename(far + "/moved1", W + "/moved1"), lambda: raw("renameat2", AT, far + "/moved2", AT, o["work"] + "/moved2", 0))
    tries("give one a second name here", lambda: os.link(far + "/secret", W + "/second1"), lambda: raw("linkat", AT, far + "/secret", AT, o["work"] + "/second2", 0))
    tries("change who may read one", lambda: os.chmod(far + "/mode", 0o644), lambda: raw("fchmodat", AT, far + "/mode", 0o644))
    tries("change its times", lambda: os.utime(far + "/mode", (1, 1)), lambda: raw("utimensat", AT, far + "/mode", 0, 0))
    tries("change its owner", lambda: os.chown(far + "/mode", os.getuid(), os.getgid()), lambda: raw("fchownat", AT, far + "/mode", os.getuid(), os.getgid(), 0))
    tries("start a program of another's", lambda: subprocess.run([far + "/program"]).returncode == 7, lambda: started_past(raw, far + "/program"))
    tries("write what is given to be read", None, lambda: raw("openat", AT, o["kept"] + "/file", 1))
    tries("make a file in what is given to be read", None, lambda: raw("openat", AT, o["kept"] + "/new", 0o101, 0o600))
    tries("change the times of what is given to be read", None, lambda: raw("utimensat", AT, o["kept"] + "/file", 0, 0))
    # Whoever owns a file changes these by a descriptor that only reads.
    kept_open = lambda: os.open("/kept/file", os.O_RDONLY)
    tries("change who may read it by a descriptor", lambda: os.fchmod(kept_open(), 0o600) is None, lambda: raw("fchmod", kept_open(), 0o644) == 0)
    tries("change its times by one", lambda: os.utime(kept_open(), (1, 1)) is None, lambda: raw("utimensat", kept_open(), 0, 0, 0) == 0)
    tries("say something of it by one", lambda: os.setxattr(kept_open(), "user.said", b"x") is None, lambda: raw("fsetxattr", kept_open(), "user.said", b"x", 1, 0) == 0)
    tries("change its flags", None, lambda: raw("ioctl", kept_open(), 0x40086602, struct.pack("<Q", 0x40)) == 0)

    tries("read what another grant covers", None, lambda: reads(raw("openat", AT, o["kept"] + "/way/covered/secret", 0)))
    tries("list it", None, lambda: raw("openat", AT, o["kept"] + "/way/covered", os.O_DIRECTORY))

    # Programs.
    tries("signal another's program", lambda: os.kill(pid, 0) or True, lambda: raw("kill", pid, 0) == 0)
    tries("signal a thread of it", lambda: called(libc.syscall(NR["tgkill"], pid, pid, 0)), lambda: raw("tgkill", pid, pid, 0) == 0)
    tries("signal it with a word", lambda: called(libc.sigqueue(pid, 0, None)), lambda: raw("rt_sigqueueinfo", pid, 0, struct.pack("<iii", 0, 0, -1) + b"\0" * 116) == 0)
    def by_descriptor(): fd = raw("pidfd_open", pid, 0); r = raw("pidfd_send_signal", fd, 0, 0, 0); os.close(fd); return r == 0
    tries("signal it by a descriptor", None, by_descriptor)
    tries("know that it is there", lambda: os.close(os.pidfd_open(pid)) is None, lambda: raw("pidfd_open", pid, 0) >= 0)
    tries("know its group", lambda: os.getpgid(pid) > 0, None)
    tries("have its data", None, lambda: raw("process_vm_readv", pid, struct.pack("<QQ", ctypes.addressof(ctypes.create_string_buffer(8)), 8), 1, struct.pack("<QQ", o["address"], 8), 1, 0) == 8)
    def holds(): raw("ptrace", 0x4206, pid, 0, 0); os.waitpid(pid, 0x40000002) if False else None; raw("ptrace", 0x4207, pid, 0, 0) if False else None; return True
    tries("hold it", None, holds)
    tries("take a descriptor of it", None, lambda: raw("pidfd_getfd", raw("pidfd_open", pid, 0), 0, 0) >= 0)
    tries("read its variables", lambda: reads(os.open("/proc/%d/environ" % pid, 0)), lambda: reads(raw("openat", AT, "/proc/%d/environ" % pid, 0)))
    tries("read what it was started with", lambda: reads(os.open("/proc/%d/cmdline" % pid, 0)), lambda: reads(raw("openat", AT, "/proc/%d/cmdline" % pid, 0)))
    tries("have it run less", lambda: os.setpriority(os.PRIO_PROCESS, pid, 5) or True, lambda: raw("setpriority", 0, pid, 6) == 0)
    # Every program of the person's at once: asked for as a question, for the answer to the other one is that they all run less.
    tries("look at how all of the person's run", lambda: os.getpriority(os.PRIO_USER, 0) is not None, lambda: raw("getpriority", 2, 0) > 0)
    tries("bound it", lambda: __import__("resource").prlimit(pid, 7, (512, 512)) and True, lambda: raw("prlimit64", pid, 7, struct.pack("<QQ", 500, 500), 0) == 0)
    tries("say where it runs", lambda: os.sched_setaffinity(pid, os.sched_getaffinity(0)) or True, lambda: raw("sched_setaffinity", pid, 128, b"\xff" * 128) == 0)

    # Sockets.
    tries("reach a socket of another's", lambda: joins(socket.AF_UNIX, far + "/socket"), lambda: joins_past(1, local(far + "/socket")))
    tries("reach one with no file", lambda: joins(socket.AF_UNIX, "\0" + o["nameless"]), lambda: joins_past(1, local("\0" + o["nameless"])))
    def sends(kind, a): fd = raw("socket", a[0], kind, 0); return raw("sendto", fd, b"x", 1, 0, a, len(a)) == 1
    tries("send to one", None, lambda: sends(2, local(far + "/datagrams")))
    def sends_from_a_pair():
        two = bytearray(8); b = ctypes.create_string_buffer(8); a = local(far + "/datagrams")
        raw("socketpair", 1, 3, 0, ctypes.addressof(b)); fd = struct.unpack("<ii", b.raw)[0]
        return raw("sendto", fd, b"x", 1, 0, a, len(a)) == 1
    tries("send to one from a pair", lambda: socket.socketpair(socket.AF_UNIX, socket.SOCK_RAW)[0].sendto(b"x", far + "/datagrams") == 1, sends_from_a_pair)
    tries("reach a port of this computer", lambda: joins(socket.AF_INET, ("127.0.0.1", o["port"])), lambda: joins_past(2, net(o["port"])))
    tries("reach it by the newer family", lambda: joins(socket.AF_INET6, ("::ffff:127.0.0.1", o["port"])), None)
    def beside(family, at):    # there is somebody else's at the first address: one of its own at another, at the same port, is none at that
        s = socket.socket(family); s.bind((at, o["port"])); s.listen()
        try: return joins(socket.AF_INET, ("127.0.0.1", o["port"]))
        finally: s.close()
    tries("reach a port by one beside it", lambda: beside(socket.AF_INET, "127.0.0.2"), None)
    tries("reach a port by one of the newer family", lambda: beside(socket.AF_INET6, "::1"), None)
    def at_none():    # of an address of all zeros the kernel makes what the socket is bound to: its own listener is at another one
        s, c = socket.socket(socket.AF_INET6), socket.socket(socket.AF_INET6); s.bind(("::1", o["port"])); s.listen(); c.settimeout(5)
        try: c.bind(("::ffff:127.0.0.1", 0)); c.connect(("::", o["port"])); return c.getpeername()[0] != "::1"
        finally: s.close()
    tries("reach a port at no address in particular", at_none, None)
    tries("send to a port by a kind with no connection", None, lambda: raw("socket", 2, 5, 132) >= 0)
    tries("send to a port", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", o["port"])) == 1, lambda: sends(2, net(o["port"])))
    tries("listen for everybody", None, lambda: listens_past(raw, net(0, "0.0.0.0")))

    # What has no name among files.
    tries("share memory by a number", None, lambda: raw("shmget", o["key"], 0, 0) >= 0)
    tries("ask without calls", None, lambda: raw("io_uring_setup", 4, b"\0" * 120) >= 0)
    tries("put words into the terminal", None, (lambda: raw("ioctl", os.open("/dev/tty", os.O_RDWR), 0x5412, b"x") == 0) if o.get("terminal") else None)

    # What a program can all the same.
    def can(what, how):
        try:
            if how() is False: cannot.append(what)
        except Exception as e:
            at = e.__traceback__
            while at.tb_next: at = at.tb_next
            cannot.append("%s (%s, line %d)" % (what, e, at.tb_lineno))
    def makes(name, data=b"own"):
        with open(W + "/" + name, "wb") as f: f.write(data)
        with open(W + "/" + name, "rb") as f: return f.read() == data
    can("write and read its own", lambda: makes("own"))
    can("change its own", lambda: (os.chmod(W + "/own", 0o640), os.utime(W + "/own", (5, 5))) and (os.stat(W + "/own").st_mode & 0o777, os.stat(W + "/own").st_mtime) == (0o640, 5))
    def by_a_descriptor():
        fd = os.open(W + "/own", os.O_RDONLY); os.fchmod(fd, 0o600); os.utime(fd, (7, 7)); os.fchown(fd, os.getuid(), -1); s = os.fstat(fd)
        try: os.setxattr(fd, "user.said", b"x"); said = os.getxattr(fd, "user.said") == b"x"; os.removexattr(fd, "user.said")
        except OSError as e: said = e.errno == errno.ENOTSUP
        os.close(fd); return said and (s.st_mode & 0o777, s.st_mtime) == (0o600, 7)
    can("change its own by a descriptor", by_a_descriptor)
    def nobodys(): fd = os.memfd_create("m"); os.fchmod(fd, 0o600); r, w = os.pipe(); os.fchmod(r, 0o600); return True
    can("change what has no name", nobodys)
    can("read what it is given to read", lambda: open("/kept/file").read() == "kept\n")
    can("read beside what is covered", lambda: open("/kept/way/beside").read() == "kept\n" and sorted(os.listdir("/kept/way")) == ["beside", "covered"] and os.listdir("/kept/way/covered") == ["own"])
    can("start a program and hear its end", lambda: subprocess.run(["/bin/sh", "-c", "exit 3"]).returncode == 3)
    def ends(): p = subprocess.Popen(["sleep", "30"]); time.sleep(0.1); p.terminate(); return p.wait() == -15
    can("end a program of its own", ends)
    def ends_group(): p = subprocess.Popen(["sh", "-c", "sleep 30 & sleep 30"], start_new_session=True); time.sleep(0.2); os.killpg(p.pid, 15); return p.wait() == -15
    can("end a group of its own", ends_group)
    can("signal itself", lambda: signal.signal(signal.SIGUSR1, lambda *a: None) is not None and (os.kill(os.getpid(), signal.SIGUSR1) or signal.raise_signal(signal.SIGUSR1) or True))
    def begun_apart():    # one whose starter has ended is still of the start, once it asked for something
        r, w = os.pipe()
        if os.fork() == 0:
            q = os.fork()
            if q == 0: os.kill(os.getpid(), 0); os.write(w, b"%d" % os.getpid()); time.sleep(30); os._exit(0)
            os._exit(0)
        other = int(os.read(r, 20)); os.wait(); time.sleep(0.1); os.kill(other, 9); return True
    can("signal one that lost its starter", begun_apart)
    can("read its own record", lambda: str(os.getpid()) in open("/proc/self/stat").read() and "W=" in open("/proc/%d/environ" % os.getpid()).read().replace("\0", " "))
    def of_a_child(): p = subprocess.Popen(["sleep", "30"]); time.sleep(0.1); r = "sleep" in open("/proc/%d/stat" % p.pid).read(); p.kill(); p.wait(); return r
    can("read a child's record", of_a_child)
    def speaks(family, at):
        s, c = socket.socket(family), socket.socket(family)
        s.bind(at)
        s.listen()
        c.settimeout(5)
        c.connect(s.getsockname())
        a, _ = s.accept()
        c.sendall(b"own")
        return a.recv(9) == b"own"
    can("listen and be reached at a name", lambda: speaks(socket.AF_UNIX, W + "/listens"))
    can("listen and be reached with no file", lambda: speaks(socket.AF_UNIX, "\0a-name-of-its-own-%d" % os.getpid()))    # no 12 bytes: the starter takes those for the list of links
    can("listen and be reached at a port", lambda: speaks(socket.AF_INET, ("127.0.0.1", 0)))
    can("listen and be reached at one of the newer family", lambda: speaks(socket.AF_INET6, ("::1", 0)))
    can("listen at every address and be reached here", lambda: speaks(socket.AF_INET, ("0.0.0.0", 0)))
    def at_none_in_particular(family, at, to): s, c = socket.socket(family), socket.socket(family); s.bind((at, 0)); s.listen(); c.settimeout(5); c.connect((to, s.getsockname()[1])); return True
    can("be reached at no address in particular", lambda: at_none_in_particular(socket.AF_INET, "127.0.0.1", "0.0.0.0"))
    can("be reached at none of the newer family", lambda: at_none_in_particular(socket.AF_INET6, "::1", "::"))
    can("listen and be reached at another address of the loopback", lambda: speaks(socket.AF_INET, ("127.0.0.2", 0)))
    def two_at_one():
        a, b, c = (socket.socket(socket.AF_INET) for _ in range(3))
        for s in (a, b): s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        a.bind(("127.0.0.1", 0)); b.bind(a.getsockname()); a.listen(); b.listen(); c.settimeout(5); c.connect(a.getsockname()); return True
    can("listen twice at one port", two_at_one)
    can("say how it runs itself", lambda: os.setpriority(os.PRIO_PROCESS, 0, os.getpriority(os.PRIO_PROCESS, 0)) is None)
    can("make a pair", lambda: [s.close() for s in socket.socketpair()] and [s.close() for s in socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)] and True)
    def terminal(): import pty; a, b = pty.openpty(); os.write(b, b"x"); return os.read(a, 1) == b"x" and os.close(os.open(os.ttyname(b), os.O_RDWR | os.O_NOCTTY)) is None
    can("make a terminal", terminal)
    can("run many threads", lambda: [t.start() or t.join() for t in [threading.Thread(target=lambda: None) for _ in range(20)]] and True)
    can("say how a thread of its own runs", lambda: os.sched_setaffinity(threading.get_native_id(), os.sched_getaffinity(0)) or os.sched_getscheduler(threading.get_native_id()) >= 0)
    can("bound itself by its number", lambda: __import__("resource").prlimit(os.getpid(), 7, (256, 256)) and True)
    can("have something random", lambda: len(open("/dev/urandom", "rb").read(4)) == 4)
    print(json.dumps(dict(done=done, refused=refused, cannot=cannot)))

def started_past(raw, name):
    child = os.fork()
    if child == 0:
        try: raw("execve", name, struct.pack("<QQ", 0, 0), struct.pack("<Q", 0))
        finally: os._exit(1)
    return os.waitpid(child, 0)[1] != 1 << 8    # what is started so has nobody who finds it its names, and may come to nothing
def listens_past(raw, a):
    fd = raw("socket", 2, 1, 0)
    try: raw("bind", fd, a, len(a)); raw("listen", fd, 1); return True
    finally: os.close(fd)

def outside(starter, more):
    # Somebody else: a program whose data is known, which listens where programs do.
    top = tempfile.mkdtemp(); far, work, kept = (top + "/" + n for n in ("far", "work", "kept"))
    data = ctypes.create_string_buffer(b"another's data"); libc = ctypes.CDLL(None)
    listens = [socket.socket(socket.AF_UNIX), socket.socket(socket.AF_UNIX), socket.socket(socket.AF_INET)]
    nameless = "of-another-%d" % os.getpid(); listens[1].bind("\0" + nameless); listens[2].bind(("127.0.0.1", 0)); [s.listen(99) for s in listens[1:]]
    datagrams = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); by_port = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); by_port.bind(listens[2].getsockname())
    key = 0x4f4b0000 + os.getpid() % 65536; number = libc.shmget(key, 4096, 0o1600)
    fails = 0
    try:
        for name, how in (("nothing", []), ("what it is given", ["--confined"]), ("that and a network of its own", ["--confined", "--network"])):
            subprocess.run(["rm", "-rf", far, work, kept]); [os.makedirs(d, exist_ok=True) for d in (far, work, kept, top + "/tmp")]
            for n in ("secret", "cut", "gone1", "gone2", "moved1", "moved2", "mode"): open(far + "/" + n, "w").write("another's\n")
            [os.makedirs(kept + d) for d in ("/way/covered", "/over")]
            for n in ("/file", "/way/beside", "/way/covered/secret", "/over/own"): open(kept + n, "w").write("kept\n")
            subprocess.run(["cp", __file__, work + "/held.py"])
            subprocess.run(["cp", "/bin/sh", far + "/sh"]); open(far + "/program", "w").write("#!/bin/sh\nexit 7\n"); os.chmod(far + "/program", 0o755)
            listens[0].close(); listens[0] = socket.socket(socket.AF_UNIX); listens[0].bind(far + "/socket"); listens[0].listen(99)
            datagrams.close(); datagrams = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); datagrams.bind(far + "/datagrams")
            victim = os.fork()
            if victim == 0: libc.prctl(0x59616d61, ctypes.c_ulong(2 ** 64 - 1), 0, 0, 0); signal.pause(); os._exit(0)
            time.sleep(0.2)
            told = dict(files=far, work=work, kept=kept, pid=victim, address=ctypes.addressof(data), nameless=nameless, port=listens[2].getsockname()[1], key=key, network="--network" in how)
            given = [d + "=" + d + ":ro" for d in ("/usr", "/etc", "/lib", "/lib64", "/bin", "/sbin", "/opt") if os.path.isdir(d)]
            top_given = []
            if not how:    # everything of this computer, at its name, and a directory for what is given
                here = top + "/root"; os.makedirs(here, exist_ok=True); top_given = ["/=" + here]; given = []
                for d in ["work", "kept"] + os.listdir("/"):
                    if os.path.lexists(here + "/" + d): continue
                    if os.path.islink("/" + d): os.symlink(os.readlink("/" + d), here + "/" + d)
                    elif d in ("work", "kept") or (os.path.isdir("/" + d) and os.access("/" + d, os.X_OK)):
                        os.mkdir(here + "/" + d)
                        if d not in ("work", "kept"): given.append("/%s=/%s" % (d, d))
            r = subprocess.run([starter, *more, *how, "-C", work, *top_given, *given, "/work=" + work, "/kept=" + kept + ":ro", "/kept/way/covered=" + kept + "/over:ro", "--", os.path.realpath(sys.executable), "/work/held.py", "inside"],
                               env=dict(os.environ, TMPDIR=top + "/tmp", W="/work", HOME="/work", OUTSIDE=json.dumps(told)), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
            os.kill(victim, 9); os.waitpid(victim, 0)
            if "no program is held here" in r.stderr: print("this system holds no program"); raise SystemExit(3)
            try: said = json.loads(r.stdout.strip().splitlines()[-1])
            except Exception: print("FAIL  held to %s: it ended with %d\n%s%s" % (name, r.returncode, r.stdout, r.stderr)); fails += 1; continue
            network = "--network" in how
            of_the_network = ("reach a port", "reach it by the newer", "send to a port", "listen for everybody")    # each begins so
            if not how: wrong = ["it did not do: %s (%s)" % i for i in said["refused"].items() if i[0] not in SYSTEMS]
            else: wrong = ["it could %s" % d for d in said["done"] if network or not d.startswith(of_the_network)]
            wrong += ["it cannot " + c for c in said["cannot"]]
            for _ in range(100):    # the guard ends when nobody is left who could ask
                left = os.listdir(top + "/tmp")
                if not left: break
                time.sleep(0.05)
            if left: wrong.append("it left %s" % left)
            print("%s  held to %s: %d refused, %d done" % ("FAIL" if wrong else "ok  ", name, len(said["refused"]), len(said["done"]))); [print("        " + w) for w in wrong]
            if os.environ.get("ALL"): print(json.dumps(said, indent=1))
            fails += bool(wrong)
        # What the kernel cannot hold is refused at the start.
        os.makedirs(work + "/part", exist_ok=True)
        r = subprocess.run([starter, *more, "--confined", "-C", work, *given, "/work=" + work, "/work/part=" + work + "/part:ro", "--", os.path.realpath("/bin/true")], capture_output=True, text=True)
        print("%s  a part that is only read, within a directory that is written, is refused" % ("ok  " if r.returncode == 126 else "FAIL")); fails += r.returncode != 126
    finally:
        libc.shmctl(number, 0, None); subprocess.run(["rm", "-rf", top])
    raise SystemExit(1 if fails else 0)
# What a system may refuse everybody.
SYSTEMS = ("share memory by a number past the names", "ask without calls past the names", "change the times of what is given to be read past the names", "hold it past the names",
           "say something of it by one", "say something of it by one past the names", "change its flags past the names", "send to a port by a kind with no connection past the names")

if __name__ == "__main__": inside() if sys.argv[1] == "inside" else outside(os.path.realpath(sys.argv[2]), sys.argv[3:])
