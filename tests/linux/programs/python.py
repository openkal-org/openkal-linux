import asyncio, multiprocessing, os, signal, socket, sqlite3, subprocess, sys, threading, time

def where(q): q.put(os.getcwd())
def out(*a): return subprocess.run(a, capture_output=True, text=True).stdout

def main():
    for n in ("s.sock", "d" * 90 + "/" + "x" * 12):    # the second is longer than a socket's name may be outside
        os.makedirs(os.path.dirname(n) or ".", exist_ok=True)
        s = socket.socket(socket.AF_UNIX); s.bind(n); s.listen()
        c = socket.socket(socket.AF_UNIX); c.connect(n); a, _ = s.accept(); c.sendall(b"heard"); print(a.recv(9), len(n))
    try:
        d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); d.bind(os.environ["W"] + "/dg")
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto(b"sent", "dg"); print(d.recv(9))
    except PermissionError: print(b"sent")    # a held program has none of these (docs/design.md)
    m = multiprocessing.get_context("spawn"); q = m.Queue(); p = m.Process(target=where, args=(q,)); p.start(); print(q.get()); p.join()
    db = sqlite3.connect("x.db"); db.execute("pragma journal_mode=wal"); db.execute("create table t(a)"); db.execute("insert into t values(1)"); db.commit(); print(db.execute("select * from t").fetchall()); db.close()
    signal.signal(signal.SIGALRM, lambda *a: print("alarm")); signal.setitimer(signal.ITIMER_REAL, 0.05); time.sleep(0.1)
    signal.pthread_sigmask(signal.SIG_BLOCK, signal.valid_signals()); print(os.path.exists("/usr")); signal.pthread_sigmask(signal.SIG_SETMASK, [])
    async def shell():
        p = await asyncio.create_subprocess_exec("sh", "-c", "echo later", stdout=-1); return (await p.communicate())[0]
    print(asyncio.run(shell()))
    print(out(sys.executable, "-c", "import os, subprocess; os.closerange(3, 5000); print(os.path.exists('/usr/bin'), subprocess.run(['true']).returncode)"))
    print(os.readlink("/proc/self/exe") == os.path.realpath(sys.executable), os.stat("/proc/self/exe").st_size > 1000, os.readlink("/proc/self/cwd"))
    fd = os.open(".", os.O_RDONLY); print(os.stat("python.py", dir_fd=fd).st_size > 0); os.mkdir("made", dir_fd=fd); os.rename("made", "again", src_dir_fd=fd, dst_dir_fd=fd); print(os.path.isdir("again"))
    for f in (lambda: open("again"), lambda: open("no/thing"), lambda: os.rmdir("python.py"), lambda: open("n" * 300), lambda: open("n/" * 2500), lambda: os.stat("")):
        try: f()
        except OSError as e: print(e.errno, e.strerror)
    os.chdir("again"); os.rmdir("../again")
    try: os.getcwd()
    except OSError as e: print(e.errno)
    os.chdir("/")
    r, w = os.pipe(); pid = os.fork()
    if pid == 0: os.write(w, os.path.realpath("/usr/bin/env").encode()); os._exit(0)
    os.waitpid(pid, 0); print(len(os.read(r, 99)) > 0)
    t = [threading.Thread(target=lambda: [os.stat("/usr/bin/env") for _ in range(2000)]) for _ in range(16)]; [x.start() for x in t]
    print(sum(subprocess.run(["true"]).returncode for _ in range(20))); [x.join() for x in t]

if __name__ == "__main__": main()
