# How a terminal is set, asked in both ways a C library knows, and what a program makes of it.
import ctypes, fcntl, os, struct, subprocess, termios, tty
GET, SET, WAIT, FLUSH = 0x802C542A, 0x402C542B, 0x402C542C, 0x402C542D
ours, theirs = os.openpty()

def later():
    b = bytearray(44); fcntl.ioctl(theirs, GET, b)
    return struct.unpack("4I20s2I", b)

def says(what, does):
    try: print(what, "->", does())
    except OSError as e: print(what, "->", e.strerror)

says("as it begins", lambda: [x.hex() if isinstance(x, bytes) else x for x in later()])
says("the same in the first way", lambda: later()[:4] == tuple(termios.tcgetattr(theirs)[:4]))
tty.setraw(theirs)
says("set in the first way", lambda: later()[:4] == tuple(termios.tcgetattr(theirs)[:4]) and later()[3] & termios.ICANON)
for request in (SET, WAIT, FLUSH):
    now = list(later()); now[3] ^= termios.ECHO; now[2] = now[2] & ~0x100F | termios.B9600; now[5] = now[6] = 9600
    says("set in the later way", lambda: (fcntl.ioctl(theirs, request, struct.pack("4I20s2I", *now)), termios.tcgetattr(theirs)[3] & termios.ECHO, termios.tcgetattr(theirs)[5] == termios.B9600, later()[6])[1:])
says("of no terminal", lambda: fcntl.ioctl(os.open("/dev/null", os.O_RDONLY), GET, bytearray(44)))
libc = ctypes.CDLL(None, use_errno=True)
print("into nothing ->", libc.ioctl(theirs, ctypes.c_ulong(GET), ctypes.c_void_p(4096)), os.strerror(ctypes.get_errno()))
fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("4H", 33, 77, 0, 0))
for said in (["tty"], ["stty", "size"], ["stty", "-a"]):
    r = subprocess.run(said, stdin=theirs, capture_output=True, text=True)
    print(*said, "->", r.returncode, r.stdout.replace(os.ttyname(theirs), "its name"), r.stderr)
