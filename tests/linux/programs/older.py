# The calls of an x86_64 Linux that a later one took the place of, asked by their numbers, as an older C library asks them. Android refuses an
# application most of these. Another processor never had them.
import ctypes, os, platform, select, struct, time

if platform.machine() != "x86_64":
    raise SystemExit("none here")
libc = ctypes.CDLL(None, use_errno=True)


def ask(number, *of):
    r = libc.syscall(ctypes.c_long(number), *(ctypes.c_long(x) if isinstance(x, int) else x for x in of))
    return r if r >= 0 else os.strerror(ctypes.get_errno())


def ended(pid):
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


pair = (ctypes.c_int * 2)()
print("pipe", ask(22, pair))
came, goes = pair
polled = (ctypes.c_char * 8).from_buffer_copy(struct.pack("ihh", came, select.POLLIN, 0))
before = time.monotonic()
print("poll, nothing", ask(7, polled, 1, 60), time.monotonic() - before >= 0.06)
print("poll, at once", ask(7, polled, 1, 0))
os.write(goes, b"x")
print("poll", ask(7, polled, 1, -1), struct.unpack("ihh", polled.raw)[2] == select.POLLIN)
asked = (ctypes.c_ulong * 16)()
asked[came // 64] = 1 << came % 64
left = (ctypes.c_long * 2)(5, 0)
print("select", ask(23, came + 1, asked, 0, 0, left), asked[came // 64] == 1 << came % 64, left[0] == 4 and left[1] > 0)
print("select, no such time", ask(23, 0, 0, 0, 0, (ctypes.c_long * 2)(-1, 0)))
watch = ask(213, 1)
print("epoll", ask(213, 0), ask(233, watch, 1, came, struct.pack("<IQ", select.EPOLLIN, 7)))
event = (ctypes.c_char * 12)()
print("epoll_wait", ask(232, watch, event, 1, 1000), struct.unpack("<IQ", event.raw) == (select.EPOLLIN, 7))
count = ask(284, 3)
print("eventfd", struct.unpack("Q", os.read(count, 8))[0])
print("signalfd", ask(282, -1, struct.pack("Q", 1 << 9), 8) > 2, "inotify", ask(253) > 2)
print("getpgrp", ask(111) == os.getpgid(0), "time", abs(ask(201, 0) - time.time()) < 5)
print("alarm", ask(37, 100), ask(37, 0))
child = ask(57)
if child == 0:
    os.write(goes, b"of the child")
    os._exit(7)
print("fork", ended(child), os.read(came, 99))
child = ask(57)
if child == 0:
    ask(37, 1)
    ask(34)
print("pause", ended(child))
