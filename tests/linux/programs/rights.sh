# `/data' is given with `/data/in' over a part of it, which may be written though `/data' may only be read; `/one' and `/same' are one directory,
# of which the second may only be read; `/proj' may be written.
ls /data /data/in; cat /data/f; echo x > /data/f; echo x > /data/new; echo x > /data/in/new; cat /data/in/new
cd /same; pwd; /bin/pwd; echo x > beneath; (cd /one; /bin/pwd; echo by its name > beneath); cat beneath; /bin/pwd; cd /one/deeper; /bin/pwd; echo x > beneath; cd ../../same/deeper; /bin/pwd; echo x > beneath
exec 5< /same/beneath 6<> /one/beneath; echo x > /proc/self/fd/5; echo written > /proc/self/fd/6; cat /one/beneath; echo x > /dev/null; [ -w /same/beneath ] || echo not to be written; [ -w /one/beneath ] && echo to be written
ln /data/f /proj/f; ln /proj/own /proj/again && echo linked; ln /same/beneath /same/too; mkdir /same/deeper; mkdir /same/none; rm -rf /proj 2>&1; rmdir /proj; mv /proj /one/proj; mv -T /one/deeper /proj; mv -T /data /elsewhere; ls -d /proj /data /one/deeper
python3 - <<'P'
import os
def says(what, does):
    try: does(); print(what, "is done")
    except OSError as e: print(what + ":", e.strerror)
d = os.open("/same", os.O_RDONLY)
says("a file beneath a descriptor", lambda: os.open("beneath", os.O_WRONLY, dir_fd=d))
says("a name taken away beneath it", lambda: os.unlink("beneath", dir_fd=d))
says("a mode by a descriptor's name", lambda: os.chmod("/proc/self/fd/%d" % os.open("/same/beneath", os.O_RDONLY), 0o600))
os.fchdir(d); print(os.getcwd()); os.chdir("/one"); print(os.getcwd())
P
