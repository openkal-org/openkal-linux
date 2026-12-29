# What a person does in a shell, by programs that know nothing of where they are. What it says is the same on every system that gives them
# their names; what may differ is written to `differs'.
set -u; umask 022; cd /work; export HOME=/work TZ=UTC LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_TEMPLATE_DIR= PATH=/usr/bin
echo "$BASH_VERSION" | cut -c1; pwd; ls /; cat /etc/passwd
mkdir -p a/b; echo x > a/b/c; ln -s ../b/c a/b/link; cat a/b/link; readlink a/b/link; mv a/b/c a/b/d; ls -l a/b/d | cut -c1-10; chmod +x a/b/d; ls -l a/b/d | cut -c1-10
[ -e a/b/link ] || echo "leads nowhere"; rm -r a; ls
printf '#!/bin/sh\necho "$0" "$@"\n' > script; chmod +x script; ./script one two; sh -c './script three; exit 7'; echo $?
seq 1 1000 | sort -rn | head -3 | tr '\n' ' '; echo; seq 5 | sed -n '2,4p' | tac | wc -l; echo word | sha256sum
trap 'echo heard' USR1; kill -USR1 $$; (sleep 0.1; echo beside) & wait; { sh -c 'kill -9 $$'; } 2> /dev/null; echo $?
{ echo in a pipe; cat; } < <(echo substituted); cat << 'X' | grep -c e
one
two
three
X
git config --global user.name a; git config --global user.email a@example.org; git config --global init.defaultBranch main
git init -q p; cd p; echo one > file; git add .; git commit -qm first; echo two >> file; git diff --stat; git commit -qam second; git log --format=%s; git clone -q . ../q; ls ../q; git -C ../q checkout -qb other; git branch -a | wc -l; git fsck --strict 2>&1 | wc -l; cd ..
tar -cf p.tar p; mkdir r; tar -xf p.tar -C r; diff -r p r/p && echo same; gzip p.tar; gzip -t p.tar.gz && echo whole
echo shared > /dev/shm/of-a-day; cat /dev/shm/of-a-day; rm /dev/shm/of-a-day
ps -o comm= -p $$; read -r cpu _ < /proc/stat; echo "$cpu"; read -r since _ < /proc/uptime; [ "${since%.*}" -gt 0 ] && echo "for a while"
if [ -x /usr/local/bin/node ]; then /usr/local/bin/node -e 'const os = require("os"), http = require("http"); console.log(os.networkInterfaces().lo[0].address, os.cpus().length > 0, os.loadavg().length);
const s = http.createServer((q, r) => r.end("served")).listen(0, "127.0.0.1", async () => { console.log(await (await fetch("http://127.0.0.1:" + s.address().port)).text()); s.close(); });'; fi
ln script second 2> /dev/null && echo "a second name" > differs || echo "no second name" > differs
s=$(date +%s%N); for i in $(seq 300); do /usr/bin/true; done; e=$(date +%s%N); echo "300 programs: $(( (e - s) / 300000 )) us each" >> differs
s=$(date +%s%N); for i in $(seq 2000); do [ -e /usr/bin/true ]; done; e=$(date +%s%N); echo "2000 names: $(( (e - s) / 2000 )) ns each" >> differs
echo over
