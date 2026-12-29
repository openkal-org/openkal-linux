# `/work' and `/far/away' are one directory, `/kept' is the same and not to be written.
pwd; ls /far; ls -d /far/away/names.sh; echo a > /far/away/a; cat /kept/a; echo b > /kept/b; mkdir /kept/c; rm /kept/a; touch /kept/a; mv /kept/a /work/b; ln -s x /kept/x; chmod 700 /kept/a
cat /kept/none; ln -s /far/away/a l; cat l; cd /far/away; pwd -P; readlink /proc/self/cwd; cd ../..; pwd; [ /work/a -ef /far/away/a ] && echo one
ln -s /work/a /far/away/m; cat /kept/m; cat /proc/self/cwd/work/a; cat /proc/self/root/work/a; exec 5< /work/a; cat /proc/self/fd/5; cat /dev/fd/5; cat <(echo of a pipe)
cp "$(type -P true)" /work/own; /work/own; echo $?; cp "$(type -P readlink)" /work/rl; /work/rl /proc/self/exe; /far/away/rl /proc/self/exe
ln -s rl /work/rl2; /work/rl2 /proc/self/exe; [ /proc/self/exe -ef "$(readlink -f "$(type -P bash)")" ] || echo 'exe is another'
