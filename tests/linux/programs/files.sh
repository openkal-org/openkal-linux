# Files by their names, as a shell and the programs beside it use them.
mkdir w; cd w
for i in $(seq 100); do echo $i > f$i; done
ls | wc -l; find . -type f | xargs cat | sort -n | tail -1
tar cf ../w.tar . && mkdir x && tar xf ../w.tar -C x && diff -r x . | grep -v 'Only in'; rm -r x
cp -a . ../w2; mv ../w2 w3; ls w3 | wc -l; ln -s w3 s; cd s; pwd; pwd -P; cd ..; realpath s/f1; stat -c %N s; readlink -f s/../s/f2
ln f1 hard; stat -c %h f1; chmod 600 f1; stat -c %a f1; touch -d 2020-01-01T00:00Z f2; stat -c %Y f2; [ f2 -ot f1 ] && echo older; [ -x f1 ] || echo 'not a program'
truncate -s 5 f3; stat -c %s f3; mv f3 F3; ls f3 F3; rmdir w3; rm -r w3; ls w3
ln -s "$W/w" whole; ls whole/f1; mv whole moved; cat moved/F3 | wc -c; ln -s loop loop; cat loop; rm loop
echo made > "$W/w/deep"; cat < "$W/w/../w/./deep"; cat w/none/../f1; cat f1/; mkdir -p a/b/c; cd a/b/c; echo up > ../../up; cat ../../up; cd ../../..; rm -r a
mkfifo p; (echo through > p) & read -r v < p; echo "$v"; wait
df . > /dev/null; echo $?; cat /proc/self/comm; tr '\0' '|' < /proc/self/cmdline; echo
