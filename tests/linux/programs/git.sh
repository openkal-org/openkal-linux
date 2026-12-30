export GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
git config --global user.name a; git config --global user.email a@b; git config --global init.defaultBranch main; git config --global advice.detachedHead false
git init -q g; cd g; for i in 1 2 3 4 5; do echo $i > f$i; git add .; git commit -qm c$i; done; git log --format='%h %s'; git status --short
git clone -q . ../h; cd ../h; git gc -q; git fsck; git checkout -q HEAD~2; git switch -qc b; echo x > f1; git commit -qam x; git rebase -q main; git log --oneline | head -2
git worktree add -q ../i main 2>&1; ls ../i; git stash list; echo y > f2; git stash -q; git stash pop -q; git diff --stat; mkdir -p s/t; echo s > s/t/u; git add -A; git commit -qm s; git mv s r; git status --short
