const fs = require('fs');
console.log(process.cwd(), fs.existsSync(process.execPath)); await Bun.write('b.txt', 'text'); console.log(await Bun.file('b.txt').text());
const r = Bun.spawnSync(['sh', '-c', 'echo of a shell; echo error >&2; exit 3']); console.log(r.exitCode, r.stdout.toString(), r.stderr.toString());
const p = Bun.spawn(['sh', '-c', 'echo a; sleep 0.1; echo b']); console.log(await new Response(p.stdout).text(), await p.exited);
const s = Bun.serve({ unix: 's.sock', fetch() { return new Response('served'); } }); console.log(await (await fetch('http://here/', { unix: 's.sock' })).text()); s.stop();
console.log((await Bun.$`ls b.txt | wc -l`.text()).trim(), (await Promise.all(Array.from({ length: 200 }, () => Bun.file('b.txt').text()))).length);
