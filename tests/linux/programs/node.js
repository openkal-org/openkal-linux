const fs = require('fs'), cp = require('child_process'), path = require('path'), { Worker } = require('worker_threads');
(async () => {
  fs.writeFileSync('n.txt', 'x'); console.log(process.cwd(), fs.realpathSync('n.txt'), fs.existsSync(process.execPath));
  console.log(cp.execSync('echo of a shell; ls n.txt').toString(), cp.spawnSync('sh', ['-c', 'exit 3']).status);
  console.log((await Promise.all([1, 2, 3, 4].map(i => new Promise(r => cp.execFile('sh', ['-c', 'echo ' + i], (e, o) => r(o.trim())))))).join());
  fs.mkdirSync('m/d', { recursive: true }); fs.writeFileSync('m/index.js', 'module.exports = __filename'); console.log(require(path.resolve('m')));
  console.log(Object.entries(require('os').networkInterfaces()).map(([n, all]) => n + ' ' + all.map(a => a.cidr)).join());
  const w = fs.watch('m/d'); const seen = new Promise(r => w.once('change', (e, f) => r(f))); fs.writeFileSync('m/d/seen', ''); console.log(await seen); w.close();
  const s = require('http').createServer((q, r) => r.end('served')).listen(process.env.W + '/s.sock');
  await new Promise(r => s.once('listening', r));
  console.log(await new Promise(r => require('http').get({ socketPath: 's.sock' }, m => m.on('data', d => r(d.toString()))))); s.close();
  console.log(await new Promise(r => new Worker('require("fs").statSync("/usr")', { eval: true }).on('exit', r)));
  console.log((await Promise.all(Array.from({ length: 200 }, () => fs.promises.readFile('n.txt', 'utf8')))).length);
})();
