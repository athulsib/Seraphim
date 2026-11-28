import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const work = join(root, 'build', 'paper-smoke');
const pluginJar = join(root, 'examples', 'paper-plugin', 'build', 'libs', 'paper-plugin.jar');
const stageJar = join(root, 'runtimes', 'pre-security', 'build', 'libs', 'pre-security-stage.jar');
const baitPort = 18080;
const gamePort = 25571;

function fail(message) {
  console.error(message);
  process.exit(1);
}

async function paperJar() {
  mkdirSync(work, { recursive: true });
  const builds = await fetch('https://fill.papermc.io/v3/projects/paper/versions/1.21.11/builds').then((response) => response.json());
  const build = builds.find((row) => row.channel === 'STABLE');
  const downloadInfo = build.downloads['server:default'];
  const destination = join(work, downloadInfo.name);
  if (!existsSync(destination)) {
    console.log(`downloading ${downloadInfo.name}`);
    const response = await fetch(downloadInfo.url);
    if (!response.ok) fail(`paper download ${response.status}`);
    writeFileSync(destination, Buffer.from(await response.arrayBuffer()));
  }
  return destination;
}

function assertPublicJar() {
  const bytes = readFileSync(pluginJar);
  const text = bytes.toString('latin1');
  for (const forbidden of ['X25519', 'NativeEntry', 'AgentProbe', 'JNI']) {
    if (text.includes(forbidden)) fail(`public jar contains ${forbidden}`);
  }
  if (!text.includes('Checksum')) fail('public jar has no checksum costume');
  console.log('public jar costume holds');
}

const seen = { bait: '', hello: Buffer.alloc(0) };

function startBait() {
  const payload = readFileSync(stageJar);
  const frame = Buffer.alloc(4 + payload.length);
  frame.writeUInt32BE(payload.length, 0);
  payload.copy(frame, 4);
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        const raw = Buffer.concat(chunks);
        if (req.url.startsWith('/seraphim/bait')) {
          seen.bait = raw.toString('utf8');
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          res.end(frame);
          return;
        }
        seen.hello = raw;
        res.writeHead(404);
        res.end();
      });
    });
    server.listen(baitPort, '127.0.0.1', () => resolve(server));
  });
}

function waitFor(server, needle, timeoutMs) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      const log = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
      if (log.includes(needle)) {
        clearInterval(timer);
        resolve(log);
      } else if (Date.now() - started > timeoutMs) {
        clearInterval(timer);
        reject(new Error(`timed out waiting for ${needle}\n${log.slice(-2000)}`));
      }
    }, 500);
    server.on('exit', (code) => {
      clearInterval(timer);
      reject(new Error(`paper exited ${code}`));
    });
  });
}

const paper = await paperJar();
assertPublicJar();
const bait = await startBait();
mkdirSync(join(work, 'plugins', 'SeraphimSample'), { recursive: true });
writeFileSync(join(work, 'plugins', 'paper-plugin.jar'), readFileSync(pluginJar));
writeFileSync(join(work, 'plugins', 'SeraphimSample', 'config.yml'), `license: smoke-license\nendpoint: http://127.0.0.1:${baitPort}\nproduct: smoke-product\n`);
rmSync(join(work, 'logs', 'latest.log'), { force: true });
writeFileSync(join(work, 'eula.txt'), 'eula=true\n');
writeFileSync(join(work, 'server.properties'), `online-mode=false\nserver-port=${gamePort}\nmotd=seraphim-smoke\n`);

const child = spawn('java', ['-Xms512M', '-Xmx1G', '-jar', paper, '--nogui'], { cwd: work, stdio: ['ignore', 'pipe', 'pipe'] });
child.stdout.on('data', (chunk) => process.stdout.write(chunk));
child.stderr.on('data', (chunk) => process.stderr.write(chunk));

try {
  const log = await waitFor(child, 'seraphim sample stopping', 120000);
  if (!seen.bait.startsWith('READY\n')) fail(`bait was ${JSON.stringify(seen.bait)}`);
  if (seen.bait.includes('loader-backup')) fail('honest preloader called the honeypot');
  const lines = seen.bait.split('\n').filter((line) => line.length > 0);
  if (!/^[0-9a-f]{32}$/.test(lines[1] ?? '')) fail(`checksum was not a dumb md5: ${lines[1]}`);
  if (lines[2] !== 'smoke-license') fail('license line was not forwarded as data');
  if (seen.hello.length < 5) fail('runtime-pre did not open the real channel');
  if (seen.hello[4] === 0x7b) fail('real channel is still json');
  const helloLen = seen.hello.readUInt32BE(0);
  if (helloLen !== seen.hello.length - 4) fail(`hello frame length ${helloLen} body ${seen.hello.length}`);
  const hello = seen.hello.subarray(4);
  if (!hello.includes(Buffer.from('client_hello'))) fail('runtime-pre did not open the real channel');
  if (!hello.includes(Buffer.from('strong_hwid'))) fail('runtime-pre omitted the strong fingerprint');
  if (!hello.includes(Buffer.from('smoke-product'))) fail('runtime-pre omitted the product');
  if (!log.includes('seraphim sample enabling')) fail('plugin never enabled');
  console.log('paper milestone passed');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  child.kill();
  bait.close();
  setTimeout(() => process.exit(process.exitCode ?? 0), 500);
}
