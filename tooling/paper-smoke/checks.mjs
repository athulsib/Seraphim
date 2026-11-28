import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createIdentity } from '../../control-plane/apps/web/src/lib/seraphim/crypto.ts';
import {
  encodeServerHello,
  encodeStageReply,
  readClientHello,
  readStageRequest,
  sessionIdOf,
  terminalFrame,
} from '../../control-plane/apps/web/src/lib/seraphim/frames.ts';
import { advance, openSession } from '../../control-plane/apps/web/src/lib/seraphim/machine.ts';
import { encodeBait, handleStage } from '../../control-plane/apps/web/src/lib/seraphim/service.ts';
import { issueToken } from '../../control-plane/apps/web/src/lib/seraphim/tokens.ts';
import { handleHello } from '../../control-plane/apps/web/src/lib/seraphim/service.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const work = join(root, 'build', 'paper-smoke');
const pluginJar = join(root, 'examples', 'paper-plugin', 'build', 'libs', 'paper-plugin.jar');
const stageJar = join(root, 'runtimes', 'pre-security', 'build', 'libs', 'pre-security-stage.jar');
const pinFile = join(root, 'runtimes', 'pre-security', 'src', 'main', 'resources', 'seraphim-identity.pin');
const preloaderPin = join(root, 'preloader', 'src', 'main', 'resources', 'seraphim-identity.pin');
const baitPort = 18081;
const gamePort = 25572;
const teamId = 'smoke-team';

function fail(message) {
  console.error(message);
  process.exit(1);
}

function assert(condition, message) {
  if (!condition) fail(message);
}

const tokenKey = createIdentity();
const catalog = [
  { kind: 'CHECK', name: 'seraphim.smoke.CheckA', plaintext: Buffer.alloc(0) },
  { kind: 'CHECK', name: 'seraphim.smoke.CheckB', plaintext: Buffer.alloc(0) },
];

function memoryDeps(items) {
  const live = new Map();
  return {
    live,
    identity: createIdentity(),
    tokenKey,
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return { licenseId: 'lic', releaseId: 'rel', windowsAllowed: false, catalog: items };
    },
    async saveLive(session) {
      live.set(session.id, session);
    },
    async loadLive(id) {
      return live.get(id) ?? null;
    },
    async audit() {},
    async record(session, type, weight) {
      session.risk += weight;
    },
    async runtimePrePlaintext() {
      return null;
    },
  };
}

const logic = memoryDeps(catalog);
const opened = openSession({
  id: 'logic-1',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: false,
  kSession: Buffer.alloc(32, 1),
  kNative: Buffer.alloc(32, 2),
  catalog,
  tokenKey: tokenKey.privateKey,
});
await logic.saveLive(opened.session);
const lied = await handleStage(logic, opened.session.id, opened.result.token, 'ArtifactDelivery', 'check-b');
assert(lied.className == null && lied.payload == null, 'a claimed later stage delivered a class');
const skipSession = openSession({
  id: 'logic-skip',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: false,
  kSession: Buffer.alloc(32, 5),
  kNative: Buffer.alloc(32, 6),
  catalog,
  tokenKey: tokenKey.privateKey,
});
const skipped = issueToken(tokenKey.privateKey, { sessionId: 'logic-skip', stage: 'ArtifactDelivery', counter: 9, hwid: 'hw' });
const denied = advance(skipSession.session, tokenKey.privateKey, tokenKey.publicKey, skipped);
assert(denied.className == null && denied.sealed == null, 'a skipped token delivered a class');

const ordered = openSession({
  id: 'logic-2',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: false,
  kSession: Buffer.alloc(32, 3),
  kNative: Buffer.alloc(32, 4),
  catalog,
  tokenKey: tokenKey.privateKey,
});
await logic.saveLive(ordered.session);
const next = await handleStage(logic, ordered.session.id, ordered.result.token, 'SecurityStreaming', 'check-b');
assert(next.className === 'seraphim.smoke.CheckB', 'evidence was treated as a request for the next class');
console.log('skip and forged evidence release nothing ahead of the cursor');

function compileChecks() {
  const src = join(root, 'build', 'paper-checks-src');
  const out = join(root, 'build', 'paper-checks');
  mkdirSync(src, { recursive: true });
  mkdirSync(out, { recursive: true });
  writeFileSync(join(src, 'CheckA.java'), 'package seraphim.smoke;\npublic class CheckA { public String run() { return "check-a"; } }\n');
  writeFileSync(join(src, 'CheckB.java'), 'package seraphim.smoke;\npublic class CheckB { public String run() { return "check-b"; } }\n');
  writeFileSync(join(src, 'CheckC.java'), 'package seraphim.smoke;\npublic class CheckC { public String run() { return "check-c"; } }\n');
  const compiled = spawn('javac', ['--release', '21', '-d', out, join(src, 'CheckA.java'), join(src, 'CheckB.java'), join(src, 'CheckC.java')], { stdio: 'inherit' });
  return new Promise((resolve, reject) => {
    compiled.on('exit', (code) => (code === 0 ? resolve(out) : reject(new Error(`javac ${code}`))));
  });
}

function gradleStage() {
  return new Promise((resolve, reject) => {
    const child = spawn('gradlew.bat', [':examples:paper-plugin:build', ':runtimes:pre-security:stageJar'], { cwd: root, shell: true, stdio: 'inherit' });
    child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`gradle ${code}`))));
  });
}

async function paperJar() {
  const present = readdirSync(work).filter((name) => name.startsWith('paper-') && name.endsWith('.jar'));
  if (present.length > 0) return join(work, present[0]);
  const builds = await fetch('https://fill.papermc.io/v3/projects/paper/versions/1.21.11/builds').then((response) => response.json());
  const build = builds.find((row) => row.channel === 'STABLE');
  const downloadInfo = build.downloads['server:default'];
  const destination = join(work, downloadInfo.name);
  if (!existsSync(destination)) {
    const response = await fetch(downloadInfo.url);
    if (!response.ok) fail(`paper download ${response.status}`);
    writeFileSync(destination, Buffer.from(await response.arrayBuffer()));
  }
  return destination;
}

const classes = await compileChecks();
catalog[0].plaintext = readFileSync(join(classes, 'seraphim', 'smoke', 'CheckA.class'));
catalog[1].plaintext = readFileSync(join(classes, 'seraphim', 'smoke', 'CheckB.class'));
const identity = createIdentity();
mkdirSync(dirname(pinFile), { recursive: true });
mkdirSync(dirname(preloaderPin), { recursive: true });
writeFileSync(pinFile, identity.publicRaw);
writeFileSync(preloaderPin, identity.publicRaw);

let server;
let child;
const seen = { bait: '', classes: [], evidence: [] };
try {
  await gradleStage();
  const stage = readFileSync(stageJar);
  const plugin = readFileSync(pluginJar);
  assert(plugin.includes(identity.publicRaw), 'public jar is missing the bait verify pin');
  assert(!plugin.toString('latin1').includes('X25519'), 'public jar contains the real channel');
  const paperDeps = memoryDeps(catalog);
  paperDeps.identity = identity;
  const frame = encodeBait(stage, identity.privateKey);
  server = await new Promise((resolve) => {
    const http = createServer((req, res) => {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        const raw = Buffer.concat(chunks);
        if (req.url.includes('/seraphim/bait')) {
          seen.bait = raw.toString('utf8');
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          res.end(frame);
          return;
        }
        void answer(req.url, raw, res);
      });
    });
    http.listen(baitPort, '127.0.0.1', () => resolve(http));
  });

  async function answer(url, raw, res) {
    const send = (body, status = 200) => {
      res.writeHead(status, { 'content-type': 'application/cbor', 'cache-control': 'no-store' });
      res.end(body);
    };
    try {
      if (url.includes('/seraphim/hello')) {
        const hello = readClientHello(raw, teamId);
        if (!hello) return send(terminalFrame(), 400);
        const result = await handleHello(paperDeps, hello.request);
        if (result.className) seen.classes.push(result.className);
        return send(encodeServerHello(result));
      }
      if (url.includes('/seraphim/stage')) {
        const sessionId = sessionIdOf(raw);
        const session = sessionId ? await paperDeps.loadLive(sessionId) : null;
        if (!session || session.teamId !== teamId) {
          console.log('stage refused', session ? 'team' : 'session');
          return send(terminalFrame());
        }
        const wire = readStageRequest(raw, session.kSession);
        if (!wire) {
          console.log('stage body rejected');
          return send(terminalFrame());
        }
        seen.evidence.push(wire.evidence);
        const result = await handleStage(paperDeps, wire.sessionId, wire.token, wire.stage, wire.evidence);
        if (typeof result.className === 'string') seen.classes.push(result.className);
        return send(encodeStageReply({
          state: String(result.state),
          directive: result.directive === 'continue' ? 'continue' : 'disable',
          token: typeof result.token === 'string' ? result.token : null,
          className: typeof result.className === 'string' ? result.className : null,
          payload: typeof result.payload === 'string' ? result.payload : null,
        }, session.kSession, wire.counter));
      }
      send(terminalFrame(), 404);
    } catch (error) {
      console.error(error);
      send(terminalFrame(), 500);
    }
  }

  const paper = await paperJar();
  mkdirSync(join(work, 'plugins', 'SeraphimSample'), { recursive: true });
  writeFileSync(join(work, 'plugins', 'paper-plugin.jar'), plugin);
  writeFileSync(
    join(work, 'plugins', 'SeraphimSample', 'config.yml'),
    `license: smoke-license\nendpoint: http://127.0.0.1:${baitPort}/api/v1/client/teams/${teamId}\nproduct: smoke-product\n`,
  );
  rmSync(join(work, 'logs', 'latest.log'), { force: true });
  writeFileSync(join(work, 'eula.txt'), 'eula=true\n');
  writeFileSync(join(work, 'server.properties'), `online-mode=false\nserver-port=${gamePort}\nmotd=seraphim-checks\n`);
  child = spawn('java', ['-Xms512M', '-Xmx1G', '-jar', paper, '--nogui'], { cwd: work, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', (chunk) => process.stdout.write(chunk));
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));
  const log = await new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      const text = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
      if (text.includes('seraphim sample stopping')) {
        clearInterval(timer);
        resolve(text);
      } else if (Date.now() - started > 120000) {
        clearInterval(timer);
        reject(new Error(`timed out\n${text.slice(-2000)}`));
      }
    }, 500);
    child.on('exit', (code) => {
      clearInterval(timer);
      reject(new Error(`paper exited ${code}`));
    });
  });
  assert(seen.bait.startsWith('READY\n'), 'bait dialogue did not arrive');
  assert(!seen.bait.includes('loader-backup'), 'honest preloader called the honeypot');
  assert(log.includes('seraphim sample enabling'), 'plugin never enabled');
  assert(seen.classes[0] === 'seraphim.smoke.CheckA', `first class was ${seen.classes[0]}`);
  assert(seen.classes[1] === 'seraphim.smoke.CheckB', `second class was ${seen.classes[1]}`);
  assert(!seen.classes.includes('seraphim.smoke.CheckC'), 'a class outside the server order was delivered');
  assert(seen.evidence[0]?.startsWith('check-a\n') && seen.evidence[1]?.startsWith('check-b\n'), `evidence was ${seen.evidence.join(',')}`);
  console.log('checks milestone passed');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  rmSync(pinFile, { force: true });
  rmSync(preloaderPin, { force: true });
  if (child) child.kill();
  if (server) server.close();
  setTimeout(() => process.exit(process.exitCode ?? 0), 500);
}
