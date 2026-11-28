import { execFileSync, spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32, inflateRawSync } from 'node:zlib';
import { createIdentity } from '../../control-plane/apps/web/src/lib/seraphim/crypto.ts';
import {
  counterFromToken,
  encodeServerHello,
  encodeStageReply,
  readClientHello,
  readHeartbeat,
  readStageRequest,
  sessionIdOf,
  terminalFrame,
} from '../../control-plane/apps/web/src/lib/seraphim/frames.ts';
import {
  encodeBait,
  handleHello,
  handleNativeHello,
  handleSeraphimHeartbeat,
  handleStage,
  readNativeHello,
  runtimeMaterial,
  sessionIdFromToken,
} from '../../control-plane/apps/web/src/lib/seraphim/service.ts';
import { watermark } from '../../control-plane/apps/web/src/lib/seraphim/watermark.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const work = join(root, 'build', 'paper-smoke');
const javac = 'C:\\Program Files\\Amazon Corretto\\jdk21.0.12_8\\bin\\javac.exe';
const jarExe = 'C:\\Program Files\\Amazon Corretto\\jdk21.0.12_8\\bin\\jar.exe';
const pinFile = join(root, 'runtimes', 'pre-security', 'src', 'main', 'resources', 'seraphim-identity.pin');
const preloaderPin = join(root, 'preloader', 'src', 'main', 'resources', 'seraphim-identity.pin');
const pluginJar = join(root, 'examples', 'paper-plugin', 'build', 'libs', 'paper-plugin.jar');
const stageJar = join(root, 'runtimes', 'pre-security', 'build', 'libs', 'pre-security-stage.jar');
const classes = join(root, 'build', 'shriya-classes');
const baitPort = 18084;
const gamePort = 25575;
const teamId = 'smoke-team';
const licenseId = 'customer-1';
const entryName = 'com.seraphim.runtime.post.NativeEntry';
const paperLibs = join(work, 'libraries');

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function run(command, args, env = process.env) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, env, shell: command.endsWith('.bat'), stdio: 'inherit' });
    child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`${command} ${code}`))));
  });
}

function walk(dir, visit) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) walk(path, visit);
    else visit(path, entry.name);
  }
}

function jarsUnder(dir) {
  const found = [];
  if (!existsSync(dir)) return found;
  walk(dir, (path) => {
    if (path.endsWith('.jar')) found.push(path);
  });
  return found;
}

function storeZip(files) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const [name, data] of files) {
    const named = Buffer.from(name);
    const sum = crc32(data) >>> 0;
    const local = Buffer.alloc(30 + named.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(sum, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(named.length, 26);
    named.copy(local, 30);
    const dir = Buffer.alloc(46 + named.length);
    dir.writeUInt32LE(0x02014b50, 0);
    dir.writeUInt16LE(20, 4);
    dir.writeUInt16LE(20, 6);
    dir.writeUInt32LE(sum, 16);
    dir.writeUInt32LE(data.length, 20);
    dir.writeUInt32LE(data.length, 24);
    dir.writeUInt16LE(named.length, 28);
    dir.writeUInt32LE(offset, 42);
    named.copy(dir, 46);
    parts.push(local, data);
    central.push(dir);
    offset += local.length + data.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, directory, end]);
}

function readZip(jar) {
  const files = [];
  let off = 0;
  while (off + 30 <= jar.length && jar.readUInt32LE(off) === 0x04034b50) {
    const flags = jar.readUInt16LE(off + 6);
    const method = jar.readUInt16LE(off + 8);
    const compressed = jar.readUInt32LE(off + 18);
    const nameLen = jar.readUInt16LE(off + 26);
    const extra = jar.readUInt16LE(off + 28);
    const name = jar.toString('utf8', off + 30, off + 30 + nameLen);
    if ((flags & 8) !== 0) throw new Error(`zip data descriptor ${name}`);
    const start = off + 30 + nameLen + extra;
    const data = jar.subarray(start, start + compressed);
    files.push([name, method === 8 ? inflateRawSync(data) : Buffer.from(data)]);
    off = start + compressed;
  }
  return files;
}

function classFiles(dir, prefix = '') {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...classFiles(path, rel));
    else if (entry.name.endsWith('.class')) out.push([rel, readFileSync(path)]);
  }
  return out;
}

function srph(pin, prologue, body) {
  const headerLen = 64;
  const prologueOff = 64;
  const bodyOff = prologueOff + prologue.length;
  const out = Buffer.alloc(bodyOff + body.length);
  out.write('SRPH');
  out[4] = 1;
  out[5] = 1;
  out.writeUInt16BE(headerLen, 6);
  out.writeUInt32BE(prologueOff, 8);
  out.writeUInt32BE(prologue.length, 12);
  out.writeUInt32BE(bodyOff, 16);
  out.writeUInt32BE(body.length, 20);
  pin.copy(out, 32);
  prologue.copy(out, prologueOff);
  body.copy(out, bodyOff);
  return out;
}

function memoryDeps(items, identity) {
  const live = new Map();
  return {
    live,
    identity,
    tokenKey,
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return { licenseId, releaseId: 'rel', windowsAllowed: true, catalog: items };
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
      signals.push(`${type}:${weight}`);
      console.log('score', type, weight, 'risk', session.risk);
    },
    async runtimePrePlaintext() {
      return readFileSync(stageJar);
    },
  };
}

const signals = [];
const tokenKey = createIdentity();
const identity = createIdentity();
const seen = { bait: '', classes: [], evidence: [], events: [], risk: 0 };
let server;
let child;
let hold = false;

try {
  assert(identity.publicRaw.length === 32, 'identity pin is not 32 bytes');
  assert(existsSync(join(root, 'build', 'native-prologue', 'prologue.dll')), 'prologue dll is missing');
  const stubPath = [
    join(root, 'native-stub', 'target', 'x86_64-pc-windows-msvc', 'release', 'seraphim_stub.dll'),
    join(root, 'native-stub', 'target', 'release', 'seraphim_stub.dll'),
  ].find((path) => existsSync(path));
  assert(stubPath, 'stub dll is missing');
  const stub = readFileSync(stubPath);
  const prologue = readFileSync(join(root, 'build', 'native-prologue', 'prologue.dll'));
  assert(stub.includes(Buffer.from('Java_com_seraphim_runtime_post_NativeEntry_enter')), 'stub does not export the jni entry');
  mkdirSync(dirname(pinFile), { recursive: true });
  mkdirSync(dirname(preloaderPin), { recursive: true });
  writeFileSync(pinFile, identity.publicRaw);
  writeFileSync(preloaderPin, identity.publicRaw);
  console.log('building stub and stage jars');
  await run('gradlew.bat', [':preloader:jar', ':runtimes:pre-security:stageJar', ':examples:paper-plugin:jar']);
  const plugin = readFileSync(pluginJar);
  const packed = readZip(plugin);
  assert(packed.some(([name, bytes]) => name === 'seraphim-identity.pin' && bytes.equals(identity.publicRaw)), 'public jar is missing the bait verify pin');
  const rewritten = packed.map(([name, bytes]) => {
    if (name !== 'plugin.yml') return [name, bytes];
    const text = bytes.toString('utf8');
    if (text.includes('ShriyaLibs')) return [name, bytes];
    const nl = text.includes('\r\n') ? '\r\n' : '\n';
    return [name, Buffer.from(text.replace(/\s*$/, '') + `${nl}depend:${nl}  - ShriyaLibs${nl}`)];
  });
  assert(rewritten.some(([name, bytes]) => name === 'plugin.yml' && bytes.includes('ShriyaLibs')), 'deployed stub does not depend on ShriyaLibs');

  console.log('compiling shriya entry');
  execFileSync(javac, ['--release', '21', '-encoding', 'UTF-8', '-d', classes, join(root, 'build', 'shriya-entry-src', 'SeraphimEntry.java')], { stdio: 'inherit' });
  const productFiles = classFiles(classes);
  productFiles.push(['config.yml', readFileSync('C:\\Users\\Shifuu\\Documents\\Code\\ShriyaAC\\src\\main\\resources\\config.yml')]);
  productFiles.push(['META-INF/MANIFEST.MF', Buffer.from('Manifest-Version: 1.0\nSeraphim-Entry: com.athulsib.anticheat.SeraphimEntry\n')]);
  const classCount = productFiles.filter(([name]) => name.endsWith('.class')).length;
  assert(classCount > 50, `shriya jar only has ${classCount} classes`);
  const product = storeZip(productFiles);
  assert(product.length > 100_000 && product.length <= 16 * 1024 * 1024, `shriya jar is ${product.length} bytes`);
  console.log(`shriya product ${classCount} classes ${product.length} bytes`);
  for (const [name, data] of productFiles) {
    if (!name.endsWith('.class')) continue;
    try {
      watermark(data, licenseId, 'full');
    } catch (error) {
      throw new Error(`watermark ${name}: ${error.message}`);
    }
  }
  const marked = watermark(product, licenseId, 'full');
  assert(marked.length <= 16 * 1024 * 1024 && marked.subarray(0, 4).toString('latin1') === 'PK\u0003\u0004', 'watermarked jar is not a bounded zip');
  const markedPath = join(root, 'build', 'shriya-marked.jar');
  writeFileSync(markedPath, marked);
  const verifyOut = join(root, 'build', 'shriya-verify');
  mkdirSync(verifyOut, { recursive: true });
  const verifyCp = [
    join(paperLibs, 'io', 'papermc', 'paper', 'paper-api', '1.21.11-R0.1-SNAPSHOT', 'paper-api-1.21.11-R0.1-SNAPSHOT.jar'),
    ...jarsUnder(join(paperLibs, 'net', 'kyori')),
    join(paperLibs, 'net', 'md-5', 'bungeecord-chat', '1.21-R0.2-deprecated+build.21', 'bungeecord-chat-1.21-R0.2-deprecated+build.21.jar'),
    join(paperLibs, 'com', 'google', 'guava', 'guava', '33.5.0-jre', 'guava-33.5.0-jre.jar'),
    join(paperLibs, 'com', 'google', 'guava', 'failureaccess', '1.0.3', 'failureaccess-1.0.3.jar'),
    join(paperLibs, 'com', 'google', 'j2objc', 'j2objc-annotations', '3.1', 'j2objc-annotations-3.1.jar'),
    join(paperLibs, 'org', 'jspecify', 'jspecify', '1.0.0', 'jspecify-1.0.0.jar'),
    join(root, 'build', 'shriya-deps', 'commons-math3.jar'),
    join(root, 'build', 'shriya-deps', 'packetevents-api-2.14.0.jar'),
    join(root, 'build', 'shriya-deps', 'packetevents-spigot-2.14.0.jar'),
    verifyOut,
  ];
  console.log('linking watermarked shriya jar');
  execFileSync(javac, ['--release', '21', '-d', verifyOut, join(root, 'build', 'shriya-verify-src', 'VerifyShriya.java')], { stdio: 'inherit' });
  execFileSync(javac, ['--release', '21', '-d', verifyOut, join(root, 'runtimes', 'post-security', 'src', 'main', 'java', 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.java')], { stdio: 'inherit' });
  execFileSync('java', ['-cp', verifyCp.join(';'), 'VerifyShriya', markedPath], { stdio: 'inherit' });

  console.log('packing dependency plugin');
  const explode = join(root, 'build', 'shriya-libs-explode');
  rmSync(explode, { recursive: true, force: true });
  mkdirSync(explode, { recursive: true });
  for (const jar of [
    join(paperLibs, 'com', 'google', 'guava', 'guava', '33.5.0-jre', 'guava-33.5.0-jre.jar'),
    join(paperLibs, 'com', 'google', 'guava', 'failureaccess', '1.0.3', 'failureaccess-1.0.3.jar'),
    join(paperLibs, 'com', 'google', 'j2objc', 'j2objc-annotations', '3.1', 'j2objc-annotations-3.1.jar'),
    join(paperLibs, 'org', 'jspecify', 'jspecify', '1.0.0', 'jspecify-1.0.0.jar'),
    join(root, 'build', 'shriya-deps', 'commons-math3.jar'),
    join(root, 'build', 'shriya-deps', 'packetevents-api-2.14.0.jar'),
    join(root, 'build', 'shriya-deps', 'packetevents-spigot-2.14.0.jar'),
  ]) {
    execFileSync(jarExe, ['xf', jar], { cwd: explode, stdio: 'inherit' });
  }
  walk(explode, (path, name) => {
    if (name === 'module-info.class' || name === 'plugin.yml' || /\.(SF|RSA|DSA)$/i.test(name)) unlinkSync(path);
  });
  execFileSync(javac, ['--release', '21', '-cp', verifyCp.join(';'), '-d', explode, join(root, 'build', 'shriya-libs-src', 'LibsPlugin.java')], { stdio: 'inherit' });
  writeFileSync(join(explode, 'plugin.yml'), 'name: ShriyaLibs\nmain: com.athulsib.anticheat.libs.LibsPlugin\nversion: 1.0.0\napi-version: "1.21"\n');
  const libsJar = join(root, 'build', 'shriya-libs.jar');
  execFileSync(jarExe, ['cf', libsJar, '-C', explode, '.'], { stdio: 'inherit' });

  const nativeSrc = join(root, 'build', 'paper-native-src');
  const nativeClasses = join(root, 'build', 'paper-native-classes');
  mkdirSync(nativeSrc, { recursive: true });
  mkdirSync(nativeClasses, { recursive: true });
  writeFileSync(join(nativeSrc, 'CheckA.java'), 'package seraphim.smoke;\npublic class CheckA { public String run() { return "check-a"; } }\n');
  writeFileSync(join(nativeSrc, 'CheckB.java'), 'package seraphim.smoke;\npublic class CheckB { public String run() { return "check-b"; } }\n');
  execFileSync(javac, ['--release', '21', '-d', nativeClasses, join(nativeSrc, 'CheckA.java'), join(nativeSrc, 'CheckB.java'), join(root, 'runtimes', 'post-security', 'src', 'main', 'java', 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.java')], { stdio: 'inherit' });
  const frame = srph(identity.publicRaw, prologue, product);
  console.log(`srph frame ${frame.length} bytes`);
  const catalog = [
    { kind: 'CHECK', name: 'seraphim.smoke.CheckA', plaintext: readFileSync(join(nativeClasses, 'seraphim', 'smoke', 'CheckA.class')) },
    { kind: 'CHECK', name: 'seraphim.smoke.CheckB', plaintext: readFileSync(join(nativeClasses, 'seraphim', 'smoke', 'CheckB.class')) },
    { kind: 'RUNTIME_POST', name: entryName, plaintext: storeZip([[`${entryName.replaceAll('.', '/')}.class`, readFileSync(join(nativeClasses, 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.class'))], ['stub/windows-x86_64.dll', stub]]) },
    { kind: 'NATIVE_WINDOWS', name: 'native-image', plaintext: frame },
  ];
  const stageBytes = readFileSync(stageJar);
  assert(runtimeMaterial(stageBytes)?.length > 0, 'runtime image material is empty');
  const paperDeps = memoryDeps(catalog, identity);
  const bait = encodeBait(stageBytes, identity.privateKey);
  server = await new Promise((resolve) => {
    const http = createServer((req, res) => {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        const raw = Buffer.concat(chunks);
        const path = (req.url ?? '').split('?')[0];
        if (!path.includes('/seraphim/bait')) console.log('paper', path, raw.length);
        if (path.includes('/seraphim/bait')) {
          seen.bait = raw.toString('utf8');
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' });
          res.end(Buffer.from(bait));
          return;
        }
        if (path.includes('/seraphim/native')) {
          void nativeAnswer(raw, res);
          return;
        }
        void answer(path, raw, res);
      });
    });
    http.listen(baitPort, '127.0.0.1', () => resolve(http));
  });

  async function nativeAnswer(raw, res) {
    const zeros = Buffer.alloc(192);
    const finish = (body) => {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': '192', Connection: 'close', 'Cache-Control': 'no-store' });
      res.end(body);
    };
    try {
      const hello = readNativeHello(raw);
      const id = hello ? sessionIdFromToken(hello.token) : null;
      const session = id ? await paperDeps.loadLive(id) : null;
      const reply = session ? handleNativeHello(session, identity, tokenKey, raw) : null;
      if (reply) seen.events.push('native');
      else console.log('native hello rejected', raw.length, session ? `${session.state}:${session.counter}` : 'no-session');
      finish(reply ?? zeros);
    } catch (error) {
      console.error(error);
      finish(zeros);
    }
  }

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
        console.log('hello', result.state, result.directive, result.className ?? '');
        if (result.className) seen.classes.push(result.className);
        return send(encodeServerHello(result));
      }
      if (url.includes('/seraphim/stage')) {
        const sessionId = sessionIdOf(raw);
        const session = sessionId ? await paperDeps.loadLive(sessionId) : null;
        if (!session || session.teamId !== teamId) return send(terminalFrame());
        const wire = readStageRequest(raw, session.kSession);
        if (!wire) return send(terminalFrame());
        seen.evidence.push(wire.evidence);
        const result = await handleStage(paperDeps, wire.sessionId, wire.token, wire.stage, wire.evidence);
        console.log('stage', result.state, result.directive, result.className ?? '');
        if (typeof result.className === 'string') seen.classes.push(result.className);
        return send(encodeStageReply({
          state: String(result.state),
          directive: result.directive === 'continue' ? 'continue' : 'disable',
          token: typeof result.token === 'string' ? result.token : null,
          className: typeof result.className === 'string' ? result.className : null,
          payload: typeof result.payload === 'string' ? result.payload : null,
        }, session.kSession, wire.counter));
      }
      if (url.includes('/seraphim/heartbeat')) {
        const sessionId = sessionIdOf(raw);
        const session = sessionId ? await paperDeps.loadLive(sessionId) : null;
        if (!session || session.teamId !== teamId) return send(terminalFrame());
        const beat = readHeartbeat(raw, session.kSession);
        if (!beat || beat.sessionId !== session.id) return send(terminalFrame());
        const requestCounter = counterFromToken(beat.token);
        const result = await handleSeraphimHeartbeat(paperDeps, beat.sessionId, beat.token, true, beat.attest);
        for (const row of paperDeps.live.values()) seen.risk = Math.max(seen.risk, row.risk || 0);
        const live = result.directive === 'continue' && result.state === 'Running';
        seen.events.push(live ? 'heartbeat' : 'heartbeat-stop');
        console.log('heartbeat', result.state, result.directive, 'risk', seen.risk);
        return send(encodeStageReply({
          state: String(result.state),
          directive: result.directive === 'continue' ? 'continue' : 'disable',
          token: typeof result.token === 'string' ? result.token : null,
          className: null,
          payload: null,
        }, session.kSession, requestCounter ?? -1));
      }
      send(terminalFrame(), 404);
    } catch (error) {
      console.error(error);
      send(terminalFrame(), 500);
    }
  }

  const paper = join(work, 'paper-1.21.11-132.jar');
  assert(existsSync(paper), 'paper jar is missing');
  mkdirSync(join(work, 'plugins', 'SeraphimSample'), { recursive: true });
  writeFileSync(join(work, 'plugins', 'paper-plugin.jar'), storeZip(rewritten));
  writeFileSync(join(work, 'plugins', 'shriya-libs.jar'), readFileSync(libsJar));
  writeFileSync(join(work, 'plugins', 'SeraphimSample', 'config.yml'), `license: smoke-license\nendpoint: http://127.0.0.1:${baitPort}/api/v1/client/teams/${teamId}\nproduct: shriya\n`);
  rmSync(join(work, 'logs', 'latest.log'), { force: true });
  writeFileSync(join(work, 'eula.txt'), 'eula=true\n');
  writeFileSync(join(work, 'server.properties'), `online-mode=false\nserver-port=${gamePort}\nmotd=seraphim-shriya\n`);
  console.log(`starting paper on ${gamePort}`);
  child = spawn('java', ['-Xms512M', '-Xmx1G', '-jar', paper, '--nogui'], { cwd: work, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', (chunk) => process.stdout.write(chunk));
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));
  await new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      const text = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
      const beats = seen.events.filter((event) => event === 'heartbeat').length;
      const failed = text.includes('shriya protected jar failed') || text.includes('seraphim sample stopping') || text.includes('seraphim-stop');
      if (failed) {
        clearInterval(timer);
        reject(new Error(`session stopped\nrisk ${seen.risk}\nsignals ${signals.join(',')}\nclasses ${seen.classes.join('|')}\nevents ${seen.events.join(',')}\n${text.slice(-2500)}`));
      } else if (beats >= 3 && seen.risk === 0 && text.includes('shriya protected jar live') && text.includes('seraphim sample enabling')) {
        clearInterval(timer);
        resolve(text);
      } else if (Date.now() - started > 180000) {
        clearInterval(timer);
        reject(new Error(`timed out\nrisk ${seen.risk}\nevents ${seen.events.join(',')}\n${text.slice(-2500)}`));
      }
    }, 300);
    child.on('exit', (code) => {
      clearInterval(timer);
      reject(new Error(`paper exited ${code}`));
    });
  });
  assert(seen.bait.startsWith('READY\n'), 'bait dialogue did not arrive');
  assert(!signals.some((row) => row.startsWith('unknown-jvm:')), 'an empty jvm list scored the seat');
  assert(seen.risk === 0, `license risk is ${seen.risk}`);
  hold = true;
  console.log(`shriya session running license valid risk ${seen.risk} heartbeats ${seen.events.filter((event) => event === 'heartbeat').length} port ${gamePort}`);
  setInterval(() => {
    const text = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
    const beats = seen.events.filter((event) => event === 'heartbeat').length;
    const stopped = text.includes('seraphim sample stopping') || text.includes('seraphim-stop');
    console.log(`shriya hold beats=${beats} risk=${seen.risk} valid=true stopped=${stopped} signals=${signals.join(',') || 'none'}`);
    if (stopped || seen.risk !== 0 || seen.events.includes('heartbeat-stop')) {
      console.error('shriya session left the valid seat');
    }
  }, 10000);
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  rmSync(pinFile, { force: true });
  rmSync(preloaderPin, { force: true });
  if (!hold) {
    if (child?.pid) spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    if (server) server.close();
    setTimeout(() => process.exit(process.exitCode ?? 0), 700);
  }
}
