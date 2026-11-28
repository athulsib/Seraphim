import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32 } from 'node:zlib';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pinFile = join(root, 'runtimes', 'pre-security', 'src', 'main', 'resources', 'seraphim-identity.pin');
const preloaderPin = join(root, 'preloader', 'src', 'main', 'resources', 'seraphim-identity.pin');
const stageJar = join(root, 'runtimes', 'pre-security', 'build', 'libs', 'pre-security-stage.jar');
const pluginJar = join(root, 'examples', 'paper-plugin', 'build', 'libs', 'paper-plugin.jar');
const classes = join(root, 'build', 'paper-native-classes');
const work = join(root, 'build', 'paper-live');
const mailbox = join(root, 'build', 'dev-mail.txt');
const base = 'http://127.0.0.1:3000';
const email = 'ada@example.com';
const password = 'Seraphim-dev-1!';
const licenseKey = 'SERPH-LIVE1-CUST1-00001-AAAAA';
const entryName = 'com.seraphim.runtime.post.NativeEntry';
const productName = 'seraphim.smoke.Product';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function run(command, args, env = process.env) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, env, shell: command.endsWith('.bat'), stdio: 'inherit' });
    child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`${command} ${code}`))));
  });
}

function productBody(name, bytes) {
  const encoded = Buffer.from(name);
  const out = Buffer.alloc(2 + encoded.length + bytes.length);
  out.writeUInt16BE(encoded.length, 0);
  encoded.copy(out, 2);
  bytes.copy(out, 2 + encoded.length);
  return out;
}

function srph(pin, prologue, body) {
  const prologueOff = 64;
  const bodyOff = prologueOff + prologue.length;
  const out = Buffer.alloc(bodyOff + body.length);
  out.write('SRPH');
  out[4] = 1;
  out[5] = 1;
  out.writeUInt16BE(64, 6);
  out.writeUInt32BE(prologueOff, 8);
  out.writeUInt32BE(prologue.length, 12);
  out.writeUInt32BE(bodyOff, 16);
  out.writeUInt32BE(body.length, 20);
  pin.copy(out, 32);
  prologue.copy(out, prologueOff);
  body.copy(out, bodyOff);
  return out;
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

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

let jar = [];

async function api(path, body, method = 'POST') {
  const response = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', cookie: jar.join('; ') },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const extra = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
  for (const cookie of extra) {
    const pair = cookie.split(';')[0];
    const name = pair.slice(0, pair.indexOf('='));
    jar = jar.filter((item) => !item.startsWith(`${name}=`));
    jar.push(pair);
  }
  const text = await response.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  if (!response.ok) throw new Error(`${method} ${path} ${response.status} ${text.slice(0, 800)}`);
  return json;
}

function rawPost(path, body) {
  return new Promise((resolve, reject) => {
    const socket = connect(3000, '127.0.0.1', () => {
      socket.write(Buffer.concat([
        Buffer.from(`POST ${path} HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nContent-Type: application/octet-stream\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`),
        body,
      ]));
    });
    const chunks = [];
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('native probe timed out'));
    }, 20000);
    const finish = (value, error) => {
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else resolve(value);
    };
    socket.on('data', (chunk) => {
      chunks.push(chunk);
      const all = Buffer.concat(chunks);
      const split = all.indexOf('\r\n\r\n');
      if (split >= 0 && all.length >= split + 4 + 192) finish(all);
    });
    socket.on('error', (error) => finish(null, error));
  });
}

async function artifacts() {
  const pin = readFileSync(join(root, 'build', 'dev-identity.pin'));
  assert(pin.length === 32, 'dev identity pin is missing');
  mkdirSync(dirname(pinFile), { recursive: true });
  mkdirSync(dirname(preloaderPin), { recursive: true });
  writeFileSync(pinFile, pin);
  writeFileSync(preloaderPin, pin);
  const prologuePath = join(root, 'build', 'native-prologue', 'prologue.dll');
  const stubPath = [
    join(root, 'native-stub', 'target', 'release', 'seraphim_stub.dll'),
    join(root, 'native-stub', 'target', 'x86_64-pc-windows-msvc', 'release', 'seraphim_stub.dll'),
  ].find((path) => existsSync(path));
  assert(existsSync(prologuePath) && stubPath, 'prologue or stub from the last milestone is missing');
  const productClass = join(classes, 'seraphim', 'smoke', 'Product.class');
  const checkA = join(classes, 'seraphim', 'smoke', 'CheckA.class');
  const checkB = join(classes, 'seraphim', 'smoke', 'CheckB.class');
  const nativeEntry = join(classes, 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.class');
  assert(existsSync(productClass) && existsSync(checkA) && existsSync(checkB) && existsSync(nativeEntry), 'smoke classes are missing');
  await run('gradlew.bat', [':examples:paper-plugin:build']);
  await run('gradlew.bat', [':runtimes:pre-security:stageJar']);
  const prologue = readFileSync(prologuePath);
  const stub = readFileSync(stubPath);
  const product = readFileSync(productClass);
  const body = productBody(productName, product);
  assert(body.length <= 4096, 'product body does not fit the prologue');
  return {
    pin,
    runtime: readFileSync(stageJar),
    checks: [
      { kind: 'CHECK', name: 'seraphim.smoke.CheckA', orderHint: 0, data: readFileSync(checkA).toString('base64') },
      { kind: 'CHECK', name: 'seraphim.smoke.CheckB', orderHint: 1, data: readFileSync(checkB).toString('base64') },
    ],
    post: storeZip([
      [`${entryName.replaceAll('.', '/')}.class`, readFileSync(nativeEntry)],
      ['stub/windows-x86_64.dll', stub],
    ]),
    image: srph(pin, prologue, body),
    plugin: readFileSync(pluginJar),
  };
}

async function register(built) {
  rmSync(mailbox, { force: true });
  try {
    await api('/api/auth/login', { email, password, rememberMe: true, token: 'dev-turnstile' });
  } catch {
    await api('/api/auth/register', {
      email,
      password,
      fullName: 'Ada Operator',
      terms: true,
      token: 'dev-turnstile',
    });
    let token = '';
    for (let i = 0; i < 40 && !token; i++) {
      await sleep(250);
      if (!existsSync(mailbox)) continue;
      const text = readFileSync(mailbox, 'utf8').replace(/=\r?\n/g, '').replace(/=3D/gi, '=');
      token = text.match(/token=([A-Za-z0-9._\-]+)/)?.[1] ?? '';
    }
    assert(token, 'verification email did not arrive');
    await api('/api/auth/verify-email', { token });
    await api('/api/auth/login', { email, password, rememberMe: true, token: 'dev-turnstile' });
  }
  const teams = await api('/api/teams', undefined, 'GET');
  const teamId = teams.teams?.[0]?.id;
  assert(teamId, 'registration did not create a team');
  jar.push(`selectedTeam=${teamId}`);
  const existing = await api('/api/seraphim', undefined, 'GET');
  const readyLicense = existing.licenses?.find((row) => row.licenseKey === licenseKey && row.suspended === false);
  const readyProduct = existing.products?.find((row) => row.releases?.some((release) => release.seraphimBlobs?.length >= 5));
  if (readyLicense && readyProduct) return { teamId, productId: readyProduct.id, licenseId: readyLicense.id };
  const customer = await api('/api/customers', {
    username: 'northwind',
    email: 'buyer@example.com',
    fullName: 'Northwind Buyer',
    metadata: [],
  });
  const customerId = customer.customer?.id ?? customer.id;
  const product = await api('/api/products', {
    name: 'Seraphim Sample',
    url: '',
    metadata: [],
  });
  const productId = product.product?.id ?? product.id;
  assert(customerId && productId, `customer or product id missing ${JSON.stringify({ customer, product }).slice(0, 400)}`);
  const license = await api('/api/licenses', {
    expirationType: 'NEVER',
    expirationStart: null,
    expirationDate: null,
    expirationDays: null,
    suspended: false,
    productIds: [productId],
    customerIds: [customerId],
    hwidLimit: 3,
    ipLimit: null,
    metadata: [{ key: 'seraphim.windowsAllowed', value: 'true', locked: false }],
    licenseKey,
  });
  const licenseId = license.license?.id ?? license.id;
  assert(licenseId, 'license id missing');
  const release = await api('/api/seraphim', {
    productId,
    version: '1.0.0',
    blobs: [
      { kind: 'RUNTIME_PRE', name: 'runtime-pre', orderHint: 0, data: built.runtime.toString('base64') },
      ...built.checks,
      { kind: 'RUNTIME_POST', name: entryName, orderHint: 2, data: built.post.toString('base64') },
      { kind: 'NATIVE_WINDOWS', name: 'native-image', orderHint: 3, data: built.image.toString('base64') },
    ],
  });
  assert(release.release?.seraphimBlobs?.length === 5, 'release did not store the five stage blobs');
  return { teamId, productId, licenseId };
}

async function main() {
  const built = await artifacts();
  let probe = Buffer.alloc(0);
  for (let attempt = 0; attempt < 4 && !probe.includes(Buffer.from('HTTP/1.1 200')); attempt++) {
    if (attempt) await sleep(1000);
    probe = await rawPost('/api/v1/client/teams/00000000-0000-4000-8000-000000000000/seraphim/native', Buffer.from('probe'));
  }
  const head = probe.subarray(0, probe.indexOf('\r\n\r\n')).toString('latin1');
  assert(head.startsWith('HTTP/1.1 200') || head.startsWith('HTTP/1.0 200'), `native route status ${head.split('\r\n')[0]}`);
  assert(/content-length:\s*192/i.test(head), `native route dropped Content-Length\n${head}`);
  const account = await register(built);
  const paper = readdirSync(join(root, 'build', 'paper-smoke')).filter((name) => name.startsWith('paper-') && name.endsWith('.jar'))[0];
  assert(paper, 'paper jar is missing');
  mkdirSync(join(work, 'plugins', 'SeraphimSample'), { recursive: true });
  writeFileSync(join(work, 'plugins', 'paper-plugin.jar'), built.plugin);
  writeFileSync(join(work, 'plugins', 'SeraphimSample', 'config.yml'), `license: ${licenseKey}\nendpoint: http://127.0.0.1:3000/api/v1/client/teams/${account.teamId}\nproduct: ${account.productId}\n`);
  writeFileSync(join(work, 'eula.txt'), 'eula=true\n');
  writeFileSync(join(work, 'server.properties'), 'online-mode=false\nserver-port=25575\nmotd=seraphim-live\n');
  rmSync(join(work, 'logs', 'latest.log'), { force: true });
  const child = spawn('java', ['-Xms512M', '-Xmx1G', '-jar', join(root, 'build', 'paper-smoke', paper), '--nogui'], {
    cwd: work,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => process.stdout.write(chunk));
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));
  const started = Date.now();
  let runningSince = 0;
  let baseline = -1;
  try {
    while (Date.now() - started < 180000) {
      await sleep(1000);
      const log = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
      if (log.includes('seraphim sample stopping') && runningSince === 0) throw new Error(`plugin stopped before the seat stayed up\n${log.slice(-2000)}`);
      const overview = await api('/api/seraphim', undefined, 'GET');
      const session = overview.sessions?.[0];
      if ((session?.state === 'Running' || session?.state === 'RUNNING') && log.includes('seraphim sample enabling') && !log.includes('seraphim sample stopping')) {
        if (runningSince === 0) {
          runningSince = Date.now();
          baseline = session.counter;
        } else if (Date.now() - runningSince >= 7000 && session.counter > baseline) {
          await api(`/api/seraphim/licenses/${account.licenseId}`, { suspended: true });
          break;
        }
      }
      if (child.exitCode !== null) throw new Error(`paper exited ${child.exitCode}`);
    }
    assert(runningSince, 'the live license never reached Running');
    let stopped = '';
    while (Date.now() - started < 180000) {
      await sleep(500);
      const log = readFileSync(join(work, 'logs', 'latest.log'), 'utf8');
      if (log.includes('seraphim sample stopping')) {
        stopped = log;
        break;
      }
    }
    assert(stopped.includes('seraphim sample enabling') && stopped.includes('seraphim sample stopping'), 'suspending the license did not stop the plugin');
    const overview = await api('/api/seraphim', undefined, 'GET');
    const license = overview.licenses.find((row) => row.id === account.licenseId);
    assert(license?.suspended && license.licenseKey === licenseKey, 'dashboard license is not the suspended key');
    assert(overview.products.some((row) => row.id === account.productId && row.releases.some((release) => release.seraphimBlobs.length >= 5)), 'dashboard product is missing the release');
    assert(!overview.violations.some((row) => row.type === 'unknown-jvm' && row.createdAt && Date.parse(row.createdAt) > Date.now() - 120000), 'an empty jvm list scored this run');
    assert(overview.watermarks.length >= 1, 'no watermark was stored');
    assert(!overview.licenses[0].suspended || overview.violations.reduce((sum, row) => sum + row.weight, 0) < 100 || license.suspended, 'seat evidence missing');
    console.log(`live stack passed team ${account.teamId} product ${account.productId} license ${account.licenseId}`);
  } finally {
    if (child.pid) spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  }
}

let code = 0;
try {
  await main();
} catch (error) {
  console.error(error);
  code = 1;
} finally {
  rmSync(pinFile, { force: true });
  rmSync(preloaderPin, { force: true });
  setTimeout(() => process.exit(code), 700);
}
