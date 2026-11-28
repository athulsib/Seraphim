import { createRequire } from 'node:module';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32, inflateRawSync } from 'node:zlib';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const envFile = join(root, 'build', 'operator', 'local.env');
const base = 'http://127.0.0.1:3000';
const javac = 'C:\\Program Files\\Amazon Corretto\\jdk21.0.12_8\\bin\\javac.exe';
const gamePort = 25576;
const teamId = '9a2cb3e2-758f-4d79-a8cb-60526ad46516';
const productId = '43a92da5-97c7-41c6-a83a-14b2f9a22c70';
const customerEmail = 'player@example.com';
const retiredLicenseKey = 'SHR1A-LOCAL-00001-00001-AAAAA';
const licenseShape = /^[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}$/;

function localLicenseKey(n) {
  const part = String(n).padStart(5, '0');
  return `SHR1A-LOCAL-${part}-${part}-AAAAA`;
}

function loadEnv(path) {
  const env = {};
  for (const line of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (match) env[match[1]] = match[2];
  }
  return env;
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

function cookieHeader(jar) {
  return Object.entries(jar).map(([key, value]) => `${key}=${value}`).join('; ');
}

function takeCookies(res, jar) {
  const rows = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  for (const row of rows) {
    const pair = row.split(';')[0];
    const index = pair.indexOf('=');
    jar[pair.slice(0, index)] = pair.slice(index + 1);
  }
}

async function api(path, jar, body) {
  const res = await fetch(base + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: {
      cookie: cookieHeader(jar),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  takeCookies(res, jar);
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text.slice(0, 300) };
  }
  if (!res.ok) throw new Error(`${path} ${res.status} ${JSON.stringify(json)}`);
  return json;
}

const local = loadEnv(envFile);
for (const [key, value] of Object.entries(local)) process.env[key] = value;
const require = createRequire(join(root, 'control-plane', 'apps', 'web', 'package.json'));
const { hashPassword, prisma, generateKeyPair } = require('@lukittu/shared');

const email = local.OPERATOR_EMAIL;
const password = local.OPERATOR_PASSWORD;
const existing = await prisma.user.findUnique({ where: { email } });
if (!existing) {
  const user = await prisma.user.create({
    data: { email, passwordHash: hashPassword(password), fullName: 'Local Operator', emailVerified: true },
  });
  const keys = generateKeyPair();
  await prisma.team.create({
    data: {
      name: 'Shriya',
      ownerId: user.id,
      users: { connect: { id: user.id } },
      keyPair: { create: { privateKey: keys.privateKey, publicKey: keys.publicKey } },
      settings: { create: { strictCustomers: false, strictProducts: false } },
      limits: { create: {} },
    },
  });
  console.log('created operator and team');
} else if (!existing.emailVerified) {
  await prisma.user.update({ where: { id: existing.id }, data: { emailVerified: true } });
}
await prisma.$disconnect();

const jar = {};
const login = await api('/api/auth/login', jar, { email, password, rememberMe: true, token: 'local-turnstile' });
if (!login.success) throw new Error('login did not open a session');
const teams = await api('/api/teams', jar);
const team = teams.teams.find((row) => row.id === teamId);
if (!team) throw new Error('expected team missing');
jar.selectedTeam = team.id;
console.log('signed in', email, 'team', team.id);

const listedProducts = await api('/api/products?pageSize=25', jar);
const foundProduct = listedProducts.products.find((row) => row.id === productId);
if (!foundProduct) throw new Error('expected product missing');
const product = { product: foundProduct };
const listedCustomers = await api('/api/customers?pageSize=25', jar);
const foundCustomer = listedCustomers.customers.find((row) => row.email === customerEmail);
if (!foundCustomer) throw new Error('expected customer missing');
const customer = { customer: foundCustomer };
let license;
let licenseKey;
for (let n = 2; n <= 99999; n++) {
  const candidate = localLicenseKey(n);
  if (!licenseShape.test(candidate) || candidate === retiredLicenseKey) throw new Error(`bad license key ${candidate}`);
  const listed = await api(`/api/licenses?pageSize=25&licenseKey=${encodeURIComponent(candidate)}`, jar);
  const found = listed.licenses.find((row) => row.licenseKey === candidate);
  if (found) {
    if (found.suspended) continue;
    license = { license: found };
    licenseKey = candidate;
    break;
  }
  try {
    license = await api('/api/licenses', jar, {
      expirationType: 'NEVER',
      expirationStart: null,
      expirationDate: null,
      expirationDays: null,
      suspended: false,
      productIds: [product.product.id],
      customerIds: [customer.customer.id],
      hwidLimit: 3,
      ipLimit: null,
      metadata: [{ key: 'seraphim.windowsAllowed', value: 'true', locked: false }],
      licenseKey: candidate,
    });
    licenseKey = candidate;
    break;
  } catch (error) {
    const again = await api(`/api/licenses?pageSize=25&licenseKey=${encodeURIComponent(candidate)}`, jar);
    const row = again.licenses.find((item) => item.licenseKey === candidate);
    if (row && !row.suspended) {
      license = { license: row };
      licenseKey = candidate;
      break;
    }
    if (row?.suspended) continue;
    throw error;
  }
}
if (!licenseKey || license.license.suspended || license.license.licenseKey === retiredLicenseKey) {
  throw new Error('no unsuspended local license');
}
console.log('license', license.license.licenseKey, license.license.id, 'suspended', license.license.suspended, 'product', product.product.id);

const classes = join(root, 'build', 'shriya-classes');
if (!existsSync(join(classes, 'com', 'athulsib', 'anticheat', 'SeraphimEntry.class'))) {
  execFileSync(javac, ['--release', '21', '-encoding', 'UTF-8', '-d', classes, join(root, 'build', 'shriya-entry-src', 'SeraphimEntry.java')], { stdio: 'inherit' });
}
const productFiles = classFiles(classes);
productFiles.push(['config.yml', readFileSync('C:\\Users\\Shifuu\\Documents\\Code\\ShriyaAC\\src\\main\\resources\\config.yml')]);
productFiles.push(['META-INF/MANIFEST.MF', Buffer.from('Manifest-Version: 1.0\nSeraphim-Entry: com.athulsib.anticheat.SeraphimEntry\n')]);
const productJar = storeZip(productFiles);
const pin = readFileSync(join(root, 'runtimes', 'pre-security', 'src', 'main', 'resources', 'seraphim-identity.pin'));
const prologue = readFileSync(join(root, 'build', 'native-prologue', 'prologue.dll'));
const stub = readFileSync(join(root, 'native-stub', 'target', 'release', 'seraphim_stub.dll'));
const nativeClasses = join(root, 'build', 'paper-native-classes');
const entryName = 'com.seraphim.runtime.post.NativeEntry';
const runtimePost = storeZip([
  [`${entryName.replaceAll('.', '/')}.class`, readFileSync(join(nativeClasses, 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.class'))],
  ['stub/windows-x86_64.dll', stub],
]);
const frame = srph(pin, prologue, productJar);
const stageJar = readFileSync(join(root, 'runtimes', 'pre-security', 'build', 'libs', 'pre-security-stage.jar'));
const stagePin = readZip(stageJar).find(([name]) => name === 'seraphim-identity.pin')?.[1];
if (!stagePin || !stagePin.equals(pin)) throw new Error('stage jar pin does not match this control plane');
console.log(`uploading shriya ${productFiles.filter(([name]) => name.endsWith('.class')).length} classes, frame ${frame.length} bytes`);
const release = await api('/api/seraphim', jar, {
  productId: product.product.id,
  version: '1.0.0',
  blobs: [
    { kind: 'RUNTIME_PRE', name: 'runtime-pre', orderHint: 0, data: stageJar.toString('base64') },
    { kind: 'CHECK', name: 'seraphim.smoke.CheckA', orderHint: 1, data: readFileSync(join(nativeClasses, 'seraphim', 'smoke', 'CheckA.class')).toString('base64') },
    { kind: 'CHECK', name: 'seraphim.smoke.CheckB', orderHint: 2, data: readFileSync(join(nativeClasses, 'seraphim', 'smoke', 'CheckB.class')).toString('base64') },
    { kind: 'RUNTIME_POST', name: entryName, orderHint: 3, data: runtimePost.toString('base64') },
    { kind: 'NATIVE_WINDOWS', name: 'native-image', orderHint: 4, data: frame.toString('base64') },
  ],
});
console.log('release', release.release.version, release.release.seraphimBlobs.map((blob) => blob.kind).join(','));

const plugin = readZip(readFileSync(join(root, 'examples', 'paper-plugin', 'build', 'libs', 'paper-plugin.jar')));
const rewritten = plugin.map(([name, bytes]) => {
  if (name !== 'plugin.yml') return [name, bytes];
  if (bytes.includes('ShriyaLibs')) return [name, bytes];
  const text = bytes.toString('utf8');
  const nl = text.includes('\r\n') ? '\r\n' : '\n';
  return [name, Buffer.from(text.replace(/\s*$/, '') + `${nl}depend:${nl}  - ShriyaLibs${nl}`)];
});
const work = join(root, 'build', 'operator-paper');
mkdirSync(join(work, 'plugins', 'SeraphimSample'), { recursive: true });
writeFileSync(join(work, 'plugins', 'paper-plugin.jar'), storeZip(rewritten));
writeFileSync(join(work, 'plugins', 'shriya-libs.jar'), readFileSync(join(root, 'build', 'shriya-libs.jar')));
writeFileSync(join(work, 'plugins', 'SeraphimSample', 'config.yml'), `license: ${licenseKey}\nendpoint: http://127.0.0.1:3000/api/v1/client/teams/${team.id}\nproduct: ${product.product.id}\n`);
writeFileSync(join(work, 'eula.txt'), 'eula=true\n');
writeFileSync(join(work, 'server.properties'), `online-mode=false\nserver-port=${gamePort}\nmotd=seraphim-operator\n`);
const paper = join(root, 'build', 'paper-smoke', 'paper-1.21.11-132.jar');
const logPath = join(work, 'logs', 'latest.log');
rmSync(logPath, { force: true });
console.log(`starting paper on ${gamePort}`);
const child = spawn('java', ['-Xms512M', '-Xmx1G', '-jar', paper, '--nogui'], { cwd: work, stdio: ['ignore', 'pipe', 'pipe'] });
child.stdout.on('data', (chunk) => process.stdout.write(chunk));
child.stderr.on('data', (chunk) => process.stderr.write(chunk));
await new Promise((resolve, reject) => {
  const started = Date.now();
  const timer = setInterval(() => {
    const text = existsSync(logPath) ? readFileSync(logPath, 'utf8') : '';
    if (text.includes('shriya protected jar failed') || text.includes('seraphim sample stopping') || text.includes('seraphim-stop')) {
      clearInterval(timer);
      reject(new Error(text.slice(-2000)));
    } else if (text.includes('shriya protected jar live') && text.includes('Done (')) {
      clearInterval(timer);
      resolve();
    } else if (Date.now() - started > 180000) {
      clearInterval(timer);
      reject(new Error(`paper timed out\n${text.slice(-2000)}`));
    }
  }, 400);
  child.on('exit', (code) => {
    clearInterval(timer);
    reject(new Error(`paper exited ${code}`));
  });
});
console.log('operator pipeline live');
console.log(`dashboard http://127.0.0.1:3000`);
console.log(`paper 127.0.0.1:${gamePort}`);
console.log(`team ${team.id}`);
console.log(`product ${product.product.id}`);
console.log(`license ${licenseKey} ${license.license.id} suspended=${license.license.suspended}`);
setInterval(() => {
  const text = existsSync(logPath) ? readFileSync(logPath, 'utf8') : '';
  const stopped = text.includes('seraphim sample stopping') || text.includes('seraphim-stop');
  console.log(`operator hold stopped=${stopped}`);
}, 15000);
