import { spawn } from 'node:child_process';
import { createHash, hkdfSync } from 'node:crypto';
import { createServer } from 'node:http';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32, inflateRawSync } from 'node:zlib';
import {
  NATIVE_INFO,
  UNKNOWN_JVM_WEIGHT,
  counterAad,
  createEphemeral,
  createIdentity,
  open,
  sharedSecret,
  verifyBytes,
} from '../../control-plane/apps/web/src/lib/seraphim/crypto.ts';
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
import { advance, attribute, methodCode, openSession, sealNativeImage, watermark } from '../../control-plane/apps/web/src/lib/seraphim/machine.ts';
import {
  encodeBait,
  handleBait,
  handleHello,
  handleNativeHello,
  handleSeraphimHeartbeat,
  handleStage,
  readNativeHello,
  runtimeMaterial,
  sessionIdFromToken,
  shouldSuspend,
} from '../../control-plane/apps/web/src/lib/seraphim/service.ts';
import { issueToken } from '../../control-plane/apps/web/src/lib/seraphim/tokens.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const work = join(root, 'build', 'paper-smoke');
const pluginJar = join(root, 'examples', 'paper-plugin', 'build', 'libs', 'paper-plugin.jar');
const stageJar = join(root, 'runtimes', 'pre-security', 'build', 'libs', 'pre-security-stage.jar');
const pinFile = join(root, 'runtimes', 'pre-security', 'src', 'main', 'resources', 'seraphim-identity.pin');
const preloaderPin = join(root, 'preloader', 'src', 'main', 'resources', 'seraphim-identity.pin');
const baitPort = 18083;
const gamePort = 25574;
const teamId = 'smoke-team';
const entryName = 'com.seraphim.runtime.post.NativeEntry';
const productName = 'seraphim.smoke.Product';
const licenseId = 'customer-1';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function run(command, args, env = process.env) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, env, shell: command.endsWith('.bat'), stdio: 'inherit' });
    child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`${command} ${code}`))));
  });
}

function memoryDeps(items, windowsAllowed, id = 'lic') {
  const live = new Map();
  return {
    live,
    identity: createIdentity(),
    tokenKey,
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return { licenseId: id, releaseId: 'rel', windowsAllowed, catalog: items };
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
    },
    async runtimePrePlaintext() {
      return Buffer.from('runtime');
    },
  };
}

const signals = [];
const tokenKey = createIdentity();
const blockedCatalog = [
  { kind: 'CHECK', name: 'A', plaintext: Buffer.from('a') },
  { kind: 'CHECK', name: 'B', plaintext: Buffer.from('b') },
  { kind: 'RUNTIME_POST', name: entryName, plaintext: Buffer.from('zip') },
  { kind: 'NATIVE_WINDOWS', name: 'native-image', plaintext: Buffer.from('image') },
];
const blocked = openSession({
  id: 'win-block',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: false,
  kSession: Buffer.alloc(32, 1),
  kNative: Buffer.alloc(32, 2),
  catalog: blockedCatalog,
  tokenKey: tokenKey.privateKey,
});
let step = blocked.result;
step = advance(blocked.session, tokenKey.privateKey, tokenKey.publicKey, step.token);
step = advance(blocked.session, tokenKey.privateKey, tokenKey.publicKey, step.token);
step = advance(blocked.session, tokenKey.privateKey, tokenKey.publicKey, step.token);
assert(step.state === 'Terminal' && step.sealed == null && step.violation?.type === 'windows-not-allowed', 'windows image was released without the metadata flag');

const skip = openSession({
  id: 'logic-skip',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: true,
  kSession: Buffer.alloc(32, 3),
  kNative: Buffer.alloc(32, 4),
  catalog: blockedCatalog,
  tokenKey: tokenKey.privateKey,
});
const skipped = issueToken(tokenKey.privateKey, { sessionId: 'logic-skip', stage: 'NativeDelivery', counter: 9, hwid: 'hw' });
const denied = advance(skip.session, tokenKey.privateKey, tokenKey.publicKey, skipped);
assert(denied.className == null && denied.sealed == null, 'a skipped token delivered the image');

const logic = memoryDeps(blockedCatalog, true);
const liedSession = openSession({
  id: 'logic-lie',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: true,
  kSession: Buffer.alloc(32, 5),
  kNative: Buffer.alloc(32, 6),
  catalog: blockedCatalog,
  tokenKey: tokenKey.privateKey,
});
await logic.saveLive(liedSession.session);
const lied = await handleStage(logic, liedSession.session.id, liedSession.result.token, 'ArtifactDelivery', 'check-b');
assert(lied.className == null && lied.payload == null, 'a claimed later stage delivered a class');

const nativeImage = Buffer.alloc(160);
nativeImage.write('SRPH');
nativeImage[4] = 1;
nativeImage.writeUInt16BE(64, 6);
nativeImage.writeUInt32BE(64, 8);
nativeImage.writeUInt32BE(64, 12);
nativeImage.writeUInt32BE(128, 16);
nativeImage.writeUInt32BE(32, 20);
nativeImage.fill(0xab, 64, 128);
const nativeSession = {
  id: 'native-frame',
  hwid: 'hw',
  os: 'windows',
  windowsAllowed: true,
  state: 'NativeDelivery',
  counter: 4,
  seen: [],
  checkIndex: 0,
  kSession: Buffer.alloc(32, 7),
  kNative: Buffer.alloc(32, 8),
  catalog: [{ kind: 'NATIVE_WINDOWS', name: 'native-image', plaintext: nativeImage }],
  risk: 0,
};
const nativeDigest = createHash('sha256').update(nativeImage.subarray(64, 128)).digest();
const nativeToken = issueToken(tokenKey.privateKey, { sessionId: nativeSession.id, stage: 'NativeDelivery', counter: 4, hwid: 'hw' });
const eph = createEphemeral();
const helloBody = Buffer.concat([
  Buffer.from('NHLO'),
  eph.publicRaw,
  Buffer.from([(nativeToken.length >> 8) & 0xff, nativeToken.length & 0xff]),
  Buffer.from(nativeToken),
  nativeDigest,
  Buffer.from([0]),
]);
const nativeFrame = handleNativeHello(nativeSession, tokenKey, tokenKey, helloBody);
assert(nativeFrame && nativeFrame.length === 192 && nativeFrame.subarray(0, 4).toString() === 'NRES', 'native hello did not return a fixed frame');
assert(handleNativeHello(nativeSession, tokenKey, tokenKey, helloBody) == null, 'a replayed native hello was accepted');
const ephS = nativeFrame.subarray(4, 36);
const nonceS = nativeFrame.subarray(36, 68);
const sig = nativeFrame.subarray(68, 132);
const wrapped = nativeFrame.subarray(132, 192);
const hash = createHash('sha256').update(['native-v3', nativeToken, eph.publicRaw.toString('base64'), ephS.toString('base64'), nonceS.toString('base64'), nativeDigest.toString('base64'), '0'].join('\n')).digest();
assert(verifyBytes(tokenKey.publicKey, hash, sig), 'native transcript signature did not verify');
const wrapKey = Buffer.from(hkdfSync('sha256', sharedSecret(eph.privateKey, ephS), Buffer.concat([eph.publicRaw, ephS, nonceS]), NATIVE_INFO, 32));
assert(open(wrapKey, wrapped).equals(nativeSession.kNative), 'wrapped native key did not open');

const jvmDeps = memoryDeps([{ kind: 'CHECK', name: 'A', plaintext: Buffer.from('a') }], true, 'jvm-lic');
const jvmClient = createEphemeral();
const jvmHello = await handleHello(jvmDeps, {
  teamId,
  ver: 3,
  productId: 'smoke-product',
  licenseKey: 'smoke-license',
  ephPubC: jvmClient.publicRaw.toString('base64'),
  nonceC: Buffer.alloc(32, 3).toString('base64'),
  strongHwid: 'hw',
  weakHash: 'weak',
  os: 'windows',
  jvmHash: '',
});
assert(jvmHello.token && jvmDeps.live.get(jvmHello.sessionId)?.risk === 0, 'an empty jvm list scored the seat');
assert(!shouldSuspend(UNKNOWN_JVM_WEIGHT) && shouldSuspend(99) === false && shouldSuspend(100), 'one unknown jvm reached the suspend line');

const honeypotWeights = [];
const baitDeps = memoryDeps([], true, 'bait-lic');
baitDeps.record = async (session, type, weight) => {
  session.risk += weight;
  if (type === 'honeypot') honeypotWeights.push(weight);
};
const baitReply = await handleBait(baitDeps, teamId, 'smoke-product', 'READY\nabc\nlicense-key\nhttp://loader-backup.invalid\n', 'bait-lic');
assert(honeypotWeights[0] === 100 && shouldSuspend(honeypotWeights[0]) && baitReply === null, 'honeypot bait returned a body');
const honest = await handleBait(baitDeps, teamId, 'smoke-product', 'READY\nabc\nlicense-key\n', 'bait-lic');
assert(honest && honeypotWeights.length === 1, 'the honest bait recorded a honeypot');
console.log('score gates hold');

function productBody(name, bytes) {
  const encoded = Buffer.from(name);
  const out = Buffer.alloc(2 + encoded.length + bytes.length);
  out.writeUInt16BE(encoded.length, 0);
  encoded.copy(out, 2);
  bytes.copy(out, 2 + encoded.length);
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

function rvaOff(file, table, sections, rva) {
  for (let i = 0; i < sections; i++) {
    const va = file.readUInt32LE(table + i * 40 + 12);
    const rawSize = file.readUInt32LE(table + i * 40 + 16);
    const raw = file.readUInt32LE(table + i * 40 + 20);
    if (rva >= va && rva - va < rawSize) return raw + (rva - va);
  }
  return -1;
}

function importNames(file) {
  const lfanew = file.readUInt32LE(0x3c);
  const sections = file.readUInt16LE(lfanew + 6);
  const optional = lfanew + 24;
  const table = optional + file.readUInt16LE(lfanew + 20);
  const importRva = file.readUInt32LE(optional + 120);
  let cursor = rvaOff(file, table, sections, importRva);
  const names = [];
  for (let n = 0; n < 8 && cursor > 0; n++) {
    const lookup = file.readUInt32LE(cursor);
    const nameRva = file.readUInt32LE(cursor + 12);
    const iat = file.readUInt32LE(cursor + 16);
    if (lookup === 0 && nameRva === 0 && iat === 0) break;
    const nameOff = rvaOff(file, table, sections, nameRva);
    const end = file.indexOf(0, nameOff);
    names.push(file.toString('ascii', nameOff, end));
    cursor += 20;
  }
  return names;
}

function classOf(body) {
  const nameLen = body.readUInt16BE(0);
  return body.subarray(2 + nameLen);
}

function deliveredClass(session, keys) {
  let cursor = session.result;
  while (cursor.token && session.session.state !== 'NativeDelivery') {
    cursor = advance(session.session, keys.privateKey, keys.publicKey, cursor.token);
  }
  const frame = cursor.sealed;
  const bodyOff = frame.readUInt32BE(16);
  const bodyLen = frame.readUInt32BE(20);
  const plain = open(session.session.kNative, frame.subarray(bodyOff, bodyOff + bodyLen));
  return { plain, bytes: classOf(plain), frame };
}

function startsWith(path, text) {
  let fd;
  try {
    fd = openSync(path, 'r');
    const buf = Buffer.alloc(text.length);
    const got = readSync(fd, buf, 0, buf.length, 0);
    return got === text.length && buf.toString() === text;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function zipResource(jar, name) {
  let off = 0;
  while (off + 30 <= jar.length && jar.readUInt32LE(off) === 0x04034b50) {
    const method = jar.readUInt16LE(off + 8);
    const compressed = jar.readUInt32LE(off + 18);
    const nameLen = jar.readUInt16LE(off + 26);
    const extra = jar.readUInt16LE(off + 28);
    const start = off + 30 + nameLen + extra;
    const entry = jar.toString('utf8', off + 30, off + 30 + nameLen);
    const data = jar.subarray(start, start + compressed);
    if (entry === name) return method === 8 ? inflateRawSync(data) : Buffer.from(data);
    off = start + compressed;
  }
  return null;
}

function findMagic(dir, magic) {
  const found = [];
  if (!existsSync(dir)) return found;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...findMagic(path, magic));
    else if (startsWith(path, magic)) found.push(path);
  }
  return found;
}

let server;
let child;
const seen = { bait: '', classes: [], evidence: [], events: [] };
const gate = { valid: true, flip: false };
const identity = createIdentity();
try {
  assert(identity.publicRaw.length === 32, 'identity pin is not 32 bytes');
  mkdirSync(dirname(pinFile), { recursive: true });
  mkdirSync(dirname(preloaderPin), { recursive: true });
  writeFileSync(pinFile, identity.publicRaw);
  writeFileSync(preloaderPin, identity.publicRaw);
  mkdirSync(join(root, 'build', 'native-prologue'), { recursive: true });
  const vcvars = 'C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\VC\\Auxiliary\\Build\\vcvars64.bat';
  const chkstk = 'C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\VC\\Tools\\MSVC\\14.44.35207\\lib\\x64\\chkstk.obj';
  writeFileSync(join(root, 'build', 'native-prologue', 'build.bat'), [
    '@echo off',
    `call "${vcvars}"`,
    'if errorlevel 1 exit /b 1',
    'cl /nologo /O1 /GS- /Zl /c /Fo:build\\native-prologue\\crypto.obj native-prologue\\crypto.c',
    'if errorlevel 1 exit /b 1',
    'cl /nologo /O1 /GS- /Zl /c /Fo:build\\native-prologue\\tweetnacl.obj native-prologue\\tweetnacl.c',
    'if errorlevel 1 exit /b 1',
    'cl /nologo /O1 /GS- /Zl /c /Fo:build\\native-prologue\\prologue.obj native-prologue\\prologue.c',
    'if errorlevel 1 exit /b 1',
    `link /nologo /DLL /NOENTRY /NODEFAULTLIB /OPT:REF /EXPORT:seraphim_prologue /EXPORT:seraphim_attest build\\native-prologue\\crypto.obj build\\native-prologue\\tweetnacl.obj build\\native-prologue\\prologue.obj bcrypt.lib kernel32.lib "${chkstk}" /OUT:build\\native-prologue\\prologue.dll`,
    'if errorlevel 1 exit /b 1',
  ].join('\r\n'));
  await run('cmd.exe', ['/c', 'build\\native-prologue\\build.bat']);
  await run('cargo', ['+stable-x86_64-pc-windows-msvc', 'build', '--release', '--manifest-path', 'native-stub/Cargo.toml'], {
    ...process.env,
    CARGO_TARGET_DIR: join(root, 'native-stub', 'target'),
  });
  const stubPath = [
    join(root, 'native-stub', 'target', 'x86_64-pc-windows-msvc', 'release', 'seraphim_stub.dll'),
    join(root, 'native-stub', 'target', 'release', 'seraphim_stub.dll'),
  ].find((path) => existsSync(path));
  assert(stubPath, 'stub dll was not produced');
  const stub = readFileSync(stubPath);
  const prologue = readFileSync(join(root, 'build', 'native-prologue', 'prologue.dll'));
  assert(stub.length <= 1024 * 1024 && stub[0] === 0x4d && stub[1] === 0x5a, 'stub is not a bounded windows dll');
  assert(stub.includes(Buffer.from('Java_com_seraphim_runtime_post_NativeEntry_enter')), 'stub does not export the jni entry');
  assert(prologue.includes(Buffer.from('seraphim_prologue')) && prologue.includes(Buffer.from('seraphim_attest')), 'prologue export is missing');
  assert(prologue.readUInt32LE(prologue.readUInt32LE(0x3c) + 24 + 56) <= 64 * 1024, 'prologue image is larger than the mapper allows');
  const imports = importNames(prologue).map((name) => name.toLowerCase()).sort();
  assert(imports.join(',') === 'bcrypt.dll,kernel32.dll', `prologue imports ${imports.join(',')}`);
  const src = join(root, 'build', 'paper-native-src');
  const classes = join(root, 'build', 'paper-native-classes');
  mkdirSync(src, { recursive: true });
  mkdirSync(classes, { recursive: true });
  writeFileSync(join(src, 'CheckA.java'), 'package seraphim.smoke;\npublic class CheckA { public String run() { return "check-a"; } }\n');
  writeFileSync(join(src, 'CheckB.java'), 'package seraphim.smoke;\npublic class CheckB { public String run() { return "check-b"; } }\n');
  writeFileSync(join(src, 'CheckC.java'), 'package seraphim.smoke;\npublic class CheckC { public String run() { return "check-c"; } }\n');
  writeFileSync(join(src, 'Product.java'), 'package seraphim.smoke;\npublic class Product { public String run() { return "product"; } }\n');
  writeFileSync(join(src, 'LoadMark.java'), 'public class LoadMark extends ClassLoader {\n  public static void main(String[] args) throws Exception {\n    byte[] bytes = java.nio.file.Files.readAllBytes(java.nio.file.Path.of(args[0]));\n    Class<?> type = new LoadMark().defineClass(null, bytes, 0, bytes.length);\n    Object obj = type.getDeclaredConstructor().newInstance();\n    if (args.length > 2 && args[2].equals("stale")) com.seraphim.runtime.post.NativeEntry.renew(0L);\n    else com.seraphim.runtime.post.NativeEntry.renew(System.currentTimeMillis() + 60000L);\n    String value = String.valueOf(type.getMethod("run").invoke(obj));\n    if (!value.equals(args[1])) throw new RuntimeException(value);\n  }\n}\n');
  await run('javac', ['--release', '21', '-d', classes, join(src, 'CheckA.java'), join(src, 'CheckB.java'), join(src, 'CheckC.java'), join(src, 'Product.java'), join(src, 'LoadMark.java'), join(root, 'runtimes', 'post-security', 'src', 'main', 'java', 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.java')]);
  await run('gradlew.bat', [':examples:paper-plugin:build']);
  await run('gradlew.bat', [':runtimes:pre-security:stageJar', '--offline']);
  const product = readFileSync(join(classes, 'seraphim', 'smoke', 'Product.class'));
  const body = productBody(productName, product);
  assert(body.length <= 4096, 'product body does not fit the prologue');
  const frame = srph(identity.publicRaw, prologue, body);
  const catalog = [
    { kind: 'CHECK', name: 'seraphim.smoke.CheckA', plaintext: readFileSync(join(classes, 'seraphim', 'smoke', 'CheckA.class')) },
    { kind: 'CHECK', name: 'seraphim.smoke.CheckB', plaintext: readFileSync(join(classes, 'seraphim', 'smoke', 'CheckB.class')) },
    { kind: 'RUNTIME_POST', name: entryName, plaintext: storeZip([[`${entryName.replaceAll('.', '/')}.class`, readFileSync(join(classes, 'com', 'seraphim', 'runtime', 'post', 'NativeEntry.class'))], ['stub/windows-x86_64.dll', stub]]) },
    { kind: 'NATIVE_WINDOWS', name: 'native-image', plaintext: frame },
  ];
  const seat = (id, key) => openSession({
    id,
    hwid: 'hw',
    os: 'windows',
    windowsAllowed: true,
    kSession: Buffer.alloc(32, key),
    kNative: Buffer.alloc(32, key + 1),
    catalog,
    tokenKey: tokenKey.privateKey,
    licenseId: id,
  });
  const seatA = deliveredClass(seat('seat-a', 11), tokenKey);
  const seatB = deliveredClass(seat('seat-b', 13), tokenKey);
  assert(!seatA.bytes.equals(seatB.bytes), 'two licenses received the same class');
  assert(attribute(seatA.bytes) === 'seat-a' && attribute(seatB.bytes) === 'seat-b', 'a dumped class was attributed to the wrong license');
  assert(attribute(product) == null && attribute(seatA.bytes) !== 'license-c', 'an unmarked class was attributed');
  const wovenRun = methodCode(seatA.bytes, 'run');
  const plainRun = methodCode(product, 'run');
  assert(wovenRun.subarray(wovenRun.length - plainRun.length).equals(plainRun), 'a fresh ticket does not fall through to the product instructions');
  assert(seatA.plain.length <= 4096 && seatA.frame.subarray(0, 4).toString() === 'SRPH', 'watermarked image does not fit the prologue');
  assert(!seatA.frame.includes(Buffer.from([0xca, 0xfe, 0xba, 0xbe])), 'class bytes were visible before the native unwrap');
  let hidden = false;
  try {
    open(Buffer.alloc(32, 11), seatA.frame.subarray(seatA.frame.readUInt32BE(16), seatA.frame.readUInt32BE(16) + seatA.frame.readUInt32BE(20)));
  } catch {
    hidden = true;
  }
  assert(hidden, 'session key opened the native image');
  const markedPath = join(classes, 'marked-product.class');
  writeFileSync(markedPath, seatA.bytes);
  await run('java', ['-cp', classes, 'LoadMark', markedPath, 'product']);
  const customer = deliveredClass(seat(licenseId, 15), tokenKey);
  assert(attribute(customer.bytes) === licenseId, 'the customer image was not marked');
  writeFileSync(markedPath, customer.bytes);
  await run('java', ['-cp', classes, 'LoadMark', markedPath, 'product']);
  await run('java', ['-cp', classes, 'LoadMark', markedPath, 'null', 'stale']);
  const plugin = readFileSync(pluginJar);
  assert(zipResource(plugin, 'seraphim-identity.pin')?.equals(identity.publicRaw), 'public jar is missing the bait verify pin');
  assert(!plugin.includes(stub.subarray(0, 256)), 'public jar contains the stub');
  assert(!plugin.toString('latin1').includes('X25519'), 'public jar contains the real channel');
  signals.length = 0;
  const paperDeps = memoryDeps(catalog, true, licenseId);
  paperDeps.identity = identity;
  const stageBytes = readFileSync(stageJar);
  assert(runtimeMaterial(stageBytes)?.length > 0, 'runtime image material is empty');
  paperDeps.runtimePrePlaintext = async () => stageBytes;
  const bait = encodeBait(readFileSync(stageJar), identity.privateKey);
  const stubsBefore = new Set(readdirSync(tmpdir()).filter((name) => name.startsWith('seraphim-stub')));
  server = await new Promise((resolve) => {
    const http = createServer((req, res) => {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        const raw = Buffer.concat(chunks);
        const path = (req.url ?? '').split('?')[0];
        if (!path.includes('/seraphim/bait')) console.log('paper', path, raw.length);
        if (req.url.includes('/seraphim/bait')) {
          seen.bait = raw.toString('utf8');
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' });
          const body = Buffer.from(bait);
          if (gate.flip) body[4] ^= 0xff;
          res.end(body);
          return;
        }
        if (req.url.includes('/seraphim/native')) {
          void nativeAnswer(raw, res);
          return;
        }
        void answer(req.url, raw, res);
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
        if (!hello) {
          console.log('hello unreadable');
          return send(terminalFrame(), 400);
        }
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
        console.log('stage', result.state, result.directive, result.className ?? '', String(wire.evidence ?? '').slice(0, 160));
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
        const allow = gate.valid;
        const requestCounter = counterFromToken(beat.token);
        const result = await handleSeraphimHeartbeat(paperDeps, beat.sessionId, beat.token, allow, beat.attest);
        seen.events.push(allow && result.directive === 'continue' && result.state === 'Running' ? 'heartbeat' : 'heartbeat-stop');
        return send(encodeStageReply({
          state: String(result.state),
          directive: result.directive === 'continue' ? 'continue' : 'disable',
          token: typeof result.token === 'string' ? result.token : null,
          className: typeof result.className === 'string' ? result.className : null,
          payload: typeof result.payload === 'string' ? result.payload : null,
        }, session.kSession, requestCounter ?? -1));
      }
      send(terminalFrame(), 404);
    } catch (error) {
      console.error(error);
      send(terminalFrame(), 500);
    }
  }

  const paper = (await readdirSync(work).filter((name) => name.startsWith('paper-') && name.endsWith('.jar')).map((name) => join(work, name)))[0];
  assert(paper, 'paper jar is missing');
  mkdirSync(join(work, 'plugins', 'SeraphimSample'), { recursive: true });
  writeFileSync(join(work, 'plugins', 'paper-plugin.jar'), plugin);
  writeFileSync(join(work, 'plugins', 'SeraphimSample', 'config.yml'), `license: smoke-license\nendpoint: http://127.0.0.1:${baitPort}/api/v1/client/teams/${teamId}\nproduct: smoke-product\n`);
  rmSync(join(work, 'logs', 'latest.log'), { force: true });
  writeFileSync(join(work, 'eula.txt'), 'eula=true\n');
  writeFileSync(join(work, 'server.properties'), `online-mode=false\nserver-port=${gamePort}\nmotd=seraphim-pipeline\n`);
  child = spawn('java', ['-Xms512M', '-Xmx1G', '-jar', paper, '--nogui'], { cwd: work, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', (chunk) => process.stdout.write(chunk));
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));
  let live = false;
  const log = await new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      const text = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
      const beats = seen.events.filter((event) => event === 'heartbeat').length;
      if (!live && beats >= 2 && text.includes('seraphim sample enabling')) {
        live = true;
        gate.valid = false;
      }
      if (live && text.includes('seraphim sample stopping')) {
        clearInterval(timer);
        resolve(text);
      } else if (!live && text.includes('seraphim sample stopping')) {
        clearInterval(timer);
        reject(new Error(`stopped early\nclasses ${seen.classes.join('|')}\nevidence ${seen.evidence.map((row) => row.slice(0, 180)).join('|')}\nevents ${seen.events.join(',')}\nsignals ${signals.join(',')}\n${text.slice(-1500)}`));
      } else if (Date.now() - started > 180000) {
        clearInterval(timer);
        reject(new Error(`timed out\n${seen.events.join(',')}\n${text.slice(-2500)}`));
      }
    }, 200);
    child.on('exit', (code) => {
      clearInterval(timer);
      reject(new Error(`paper exited ${code}`));
    });
  });
  const detail = `classes ${seen.classes.join(',')} evidence ${seen.evidence.join(',')} events ${seen.events.join(',')}`;
  assert(live, 'the license never stayed running');
  assert(seen.bait.startsWith('READY\n'), 'bait dialogue did not arrive');
  assert(!seen.bait.includes('loader-backup'), 'honest preloader called the honeypot');
  assert(log.includes('seraphim sample enabling') && log.includes('seraphim sample stopping'), 'plugin did not enable and then stop');
  assert(seen.classes[0] === 'seraphim.smoke.CheckA' && seen.classes[1] === 'seraphim.smoke.CheckB', detail);
  assert(seen.classes[2] === entryName && seen.classes[3] === 'native-image', detail);
  assert(!seen.classes.includes('seraphim.smoke.CheckC'), 'a class outside the server order was delivered');
  assert(seen.evidence[0]?.startsWith('check-a\n') && seen.evidence[1]?.startsWith('check-b\n') && seen.evidence[2]?.startsWith('native-entry'), detail);
  assert(seen.evidence[2]?.includes('mac='), detail);
  assert(seen.events[0] === 'native' && seen.events.filter((event) => event === 'heartbeat').length >= 2, detail);
  assert(seen.events.includes('heartbeat-stop'), detail);
  assert(!signals.some((row) => row.startsWith('unknown-jvm:')), 'an empty jvm list scored the seat');

  async function stopPaper() {
    if (!child?.pid) return;
    const pid = child.pid;
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, 8000);
      child.on('exit', () => {
        clearTimeout(timer);
        resolve();
      });
      spawn('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore' });
    });
    child = undefined;
  }

  async function bootPaper(jar, javaArgs) {
    rmSync(join(work, 'logs', 'latest.log'), { force: true });
    child = spawn('java', [...javaArgs, '-jar', jar, '--nogui'], { cwd: work, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', (chunk) => process.stdout.write(chunk));
    child.stderr.on('data', (chunk) => process.stderr.write(chunk));
    return new Promise((resolve, reject) => {
      const started = Date.now();
      const timer = setInterval(() => {
        const text = existsSync(join(work, 'logs', 'latest.log')) ? readFileSync(join(work, 'logs', 'latest.log'), 'utf8') : '';
        const done = gate.flip ? text.includes('no blob') : text.includes('seraphim sample stopping');
        if (done) {
          clearInterval(timer);
          resolve(text);
        } else if (Date.now() - started > 120000) {
          clearInterval(timer);
          reject(new Error(`extra paper timed out\n${seen.events.join(',')}\n${text.slice(-2000)}`));
        }
      }, 300);
    });
  }

  await stopPaper();
  gate.flip = true;
  seen.events.length = 0;
  rmSync(join(work, 'logs', 'latest.log'), { force: true });
  const badLog = await bootPaper(paper, ['-Xms512M', '-Xmx1G']);
  assert(badLog.includes('no blob'), 'a bad bait signature still defined runtime-pre');
  assert(!seen.events.includes('native') && !seen.events.includes('heartbeat'), `bad signature reached the product: ${seen.events.join(',')}`);
  await stopPaper();
  gate.flip = false;
  seen.events.length = 0;
  rmSync(join(work, 'logs', 'latest.log'), { force: true });
  const debugLog = await bootPaper(paper, ['-Xms512M', '-Xmx1G', '-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=0']);
  assert(debugLog.includes('seraphim sample stopping'), 'a debugger left the plugin enabled');
  assert(!seen.events.includes('native'), `jdwp received the product key: ${seen.events.join(',')}`);
  await stopPaper();
  const created = readdirSync(tmpdir()).filter((name) => name.startsWith('seraphim-stub') && !stubsBefore.has(name));
  assert(created.length >= 1, 'stub was not installed after the checks');
  for (const name of created) {
    assert(findMagic(join(tmpdir(), name), 'SRPH').length === 0, 'native image was written beside the stub');
  }
  assert(findMagic(work, 'SRPH').length === 0, 'native image was written into the server directory');
  console.log('pipeline passed');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  rmSync(pinFile, { force: true });
  rmSync(preloaderPin, { force: true });
  if (child?.pid) spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  if (server) server.close();
  setTimeout(() => process.exit(process.exitCode ?? 0), 700);
}
