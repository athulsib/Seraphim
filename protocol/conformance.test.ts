import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { decode, encode, frame, unframe } from '../control-plane/apps/web/src/lib/seraphim/cbor.ts';
import { counterAad, createEphemeral, createIdentity, deriveKeys, open, seal, sharedSecret, unwrapAtRest, verifyBytes, wrapAtRest } from '../control-plane/apps/web/src/lib/seraphim/crypto.ts';
import { counterFromToken, encodeStageReply, encodeStageRequest, readStageReply, readStageRequest } from '../control-plane/apps/web/src/lib/seraphim/frames.ts';
import {
  advance,
  attribute,
  citedMark,
  disableRunning,
  methodCode,
  openSession,
  watermark,
  type CatalogItem,
} from '../control-plane/apps/web/src/lib/seraphim/machine.ts';
import { openLive, sealLive } from '../control-plane/apps/web/src/lib/seraphim/live.ts';
import { catalogFromRows, clientAcceptsHello, evidenceDenies, handleBait, handleHello, handleNativeHello, handleSeraphimHeartbeat, handleStage, macFrom, parseBait, prologueDigest, runtimeMac, runtimeMaterial, shouldSuspend, type SeraphimDeps } from '../control-plane/apps/web/src/lib/seraphim/service.ts';
import { issueToken } from '../control-plane/apps/web/src/lib/seraphim/tokens.ts';

function catalog(): CatalogItem[] {
  return [
    { kind: 'CHECK', name: 'com.seraphim.security.checks.runtime.AgentProbe', plaintext: Buffer.from('check-agent') },
    { kind: 'CHECK', name: 'com.seraphim.security.checks.runtime.DebugProbe', plaintext: Buffer.from('check-debug') },
    { kind: 'RUNTIME_POST', name: 'com.seraphim.runtime.post.NativeEntry', plaintext: Buffer.from('native-entry') },
    { kind: 'NATIVE_LINUX', name: 'native-linux', plaintext: Buffer.from('linux-image') },
    { kind: 'NATIVE_WINDOWS', name: 'native-windows', plaintext: Buffer.from('windows-image') },
    { kind: 'ARTIFACT', name: 'plugin', plaintext: Buffer.from('plugin-bytes') },
  ];
}

function opened() {
  const keys = createIdentity();
  const session = openSession({
    id: 's1',
    hwid: 'hw',
    os: 'linux',
    windowsAllowed: false,
    kSession: Buffer.alloc(32, 1),
    kNative: Buffer.alloc(32, 2),
    catalog: catalog(),
    tokenKey: keys.privateKey,
  });
  return { keys, ...session };
}

test('vector file names the required cases', () => {
  const vectors = JSON.parse(readFileSync(new URL('./vectors/cases.json', import.meta.url), 'utf8')) as { name: string }[];
  assert.deepEqual(
    vectors.map((row) => row.name),
    [
      'valid-walk',
      'replayed-token',
      'skipped-stage',
      'bad-signature',
      'full-seat',
      'windows-metadata-absent',
      'distinct-session-keys',
      'heartbeat-disable',
    ],
  );
});

test('valid walk', () => {
  const { keys, session, result } = opened();
  const names = [result.className];
  let cursor = result;
  while (cursor.state !== 'Running' && cursor.token) {
    cursor = advance(session, keys.privateKey, keys.publicKey, cursor.token);
    if (cursor.className) names.push(cursor.className);
  }
  assert.equal(cursor.state, 'Running');
  assert.deepEqual(names, [
    'com.seraphim.security.checks.runtime.AgentProbe',
    'com.seraphim.security.checks.runtime.DebugProbe',
    'com.seraphim.runtime.post.NativeEntry',
    'native-linux',
    'plugin',
  ]);
});

test('replayed token', () => {
  const { keys, session, result } = opened();
  advance(session, keys.privateKey, keys.publicKey, result.token as string);
  const replay = advance(session, keys.privateKey, keys.publicKey, result.token as string);
  assert.equal(replay.violation?.type, 'replayed-token');
});

test('skipped stage', () => {
  const { keys, session } = opened();
  const skipped = issueToken(keys.privateKey, { sessionId: 's1', stage: 'ArtifactDelivery', counter: 9, hwid: 'hw' });
  const result = advance(session, keys.privateKey, keys.publicKey, skipped);
  assert.equal(result.violation?.type, 'skipped-stage');
  assert.equal(result.sealed, null);
  assert.equal(result.className, null);
});

test('bad signature', () => {
  const { keys, session, result } = opened();
  const bad = advance(session, keys.privateKey, keys.publicKey, `${result.token}x`);
  assert.equal(bad.violation?.type, 'bad-token');
});

test('full seat releases nothing', async () => {
  const identity = createIdentity();
  const tokenKey = createIdentity();
  const live = new Map();
  const deps: SeraphimDeps = {
    identity,
    tokenKey,
    async verify() {
      return { valid: false, status: 'HWID_LIMIT_REACHED' };
    },
    async loadRelease() {
      return null;
    },
    async saveLive(session) {
      live.set(session.id, session);
    },
    async loadLive() {
      return null;
    },
    async audit() {},
    async record() {},
    async runtimePrePlaintext() {
      return null;
    },
  };
  const client = createEphemeral();
  const result = await handleHello(deps, {
    teamId: 'team',
    ver: 3,
    productId: 'prod',
    licenseKey: 'key',
    ephPubC: client.publicRaw.toString('base64'),
    nonceC: Buffer.alloc(32, 7).toString('base64'),
    strongHwid: 'hw',
    weakHash: 'weak',
    os: 'linux',
  });
  assert.equal(result.state, 'Terminal');
  assert.equal(result.token, null);
  assert.equal(live.size, 0);
});

test('windows metadata absent', () => {
  const keys = createIdentity();
  const { session, result } = openSession({
    id: 's1',
    hwid: 'hw',
    os: 'windows',
    windowsAllowed: false,
    kSession: Buffer.alloc(32, 1),
    kNative: Buffer.alloc(32, 2),
    catalog: catalog(),
    tokenKey: keys.privateKey,
  });
  let cursor = result;
  while (cursor.token && cursor.state !== 'Terminal') {
    cursor = advance(session, keys.privateKey, keys.publicKey, cursor.token);
  }
  assert.equal(cursor.violation?.type, 'windows-not-allowed');
  assert.equal(cursor.sealed, null);
});

test('two sessions do not share ciphertext', () => {
  const plain = Buffer.from('class-bytes');
  const sealed = seal(Buffer.alloc(32, 3), plain);
  assert.throws(() => open(Buffer.alloc(32, 4), sealed));
  assert.equal(open(Buffer.alloc(32, 3), sealed).equals(plain), true);
});

test('hello signature and session key', async () => {
  const identity = createIdentity();
  const tokenKey = createIdentity();
  const deps: SeraphimDeps = {
    identity,
    tokenKey,
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return { licenseId: 'lic', releaseId: 'rel', windowsAllowed: false, catalog: catalog() };
    },
    async saveLive() {},
    async loadLive() {
      return null;
    },
    async audit() {},
    async record() {},
    async runtimePrePlaintext() {
      return Buffer.from('runtime');
    },
  };
  const client = createEphemeral();
  const nonceC = Buffer.alloc(32, 9);
  const request = {
    teamId: 'team',
    ver: 3,
    productId: 'prod',
    licenseKey: 'key',
    ephPubC: client.publicRaw.toString('base64'),
    nonceC: nonceC.toString('base64'),
    strongHwid: 'hw',
    weakHash: 'weak',
    os: 'linux' as const,
  };
  const result = await handleHello(deps, request);
  assert.equal(
    clientAcceptsHello({
      identityPublic: identity.publicKey,
      response: result as { ephPubS: string; nonceS: string; sig: string },
      request,
    }),
    true,
  );
  const shared = sharedSecret(client.privateKey, Buffer.from(String(result.ephPubS), 'base64'));
  const keys = deriveKeys(shared, nonceC, Buffer.from(String(result.nonceS), 'base64'));
  const plain = open(keys.kSession, Buffer.from(String(result.payload), 'base64'), counterAad(1));
  assert.equal(plain.toString(), 'check-agent');
  assert.equal(createHash('sha256').update(plain).digest('hex').length, 64);
});

test('heartbeat disable', () => {
  const { session } = opened();
  const result = disableRunning(session);
  assert.equal(result.directive, 'disable');
  assert.equal(result.state, 'Revoked');
});

test('cbor frame and vault rewrap', () => {
  const encoded = encode({ type: 'client_hello', ver: 3 });
  assert.equal(encoded.toString('hex'), 'a264747970656c636c69656e745f68656c6c6f6376657203');
  assert.equal(unframe(frame(encoded)).equals(encoded), true);
  assert.throws(() => decode(Buffer.concat([encoded, Buffer.from([0])])));
  const plain = Buffer.from('class-bytes');
  const atRest = wrapAtRest(plain);
  const sessionKey = Buffer.alloc(32, 3);
  const delivered = seal(sessionKey, unwrapAtRest(atRest), counterAad(1));
  assert.equal(atRest.equals(delivered), false);
  assert.equal(open(sessionKey, delivered, counterAad(1)).equals(plain), true);
  assert.throws(() => unwrapAtRest(delivered));
  const rows = catalogFromRows([{ kind: 'CHECK', name: 'c', ciphertext: atRest }]);
  assert.equal(rows[0].plaintext.equals(plain), true);
  const keys = createIdentity();
  const token = issueToken(keys.privateKey, { sessionId: 's1', stage: 'SecurityStreaming', counter: 1, hwid: 'hw' });
  const body = encodeStageRequest({ sessionId: 's1', counter: 1, token, stage: 'SecurityStreaming', evidence: 'ran' }, sessionKey);
  assert.equal(readStageRequest(body, sessionKey)?.evidence, 'ran');
  const flipped = Buffer.from(body);
  flipped[flipped.length - 1] ^= 1;
  assert.equal(readStageRequest(flipped, sessionKey), null);
});

test('a missing wrap key is refused', () => {
  const child = spawnSync(process.execPath, [
    '--experimental-strip-types',
    '--input-type=module',
    '-e',
    "import { wrapAtRest } from './control-plane/apps/web/src/lib/seraphim/crypto.ts'; wrapAtRest(Buffer.from('x'));",
  ], {
    cwd: fileURLToPath(new URL('..', import.meta.url)),
    env: { ...process.env, SERAPHIM_WRAP_KEY: '' },
    encoding: 'utf8',
  });
  assert.notEqual(child.status, 0);
  assert.match(`${child.stderr}\n${child.stdout}`, /SERAPHIM_WRAP_KEY/);
});

const probeClass = Buffer.from('yv66vgAAAEEAEQoAAgADBwAEDAAFAAYBABBqYXZhL2xhbmcvT2JqZWN0AQAGPGluaXQ+AQADKClWCAAIAQAHcHJvZHVjdAcACgEAGHNlcmFwaGltL3Ntb2tlL01hcmtQcm9iZQEABENvZGUBAA9MaW5lTnVtYmVyVGFibGUBAANydW4BABQoKUxqYXZhL2xhbmcvU3RyaW5nOwEAClNvdXJjZUZpbGUBAA5NYXJrUHJvYmUuamF2YQAhAAkAAgAAAAAAAgABAAUABgABAAsAAAAdAAEAAQAAAAUqtwABsQAAAAEADAAAAAYAAQAAAAIAAQANAA4AAQALAAAAGwABAAEAAAADEgewAAAAAQAMAAAABgABAAAAAgABAA8AAAACABA=', 'base64');

test('watermark and bait', async () => {
  const seatA = watermark(probeClass, 'license-a');
  const seatB = watermark(probeClass, 'license-b');
  const light = watermark(probeClass, 'license-a', 'light');
  assert.equal(seatA.equals(seatB), false);
  assert.equal(attribute(seatA), 'license-a');
  assert.equal(attribute(seatB), 'license-b');
  assert.equal(attribute(probeClass), null);
  assert.equal(attribute(watermark(probeClass, 'license-c')), 'license-c');
  assert.equal(seatA.toString('latin1').includes('license-a'), false);
  const woven = methodCode(seatA, 'run');
  const original = methodCode(probeClass, 'run');
  assert.ok(woven && original && woven.length > original.length);
  assert.equal(woven.subarray(woven.length - original.length).equals(original), true);
  assert.equal(woven[0], 0x13);
  assert.equal(woven[3], 0x57);
  assert.equal(woven[4], 0xb8);
  const cited = citedMark(seatA, 'run');
  assert.equal(typeof cited, 'string');
  assert.equal(attribute(seatA), 'license-a');
  assert.equal(citedMark(light, 'run'), null);
  assert.equal(methodCode(light, 'run')?.equals(original), true);
  assert.equal(watermark(Buffer.from('plugin-bytes'), 'license-a').equals(Buffer.from('plugin-bytes')), true);
  assert.equal(parseBait('READY\nabc\nlicense-key\n')?.honeypot, false);
  assert.equal(parseBait('READY\nabc\nlicense-key\nhttp://loader-backup.invalid\n')?.honeypot, true);
  assert.equal(parseBait('aced0005\n'), null);
  assert.equal(shouldSuspend(100), true);
  assert.equal(shouldSuspend(99), false);
  assert.equal(shouldSuspend(20), false);
  const recorded: number[] = [];
  const baitKeys = createIdentity();
  const bait = await handleBait({
    identity: baitKeys,
    tokenKey: createIdentity(),
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return null;
    },
    async saveLive() {},
    async loadLive() {
      return null;
    },
    async audit() {},
    async record(_session, _type, weight) {
      recorded.push(weight);
    },
    async runtimePrePlaintext() {
      return Buffer.from('runtime');
    },
  }, 'team', 'prod', 'READY\nabc\nlicense-key\nhttp://loader-backup.invalid\n', 'lic');
  assert.equal(recorded[0], 100);
  assert.equal(bait, null);
  const honest = await handleBait({
    identity: baitKeys,
    tokenKey: createIdentity(),
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return null;
    },
    async saveLive() {},
    async loadLive() {
      return null;
    },
    async audit() {},
    async record() {},
    async runtimePrePlaintext() {
      return Buffer.from('runtime');
    },
  }, 'team', 'prod', 'READY\nabc\nlicense-key\n', 'lic');
  assert.equal(honest?.subarray(4, 11).toString(), 'runtime');
  assert.equal(honest?.length, 4 + 7 + 64);
  assert.equal(verifyBytes(baitKeys.publicKey, Buffer.from('runtime'), honest!.subarray(11)), true);
  const flipped = Buffer.from(honest!);
  flipped[4] ^= 0xff;
  assert.equal(verifyBytes(baitKeys.publicKey, flipped.subarray(4, 11), flipped.subarray(11)), false);
  assert.equal(evidenceDenies('check-a'), false);
  assert.equal(evidenceDenies('check-a\njdwp=false agent=false verify=true instrument=false listen=false frames=false'), false);
  assert.equal(evidenceDenies('jdwp=true'), false);
  assert.equal(evidenceDenies('listen=true'), true);
  assert.equal(evidenceDenies('instrument=true'), true);
  assert.equal(evidenceDenies('verify=false'), true);
  assert.equal(evidenceDenies('mac=mismatch'), true);
  assert.equal(evidenceDenies('trace=true'), true);
  assert.equal(evidenceDenies('trace=false'), false);
});

test('valid heartbeat stays running until the license is revoked', async () => {
  const keys = createIdentity();
  const opened = openSession({
    id: 'hb',
    hwid: 'hw',
    os: 'linux',
    windowsAllowed: true,
    kSession: Buffer.alloc(32, 1),
    kNative: Buffer.alloc(32, 2),
    catalog: catalog(),
    tokenKey: keys.privateKey,
    licenseId: 'lic',
  });
  let cursor = opened.result;
  while (cursor.token && opened.session.state !== 'NativeDelivery') {
    cursor = advance(opened.session, keys.privateKey, keys.publicKey, cursor.token);
  }
  assert.equal(opened.session.state, 'NativeDelivery');
  const imageToken = cursor.token;
  assert.ok(imageToken);
  const early = await heartbeatDeps(keys, opened.session);
  const before = await handleSeraphimHeartbeat(early, opened.session.id, imageToken, true);
  assert.equal(before.state, 'Terminal');
  opened.session.state = 'NativeDelivery';
  const frame = Buffer.alloc(160);
  frame.write('SRPH');
  frame[4] = 1;
  frame.writeUInt16BE(64, 6);
  frame.writeUInt32BE(64, 8);
  frame.writeUInt32BE(64, 12);
  frame.writeUInt32BE(128, 16);
  frame.writeUInt32BE(32, 20);
  frame.fill(0xcd, 64, 128);
  const linux = opened.session.catalog.find((item) => item.kind === 'NATIVE_LINUX');
  assert.ok(linux);
  linux.plaintext = frame;
  const digest = prologueDigest(opened.session);
  assert.ok(digest);
  const eph = createEphemeral();
  const hello = Buffer.concat([
    Buffer.from('NHLO'),
    eph.publicRaw,
    Buffer.from([(imageToken.length >> 8) & 0xff, imageToken.length & 0xff]),
    Buffer.from(imageToken),
    digest,
    Buffer.from([0]),
  ]);
  assert.equal(handleNativeHello(opened.session, keys, keys, Buffer.concat([
    Buffer.from('NHLO'),
    eph.publicRaw,
    Buffer.from([(imageToken.length >> 8) & 0xff, imageToken.length & 0xff]),
    Buffer.from(imageToken),
  ])), null);
  opened.session.seen = [];
  opened.session.nativeFault = undefined;
  assert.ok(handleNativeHello(opened.session, keys, keys, hello));
  assert.equal(handleNativeHello(opened.session, keys, keys, hello), null);
  const requestCounter = counterFromToken(imageToken);
  const attest = { digest, sample: 0 };
  const first = await handleSeraphimHeartbeat(early, opened.session.id, imageToken, true, attest);
  assert.equal(first.state, 'Running');
  assert.equal(first.directive, 'continue');
  assert.equal(typeof first.token, 'string');
  const wire = encodeStageReply({
    state: String(first.state),
    directive: 'continue',
    token: typeof first.token === 'string' ? first.token : null,
    className: null,
    payload: null,
  }, opened.session.kSession, requestCounter ?? -1);
  assert.equal(readStageReply(wire, opened.session.kSession, requestCounter ?? -1)?.token, first.token);
  assert.equal(readStageReply(wire, opened.session.kSession, opened.session.counter), null);
  const second = await handleSeraphimHeartbeat(early, opened.session.id, String(first.token), true, attest);
  assert.equal(second.state, 'Running');
  assert.equal(second.directive, 'continue');
  const replay = await handleSeraphimHeartbeat(early, opened.session.id, imageToken, true, attest);
  assert.equal(replay.state, 'Terminal');
  opened.session.risk = 100;
  const scored = await handleSeraphimHeartbeat(early, opened.session.id, String(second.token), true, attest);
  assert.equal(scored.directive, 'disable');
  assert.equal(scored.state, 'Revoked');
});

test('debugger evidence and a patched prologue get no further material', async () => {
  const keys = createIdentity();
  const opened = openSession({
    id: 'gate',
    hwid: 'hw',
    os: 'windows',
    windowsAllowed: true,
    kSession: Buffer.alloc(32, 3),
    kNative: Buffer.alloc(32, 4),
    catalog: catalog(),
    tokenKey: keys.privateKey,
  });
  const deps = heartbeatDeps(keys, opened.session);
  const denied = await handleStage(deps, opened.session.id, opened.result.token as string, undefined, 'listen=true');
  assert.equal(denied.state, 'Terminal');
  assert.equal(denied.className, null);
  assert.equal(opened.session.risk, 100);
  const frame = Buffer.alloc(160);
  frame.write('SRPH');
  frame[4] = 1;
  frame.writeUInt16BE(64, 6);
  frame.writeUInt32BE(64, 8);
  frame.writeUInt32BE(64, 12);
  frame.writeUInt32BE(128, 16);
  frame.writeUInt32BE(32, 20);
  frame.fill(0xab, 64, 128);
  const windows = opened.session.catalog.find((item) => item.kind === 'NATIVE_WINDOWS');
  assert.ok(windows);
  windows.plaintext = frame;
  opened.session.state = 'NativeDelivery';
  opened.session.counter = 4;
  opened.session.seen = [];
  const imageToken = issueToken(keys.privateKey, { sessionId: opened.session.id, stage: 'NativeDelivery', counter: 4, hwid: 'hw' });
  const eph = createEphemeral();
  const bad = Buffer.concat([
    Buffer.from('NHLO'),
    eph.publicRaw,
    Buffer.from([(imageToken.length >> 8) & 0xff, imageToken.length & 0xff]),
    Buffer.from(imageToken),
    Buffer.alloc(32, 1),
    Buffer.from([1]),
  ]);
  assert.equal(prologueDigest(opened.session)?.equals(Buffer.alloc(32, 1)), false);
  assert.equal(handleNativeHello(opened.session, keys, keys, bad), null);
  assert.equal(opened.session.nativeFault, 'debugger');
});

test('a stale lease, a bad prologue sample, and a mismatched image mac stop delivery', async () => {
  const keys = createIdentity();
  const opened = openSession({
    id: 'live',
    hwid: 'hw',
    os: 'windows',
    windowsAllowed: true,
    kSession: Buffer.alloc(32, 5),
    kNative: Buffer.alloc(32, 6),
    catalog: catalog(),
    tokenKey: keys.privateKey,
    licenseId: 'lic-live',
  });
  const frame = Buffer.alloc(160);
  frame.write('SRPH');
  frame[4] = 1;
  frame.writeUInt16BE(64, 6);
  frame.writeUInt32BE(64, 8);
  frame.writeUInt32BE(64, 12);
  frame.writeUInt32BE(128, 16);
  frame.writeUInt32BE(32, 20);
  frame.fill(0x11, 64, 128);
  const windows = opened.session.catalog.find((item) => item.kind === 'NATIVE_WINDOWS');
  assert.ok(windows);
  windows.plaintext = frame;
  opened.session.state = 'Running';
  opened.session.leaseAt = Date.now();
  const token = issueToken(keys.privateKey, { sessionId: opened.session.id, stage: 'Running', counter: opened.session.counter, hwid: 'hw' });
  const deps = heartbeatDeps(keys, opened.session);
  const digest = prologueDigest(opened.session);
  assert.ok(digest);
  const clean = await handleSeraphimHeartbeat(deps, opened.session.id, token, true, { digest, sample: 0 });
  assert.equal(clean.state, 'Running');
  const lateToken = String(clean.token);
  opened.session.leaseAt = Date.now() - 31_000;
  const late = await handleSeraphimHeartbeat(deps, opened.session.id, lateToken, true, { digest, sample: 0 });
  assert.equal(late.state, 'Revoked');
  assert.equal(opened.session.risk, 100);
  opened.session.state = 'Running';
  opened.session.risk = 0;
  opened.session.leaseAt = Date.now();
  opened.session.counter += 1;
  const next = issueToken(keys.privateKey, { sessionId: opened.session.id, stage: 'Running', counter: opened.session.counter, hwid: 'hw' });
  const dirty = await handleSeraphimHeartbeat(deps, opened.session.id, next, true, { digest, sample: 1 });
  assert.equal(dirty.directive, 'disable');
  const jar = storeClass('com.example.A', Buffer.from([0xca, 0xfe, 0xba, 0xbe, 1, 2, 3, 4]));
  const material = runtimeMaterial(jar);
  assert.ok(material && material.length > 8);
  opened.session.state = 'RuntimePost';
  opened.session.runtimeMaterial = material;
  opened.session.nonceS = Buffer.alloc(32, 9);
  opened.session.counter += 1;
  const stageToken = issueToken(keys.privateKey, { sessionId: opened.session.id, stage: 'RuntimePost', counter: opened.session.counter, hwid: 'hw' });
  const mac = runtimeMac(opened.session.kSession, opened.session.nonceS, material).toString('base64');
  assert.ok(macFrom(`native-entry\nmac=${mac}`)?.equals(runtimeMac(opened.session.kSession, opened.session.nonceS, material)));
  const released = await handleStage(deps, opened.session.id, stageToken, 'RuntimePost', `native-entry\nmac=${mac}`);
  assert.notEqual(released.state, 'Terminal');
  opened.session.state = 'RuntimePost';
  opened.session.counter += 1;
  const badToken = issueToken(keys.privateKey, { sessionId: opened.session.id, stage: 'RuntimePost', counter: opened.session.counter, hwid: 'hw' });
  const blocked = await handleStage(deps, opened.session.id, badToken, 'RuntimePost', 'native-entry\nmac=mismatch');
  assert.equal(blocked.state, 'Terminal');
  let suspended = false;
  const prior = openSession({
    id: 'prior',
    hwid: 'hw',
    os: 'linux',
    windowsAllowed: false,
    kSession: Buffer.alloc(32, 7),
    kNative: Buffer.alloc(32, 8),
    catalog: catalog(),
    tokenKey: keys.privateKey,
    licenseId: 'lic-live',
  }).session;
  prior.state = 'Running';
  prior.leaseAt = Date.now() - 31_000;
  const helloDeps: SeraphimDeps = {
    ...deps,
    async verify() {
      return suspended ? { valid: false, status: 'SUSPENDED' } : { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return { licenseId: 'lic-live', releaseId: 'rel', windowsAllowed: false, catalog: catalog() };
    },
    async loadLease() {
      return prior;
    },
    async record(session, type, weight) {
      session.risk += weight;
      if (type === 'heartbeat-lease') suspended = true;
    },
    async runtimePrePlaintext() {
      return null;
    },
  };
  const { createEphemeral } = await import('../control-plane/apps/web/src/lib/seraphim/crypto.ts');
  const eph = createEphemeral();
  const hello = await handleHello(helloDeps, {
    teamId: 'team',
    ver: 3,
    productId: 'prod',
    licenseKey: 'lic',
    ephPubC: eph.publicRaw.toString('base64'),
    nonceC: Buffer.alloc(32, 4).toString('base64'),
    strongHwid: 'hw',
    weakHash: 'weak',
    os: 'linux',
  });
  assert.equal(hello.token, null);
  assert.equal(suspended, true);
});

function storeClass(name: string, body: Buffer): Buffer {
  const named = Buffer.from(`${name.replaceAll('.', '/')}.class`);
  const local = Buffer.alloc(30 + named.length);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt32LE(body.length, 18);
  local.writeUInt32LE(body.length, 22);
  local.writeUInt16LE(named.length, 26);
  named.copy(local, 30);
  const central = Buffer.alloc(46 + named.length);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt32LE(body.length, 20);
  central.writeUInt32LE(body.length, 24);
  central.writeUInt16LE(named.length, 28);
  named.copy(central, 46);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(local.length + body.length, 16);
  return Buffer.concat([local, body, central, end]);
}

test('probe fields score once and a sealed session hides class bytes', async () => {
  const keys = createIdentity();
  const opened = openSession({
    id: 'score',
    hwid: 'hw',
    os: 'linux',
    windowsAllowed: false,
    kSession: Buffer.alloc(32, 7),
    kNative: Buffer.alloc(32, 8),
    catalog: catalog(),
    tokenKey: keys.privateKey,
  });
  opened.session.preloaderSha256 = 'ab'.repeat(32);
  opened.session.catalog[0].plaintext = Buffer.from('CLASSBYTES-MARKER-NOT-IN-REDIS');
  const sealed = sealLive(opened.session);
  assert.equal(sealed.includes('CLASSBYTES-MARKER-NOT-IN-REDIS'), false);
  assert.equal(sealed.includes(opened.session.kSession.toString('base64')), false);
  assert.equal(sealed.startsWith('{'), false);
  const restored = openLive(sealed);
  assert.equal(restored.catalog[0].plaintext.length, 0);
  assert.equal(restored.kSession.equals(opened.session.kSession), true);
  assert.equal(restored.catalog[0].name, opened.session.catalog[0].name);
  const notes: string[] = [];
  const deps = heartbeatDeps(keys, opened.session);
  deps.record = async (session, type, weight) => {
    notes.push(`${type}:${weight}`);
    session.risk += weight;
  };
  const evidence = `attached=true dump=true gc=true sha256=${'cd'.repeat(32)}`;
  await handleStage(deps, opened.session.id, String(opened.result.token), undefined, evidence);
  assert.deepEqual(notes, ['runtime-args:10', 'dump-flag:10', 'gc-flag:5', 'preloader-digest:100']);
  notes.length = 0;
  const again = issueToken(keys.privateKey, {
    sessionId: opened.session.id,
    stage: opened.session.state,
    counter: opened.session.counter,
    hwid: 'hw',
  });
  await handleStage(deps, opened.session.id, again, undefined, evidence);
  assert.deepEqual(notes, []);
});

function heartbeatDeps(keys: ReturnType<typeof createIdentity>, session: { id: string }): SeraphimDeps {
  const live = new Map<string, unknown>([[session.id, session]]);
  return {
    identity: keys,
    tokenKey: keys,
    async verify() {
      return { valid: true, status: 'VALID' };
    },
    async loadRelease() {
      return null;
    },
    async saveLive(next) {
      live.set(next.id, next);
    },
    async loadLive(id) {
      return (live.get(id) as never) ?? null;
    },
    async audit() {},
    async record(next, _type, weight) {
      next.risk += weight;
    },
    async runtimePrePlaintext() {
      return null;
    },
  };
}
