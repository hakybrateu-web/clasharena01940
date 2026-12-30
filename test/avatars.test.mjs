// Avatar regressions use generated mock image bytes and a fake CDN transport.
// They verify the server pipeline only; they are not real TikTok LIVE tests.

import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import sharp from 'sharp';

const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'svv-avatars-'));
process.env.DATA_DIR = DATA_DIR;

const {
  avatarExists, cacheAvatar, clientAvatarUrl, extractAvatarDetails, extractAvatarUrl,
  isPublicAvatarIp, isTrustedAvatarUrl,
} = await import('../server/avatars.js');
const {
  avatarDiagnosticsView, recordAvatarExtraction, updateAvatarDiagnostic,
} = await import('../server/avatar-diagnostics.js');
const { GameServer } = await import('../server/game.js');
const { testConfig } = await import('./helpers.mjs');

const CDN = 'https://p16-sign-sg.tiktokcdn.com/avatar-test';
const png = await sharp({
  create: { width: 320, height: 180, channels: 3, background: { r: 190, g: 35, b: 55 } },
}).png().toBuffer();

function mockFetch(t, implementation) {
  const original = globalThis.fetch;
  globalThis.fetch = implementation;
  t.after(() => { globalThis.fetch = original; });
}

function imageResponse(body = png, type = 'image/png') {
  return new Response(body, { status: 200, headers: { 'content-type': type } });
}

function headlessGame(t) {
  const game = new GameServer(testConfig(), { headless: true, skipRestore: true });
  game.persist = () => {};
  t.after(() => game.destroy());
  return game;
}

test('ImageModel selection uses declared resolution and observed URL shapes', () => {
  const selected = extractAvatarUrl({
    profilePictureUrl: 'https://img.example/flat.jpg',
    avatarThumb: { urlList: ['https://img.example/thumb.jpg'], width: 50, height: 50 },
    avatarMedium: { mUrls: ['https://img.example/medium.jpg'], width: 200, height: 200 },
    avatarLarge: { urlList: ['https://img.example/large.jpg'], width: 100, height: 100 },
  });
  assert.equal(selected, 'https://img.example/large.jpg');
  assert.equal(extractAvatarUrl({ avatarLarge: { openWebUrl: 'https://img.example/open.jpg' } }), 'https://img.example/open.jpg');
  assert.equal(extractAvatarUrl({ avatarLarge: { uri: 'https://img.example/uri.jpg' } }), 'https://img.example/uri.jpg');
  assert.equal(extractAvatarUrl({ avatarUrl: 'https://img.example/normalized.jpg' }), 'https://img.example/normalized.jpg');
  assert.equal(extractAvatarUrl({ avatarLarge: { urlList: ['https://img.example/photo.heic'] } }), 'https://img.example/photo.heic');
  const legacyDetails = extractAvatarDetails({
    userDetails: { profilePictureUrls: 'https://p19-sign.tiktokcdn-us.com/avatar/legacy.jpg?signature=secret' },
  });
  assert.equal(legacyDetails.url, 'https://p19-sign.tiktokcdn-us.com/avatar/legacy.jpg?signature=secret');
  assert.equal(legacyDetails.field, 'userDetails.profilePictureUrls');
  assert.equal(legacyDetails.hostAllowed, true);
  assert.equal(isTrustedAvatarUrl('https://p16-common-sign.tiktokcdn-us.com/avatar.jpg'), true);
  assert.equal(isTrustedAvatarUrl('https://p16-sign-sg.tiktokcdn.com:8443/avatar.jpg'), false);
  assert.equal(isTrustedAvatarUrl('https://p16-sign-sg.tiktokcdn.com:443/avatar.jpg'), true);
  assert.equal(extractAvatarUrl({
    userDetails: { avatarLarger: { mUrls: ['https://img.example/larger-legacy.jpg'] } },
  }), 'https://img.example/larger-legacy.jpg');
  assert.equal(extractAvatarUrl({
    profilePicture: { profilePictureUrls: [{ urlList: ['https://img.example/nested.jpg'] }] },
  }), 'https://img.example/nested.jpg');
  assert.equal(isPublicAvatarIp('23.44.175.13'), true);
  assert.equal(isPublicAvatarIp('127.0.0.1'), false);
  assert.equal(isPublicAvatarIp('10.0.0.1'), false);
  assert.equal(isPublicAvatarIp('::1'), false);
  assert.equal(isPublicAvatarIp('::ffff:127.0.0.1'), false);
  assert.equal(isPublicAvatarIp('::127.0.0.1'), false);
  assert.equal(isPublicAvatarIp('::ffff:10.0.0.1'), false);
  assert.equal(isPublicAvatarIp('fd00::1'), false);
  assert.equal(isPublicAvatarIp('fe80::1'), false);
  assert.equal(isPublicAvatarIp('2002:7f00:1::'), false);
  assert.equal(isPublicAvatarIp('2606:4700:4700::1111'), true);
});

test('cache rejects arbitrary origins before making a request', async (t) => {
  let calls = 0;
  mockFetch(t, async () => { calls++; return imageResponse(); });
  assert.equal(isTrustedAvatarUrl('https://example.com/avatar.jpg'), false);
  assert.equal(isTrustedAvatarUrl('http://p16-sign-sg.tiktokcdn.com/avatar.jpg'), false);
  assert.equal(isTrustedAvatarUrl('https://p16-sign-sg.tiktokcdn.com.evil.example/avatar.jpg'), false);
  assert.equal(await cacheAvatar('untrusted-user', 'https://example.com/avatar.jpg'), null);
  assert.equal(clientAvatarUrl({ avatarFile: 'https://example.com/avatar.jpg' }), null);
  assert.equal(clientAvatarUrl({ avatarFile: '/avatars/safe.webp' }), '/avatars/safe.webp');
  assert.equal(calls, 0);
});

test('cache resizes once, coalesces duplicates, and reuses refreshed signatures', async (t) => {
  let calls = 0;
  mockFetch(t, async () => { calls++; return imageResponse(); });
  const first = `${CDN}/one.png?signature=one`;
  const [a, b] = await Promise.all([cacheAvatar('cache-1', first), cacheAvatar('cache-1', first)]);
  assert.equal(a, b);
  assert.match(a, /^\/avatars\/cache-1-[a-f0-9]{16}\.webp$/);
  assert.equal(calls, 1);
  const sameImageNewSignature = await cacheAvatar('cache-1', `${CDN}/one.png?signature=two`);
  assert.equal(sameImageNewSignature, a);
  assert.equal(calls, 1);
  const file = path.join(DATA_DIR, 'avatars', path.basename(a));
  const metadata = await sharp(file).metadata();
  assert.equal(metadata.width, 128);
  assert.equal(metadata.height, 128);
  assert.equal(metadata.format, 'webp');
  assert.equal(avatarExists('cache-1', first), a);
});

test('a different image path refreshes the cache without a stale response', async (t) => {
  let calls = 0;
  mockFetch(t, async () => { calls++; return imageResponse(); });
  const oldPath = await cacheAvatar('cache-2', `${CDN}/old.png`);
  const newPath = await cacheAvatar('cache-2', `${CDN}/new.png`);
  assert.notEqual(oldPath, newPath);
  assert.equal(calls, 2);
  assert.equal(avatarExists('cache-2', `${CDN}/new.png`), newPath);
});

test('avatar lookup does not confuse hyphenated user IDs', () => {
  const dir = path.join(DATA_DIR, 'avatars');
  const own = 'owner-0123456789abcdef.webp';
  const other = 'owner-child-fedcba9876543210.webp';
  fs.writeFileSync(path.join(dir, own), png);
  fs.writeFileSync(path.join(dir, other), png);
  const now = Date.now() / 1000;
  fs.utimesSync(path.join(dir, own), now, now);
  fs.utimesSync(path.join(dir, other), now - 10, now - 10);
  assert.equal(avatarExists('owner'), `/avatars/${own}`);
  assert.equal(avatarExists('owner-child'), `/avatars/${other}`);
});

test('an older in-flight response cannot overwrite a newer photo', async (t) => {
  const gates = new Map();
  mockFetch(t, async (url) => {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    gates.set(url, release);
    await gate;
    return imageResponse();
  });
  const oldUrl = `${CDN}/race-old.png`;
  const newUrl = `${CDN}/race-new.png`;
  const oldRequest = cacheAvatar('race-user', oldUrl);
  const newRequest = cacheAvatar('race-user', newUrl);
  await new Promise((resolve) => setTimeout(resolve, 30));
  gates.get(newUrl)?.();
  const newPath = await newRequest;
  gates.get(oldUrl)?.();
  const oldResult = await oldRequest;
  assert.ok(newPath);
  assert.equal(oldResult, null);
  assert.equal(avatarExists('race-user', newUrl), newPath);
  assert.equal(avatarExists('race-user', oldUrl), null);
  const diagnostic = avatarDiagnosticsView().find((item) => item.key === 'race-user');
  assert.equal(diagnostic.avatarPath, newPath);
  assert.equal(diagnostic.stage, 'saved');
});

test('invalid image bytes return null and never create a cache file', async (t) => {
  mockFetch(t, async () => imageResponse(Buffer.from('not an image'), 'image/png'));
  const result = await cacheAvatar('cache-bad', `${CDN}/broken.png`);
  assert.equal(result, null);
  assert.equal(avatarExists('cache-bad'), null);
});

test('download concurrency is bounded while queued requests still finish', async (t) => {
  let calls = 0;
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  mockFetch(t, async () => {
    calls++;
    await gate;
    return imageResponse();
  });
  const requests = Array.from({ length: 8 }, (_, i) => cacheAvatar(`concurrent-${i}`, `${CDN}/concurrent-${i}.png`));
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(calls, 4, 'only four downloads may be active at once');
  release();
  const results = await Promise.all(requests);
  assert.ok(results.every(Boolean));
  assert.equal(calls, 8);
});

test('native transport pins the validated IP and preserves CDN TLS identity', async (t) => {
  const originalLookup = dns.lookup;
  const originalRequest = https.request;
  let optionsSeen;
  dns.lookup = async () => [{ address: '23.44.175.13', family: 4 }];
  https.request = (options, onResponse) => {
    optionsSeen = options;
    const req = new EventEmitter();
    req.setTimeout = () => req;
    req.destroy = (error) => { if (error) queueMicrotask(() => req.emit('error', error)); };
    req.end = () => {
      queueMicrotask(() => {
        const response = new EventEmitter();
        response.statusCode = 200;
        response.headers = { 'content-type': 'image/png' };
        response.resume = () => {};
        onResponse(response);
        response.emit('data', png);
        response.emit('end');
      });
    };
    return req;
  };
  t.after(() => {
    dns.lookup = originalLookup;
    https.request = originalRequest;
  });

  const result = await cacheAvatar('pinned-transport', `${CDN}/pinned.png?signature=private`);
  assert.ok(result);
  assert.equal(optionsSeen.hostname, '23.44.175.13');
  assert.equal(optionsSeen.servername, 'p16-sign-sg.tiktokcdn.com');
  assert.equal(optionsSeen.headers.Host, 'p16-sign-sg.tiktokcdn.com');
  assert.equal(optionsSeen.port, 443);
  assert.equal(optionsSeen.agent, false);
  assert.equal(optionsSeen.rejectUnauthorized, true);
  assert.ok(!JSON.stringify(avatarDiagnosticsView().find((item) => item.key === 'pinned-transport')).includes('private'));
});

test('real player avatar survives join, leaderboard, snapshot and persistence', async (t) => {
  mockFetch(t, async () => imageResponse());
  const game = new GameServer(testConfig(), { skipRestore: true });
  const emitted = [];
  game.attachIo({ emit: (event, payload) => emitted.push({ event, payload }) });
  t.after(() => game.destroy());
  const avatarUrl = `${CDN}/player.png`;
  game.ingest({
    kind: 'join', sim: false,
    user: { userId: 'persist-avatar', uniqueId: 'realviewer', nickname: 'Real Viewer', avatarUrl },
  });
  const player = game.players.get('persist-avatar');
  assert.equal(player.avatarUrl, avatarUrl);
  assert.equal(player.avatarFile, null, 'remote CDN URL is not sent for a second browser download');
  for (let i = 0; i < 30 && !player.avatarFile; i++) await new Promise((resolve) => setTimeout(resolve, 10));
  assert.ok(player.avatarFile, 'mock CDN image should be cached');
  const avatar = player.avatarFile;
  const events = emitted.flatMap((item) => item.event === 'e' ? item.payload : []);
  const avatarEvent = events.find((event) => event.t === 'pavatar');
  assert.equal(avatarEvent.avatar, avatar);
  assert.equal(avatarEvent.name, 'Real Viewer');
  const leaderboard = events.find((event) => event.t === 'lb' && event.rows[0].avatar === avatar);
  assert.ok(leaderboard, 'leaderboard should be refreshed after the cache completes');
  game.broadcastSnapshot();
  const snapshot = emitted.filter((item) => item.event === 's').at(-1)?.payload;
  assert.ok(snapshot);
  assert.equal(snapshot.ps[0][7], avatar);
  assert.equal(snapshot.ps[0][8], 'Real Viewer');
  assert.equal(snapshot.ps[0][10], player.team);

  player.level = 7;
  player.team = 'blue';
  game.persist();
  const restored = new GameServer(testConfig(), { headless: true });
  t.after(() => restored.destroy());
  const restoredPlayer = restored.players.get('persist-avatar');
  assert.ok(restoredPlayer);
  assert.equal(restoredPlayer.avatarUrl, avatarUrl);
  assert.equal(restoredPlayer.avatarFile, avatar);
  assert.equal(restoredPlayer.level, 7);
  assert.equal(restoredPlayer.team, 'blue');
});

test('kill, gift, switch and respawn events carry the same cached avatar', async (t) => {
  const game = headlessGame(t);
  game.ingest({ kind: 'join', sim: true, user: { userId: 'event-avatar', uniqueId: 'viewer', nickname: 'Viewer' } });
  const player = game.players.get('event-avatar');
  player.avatarFile = '/avatars/event-avatar-test.webp';
  player.avatarUrl = `${CDN}/event.png`;
  player.avatarCachedUrl = player.avatarUrl;
  game._events.length = 0;
  game.ingest({ kind: 'gift', sim: true, user: { userId: player.userId }, giftName: 'Rose', diamondCount: 1, giftType: 2, repeatCount: 1, repeatEnd: true });
  assert.equal(game._events.find((event) => event.t === 'gift').avatar, player.avatarFile);
  player.lastSwitchAt = 0;
  game.ingest({ kind: 'chat', sim: true, user: { userId: player.userId }, comment: 'vucic' });
  assert.equal(game._events.find((event) => event.t === 'switch').avatar, player.avatarFile);
  const { applyDamage } = await import('../server/combat.js');
  game.match.phase = 'fighting';
  player.alive = true;
  player.active = true;
  player.invulnerableUntil = 0;
  const attacker = [...game.players.values()].find((p) => p.id !== player.id && p.team !== player.team);
  if (!attacker) {
    game.ingest({ kind: 'join', sim: true, user: { userId: 'event-attacker', uniqueId: 'attacker', nickname: 'Attacker' } });
  }
  const other = [...game.players.values()].find((p) => p.id !== player.id && p.team !== player.team);
  applyDamage(game, other, player, player.hp + 1, { ignoreSpawnProtection: true });
  assert.equal(game._events.find((event) => event.t === 'kill').avatar, player.avatarFile);
  player.alive = false;
  player.respawnAt = game.now - 1;
  game.match.phase = 'fighting';
  const { combatTick } = await import('../server/combat.js');
  combatTick(game);
  assert.equal(game._events.find((event) => event.t === 'respawn').avatar, player.avatarFile);
});

test('download diagnostics preserve HTTP status and redact signed URLs', async (t) => {
  const id = 'diag-http';
  const signed = `${CDN}/http-error.png?x-signature=do-not-store`;
  mockFetch(t, async () => new Response('denied', {
    status: 403, headers: { 'content-type': 'text/html; charset=utf-8' },
  }));
  assert.equal(await cacheAvatar(id, signed), null);
  const record = avatarDiagnosticsView().find((item) => item.key === id);
  assert.ok(record);
  assert.equal(record.httpStatus, 403);
  assert.equal(record.contentType, 'text/html');
  assert.match(record.lastError, /HTTP 403/);
  assert.equal(record.downloadStarted, true);
  assert.ok(!JSON.stringify(record).includes('do-not-store'));
  assert.ok(!JSON.stringify(record).includes(signed));
});

test('HTTP failures start the avatar failure backoff', async (t) => {
  let calls = 0;
  mockFetch(t, async () => {
    calls++;
    return new Response('denied', { status: 403, headers: { 'content-type': 'text/html' } });
  });
  const id = 'diag-backoff';
  const url = `${CDN}/backoff.png`;
  assert.equal(await cacheAvatar(id, url), null);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(await cacheAvatar(id, url), null);
  assert.equal(calls, 1);
  const record = avatarDiagnosticsView().find((item) => item.key === id);
  assert.equal(record.stage, 'backoff');
  assert.match(record.lastError, /HTTP 403/);
  assert.equal(await cacheAvatar(id, url, { ignoreFailureBackoff: true }), null);
  assert.equal(calls, 2, 'an explicit game retry must bypass duplicate-event backoff');
});

test('Sharp failures are visible instead of silently becoming initials', async (t) => {
  const id = 'diag-sharp';
  mockFetch(t, async () => imageResponse(Buffer.from('not an image'), 'image/png'));
  assert.equal(await cacheAvatar(id, `${CDN}/sharp-error.png`), null);
  const record = avatarDiagnosticsView().find((item) => item.key === id);
  assert.ok(record);
  assert.equal(record.httpStatus, 200);
  assert.equal(record.contentType, 'image/png');
  assert.equal(record.sharpConverted, false);
  assert.equal(record.webpSaved, false);
  assert.match(record.lastError, /image conversion failed/i);
});

test('an untrusted redirect is rejected before another request', async (t) => {
  let calls = 0;
  mockFetch(t, async () => {
    calls++;
    return new Response(null, {
      status: 302, headers: { location: 'https://example.com/private.jpg' },
    });
  });
  assert.equal(await cacheAvatar('diag-redirect', `${CDN}/redirect.png`), null);
  assert.equal(calls, 1);
  const record = avatarDiagnosticsView().find((item) => item.key === 'diag-redirect');
  assert.ok(record);
  assert.equal(record.httpStatus, 302);
  assert.equal(record.hostAllowed, false);
  assert.match(record.lastError, /untrusted/i);
});

test('a non-redirect 3xx response is not followed', async (t) => {
  let calls = 0;
  mockFetch(t, async () => {
    calls++;
    return new Response(null, {
      status: 304,
      headers: { location: `${CDN}/must-not-be-requested.png` },
    });
  });
  assert.equal(await cacheAvatar('diag-304', `${CDN}/not-modified.png`), null);
  assert.equal(calls, 1);
  const record = avatarDiagnosticsView().find((item) => item.key === 'diag-304');
  assert.match(record?.lastError || '', /unsupported HTTP 304/);
});

test('a missing restored WebP is downloaded again instead of reusing a stale path', async (t) => {
  let calls = 0;
  mockFetch(t, async () => { calls++; return imageResponse(); });
  const game = new GameServer(testConfig(), { headless: true, skipRestore: true });
  t.after(() => game.destroy());
  const userId = 'restore-missing-avatar';
  const avatarUrl = `${CDN}/restore.png`;
  const stale = '/avatars/restore-missing-avatar-0123456789abcdef.webp';
  assert.equal(game._restorePlayer(userId, {
    uniqueId: 'restored-viewer', nickname: 'Restored Viewer', team: 'blue',
    avatarUrl, avatarFile: stale,
  }), true);
  assert.equal(game.players.get(userId).avatarFile, null);
  game.handleJoin({
    kind: 'join', sim: false,
    user: { userId, uniqueId: 'restored-viewer', nickname: 'Restored Viewer', avatarUrl },
  });
  for (let i = 0; i < 50 && !game.players.get(userId).avatarFile; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  const player = game.players.get(userId);
  assert.ok(player.avatarFile, 'the real event should repair the missing cache entry');
  assert.notEqual(player.avatarFile, stale);
  assert.equal(calls, 1);
});

test('restored local avatar paths require an owned existing file', (t) => {
  const game = headlessGame(t);
  const foreign = '/avatars/other-owner-0123456789abcdef.webp';
  fs.writeFileSync(path.join(DATA_DIR, 'avatars', path.basename(foreign)), png);
  assert.equal(game._restorePlayer('restore-no-source', {
    uniqueId: 'restore-no-source', avatarUrl: null, avatarFile: foreign,
  }), true);
  assert.equal(game.players.get('restore-no-source').avatarFile, null);

  assert.equal(game._restorePlayer('restore-missing-local', {
    uniqueId: 'restore-missing-local',
    avatarUrl: 'data:image/png;base64,AAAA',
    avatarFile: '/avatars/restore-missing-local-0123456789abcdef.webp',
  }), true);
  assert.equal(game.players.get('restore-missing-local').avatarFile, null);
});

test('empty later avatar payloads preserve previously extracted diagnostics', () => {
  const id = 'preserve-avatar-diagnostics';
  const first = { userId: id, uniqueId: 'handle', avatarLarge: { url: 'https://p16-sign-sg.tiktokcdn.com/a.jpg' } };
  const later = { userId: id, uniqueId: 'handle', avatarLarge: {} };
  recordAvatarExtraction(first, extractAvatarDetails(first));
  recordAvatarExtraction(later, extractAvatarDetails(later));
  const record = avatarDiagnosticsView().find((item) => item.key === id);
  assert.equal(record.username, 'handle');
  assert.equal(record.avatarFieldDetected, 'avatarLarge');
  assert.equal(record.urlExtracted, true);
  assert.equal(record.host, 'p16-sign-sg.tiktokcdn.com');
});

test('simulated viewers do not create real avatar diagnostics', (t) => {
  const game = headlessGame(t);
  const userId = 'sim-diagnostics-must-stay-real-separate';
  game.handleJoin({
    kind: 'join', sim: true,
    user: { userId, uniqueId: 'sim-viewer', nickname: 'SIM Viewer' },
  });
  assert.equal(avatarDiagnosticsView().some((item) => item.key === userId), false);
});

test('later viewer events do not reset a completed avatar diagnostic stage', () => {
  const userId = 'diag-stage-preservation';
  const user = {
    userId, uniqueId: 'stage-viewer', nickname: 'Stage Viewer',
    avatarUrl: `${CDN}/stage.png`,
  };
  const details = extractAvatarDetails(user);
  recordAvatarExtraction(user, details);
  updateAvatarDiagnostic(userId, { stage: 'saved', status: 'saved', webpSaved: true });
  recordAvatarExtraction(user, details);
  let record = avatarDiagnosticsView().find((item) => item.key === userId);
  assert.equal(record.stage, 'saved');
  assert.equal(record.status, 'saved');
  assert.equal(record.webpSaved, true);
  recordAvatarExtraction(
    { userId, uniqueId: 'stage-viewer', nickname: 'Stage Viewer' },
    { url: null, hasAvatarField: false, receivedFields: [] },
  );
  record = avatarDiagnosticsView().find((item) => item.key === userId);
  assert.equal(record.stage, 'saved');
  assert.equal(record.webpSaved, true);
});
