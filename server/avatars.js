// ------------------------------------------------------------------
// avatars.js - validated TikTok profile-picture download and disk cache.
//
// The connector supplies temporary, signed CDN URLs.  The browser never
// needs to fetch those URLs (and therefore does not need CDN CORS access):
// the server downloads a bounded original, resizes it to a small WebP, and
// serves that same-origin copy.  Content-hashed filenames let a changed
// profile URL replace an old cache entry without a stale-image race.
// ------------------------------------------------------------------

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';
import sharp from 'sharp';
import { sanitizeAvatarError, updateAvatarDiagnostic } from './avatar-diagnostics.js';

const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_SOURCE_PIXELS = 16 * 1024 * 1024;
const AVATAR_SIZE = 128;
const MAX_CONCURRENT_DOWNLOADS = 4;
const MAX_QUEUED_DOWNLOADS = 256;
const DOWNLOAD_TIMEOUT_MS = 8000;
const FAILURE_BACKOFF_MS = 10000;
const AVATAR_FILE_NAME = /^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.(webp|png|jpe?g|gif)$/i;
// Keep a reference so hermetic tests can replace fetch with a mock transport.
// The normal server path always uses the pinned HTTPS transport below.
const nativeFetch = globalThis.fetch;

// These are image CDN origins, not a general proxy.  In particular, do not
// add an arbitrary hostname here: cacheAvatar() must never become an
// open server-side URL fetcher.
const TRUSTED_HOST_SUFFIXES = [
  'tiktokcdn.com',
  // TikTok's documented regional image API uses this distinct suffix too.
  'tiktokcdn-us.com',
  'byteimg.com',
  'bytecdn.cn',
  'ibytedtos.com',
  'bytegoofy.com',
  'musical.ly',
  'tiktokv.com',
];

// A hostname allowlist alone is not enough: a compromised DNS answer or a
// redirect must not turn the avatar cache into an internal-network proxy.
const BLOCKED_AVATAR_IPS = new BlockList();
for (const [subnet, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
  ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4],
]) BLOCKED_AVATAR_IPS.addSubnet(subnet, bits, 'ipv4');
for (const [subnet, bits] of [
  // ::/96 covers unspecified and IPv4-compatible addresses, including
  // ::127.0.0.1. IPv4-mapped addresses are normalized explicitly below.
  ['::', 96], ['::1', 128], ['64:ff9b::', 96],
  ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 23],
  ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20], ['5f00::', 16],
  ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
]) BLOCKED_AVATAR_IPS.addSubnet(subnet, bits, 'ipv6');

export function isPublicAvatarIp(address) {
  let ip = String(address || '').split('%')[0];
  // Normalize IPv4-mapped IPv6 before applying the IPv4 blocklist.
  if (isIP(ip) === 6 && ip.toLowerCase().startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (isIP(mapped) !== 4) return false;
    ip = mapped;
  }
  const family = isIP(ip);
  if (!family) return false;
  return !BLOCKED_AVATAR_IPS.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

async function validatePublicAvatarUrl(value) {
  if (!isTrustedAvatarUrl(value)) throw new Error('untrusted avatar URL');
  const hostname = new URL(value).hostname.toLowerCase();
  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (error) {
    const wrapped = new Error('avatar DNS lookup failed');
    wrapped.code = error?.code || 'ENOTFOUND';
    throw wrapped;
  }
  if (!addresses.length || addresses.some((entry) => !isPublicAvatarIp(entry.address))) {
    const error = new Error('avatar hostname resolves to a non-public address');
    error.code = 'SSRF_BLOCKED';
    throw error;
  }
  return { hostname, addresses };
}

export function avatarHost(value) {
  try { return new URL(value).hostname.toLowerCase(); } catch { return ''; }
}

function diagnosticContentType(value) {
  const match = String(value || '').match(/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+*]+/i);
  return match ? match[0].toLowerCase().slice(0, 80) : '';
}

function avatarDirectory() {
  const dir = path.join(process.env.DATA_DIR || path.join(process.cwd(), 'data'), 'avatars');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function safeUserKey(userId) {
  const raw = String(userId ?? '').trim();
  if (!raw || raw.length > 160) return null;
  const safe = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80);
  if (!safe) return null;
  // Keep ordinary numeric TikTok IDs readable, while preventing two
  // different unusual aliases from mapping to the same filename.
  return safe === raw ? safe : `${safe}-${crypto.createHash('sha256').update(raw).digest('hex').slice(0, 8)}`;
}

function sourceHash(url) {
  // Signed query parameters can change on every connector event.  The CDN
  // path identifies the image; ignoring only the query avoids redownloading
  // the same photo when TikTok merely refreshes its signature.
  let identity = url;
  try {
    const parsed = new URL(url);
    parsed.search = '';
    parsed.hash = '';
    identity = parsed.toString();
  } catch { /* validation has already rejected malformed URLs */ }
  return crypto.createHash('sha256').update(identity).digest('hex').slice(0, 16);
}

/** Return true only for an HTTPS URL on a known TikTok/ByteDance image CDN. */
export function isTrustedAvatarUrl(value) {
  if (typeof value !== 'string' || value.length > 4096) return false;
  let parsed;
  try { parsed = new URL(value); } catch { return false; }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return false;
  if (parsed.port && parsed.port !== '443') return false;
  const host = parsed.hostname.toLowerCase();
  return TRUSTED_HOST_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

function extractedUrl(value) {
  if (typeof value !== 'string') return null;
  const url = value.trim();
  // HEIC/HEIF is deliberately left for Sharp to inspect. Some TikTok
  // payloads provide only that representation; rejecting it here would
  // discard the viewer's photo before we can record a conversion error.
  if (!/^https?:\/\//i.test(url)) return null;
  return url.length <= 4096 ? url : null;
}

const AVATAR_FIELD_RANKS = [
  ['avatarLarge', 0], ['avatarLarger', 1], ['profilePictureLarge', 2],
  ['avatarMedium', 3], ['profilePictureMedium', 4], ['avatarThumb', 5],
  ['avatarJpg', 6], ['profilePicture', 7], ['profilePictureUrl', 0],
  ['profilePictureUrls', 1], ['avatar', 8], ['avatarUrl', 9],
];
const IMAGE_LIST_FIELDS = ['urlList', 'mUrls', 'urls', 'url_list'];
const IMAGE_SINGLE_FIELDS = ['url', 'uri', 'mUri', 'openWebUrl', 'imageUrl', 'src'];
const IMAGE_NESTED_FIELDS = [
  'image', 'avatar', 'profilePicture', 'profilePictureUrl',
  'profilePictureUrls', 'userDetails', 'details', 'data', 'value',
];

function imageDimension(value) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.max(0, number) : 0;
}

/**
 * Return the selected URL plus safe metadata for diagnostics.  The walker is
 * deliberately limited to known avatar/image containers; it does not turn an
 * arbitrary user object into a URL scraping operation.
 */
export function extractAvatarDetails(input) {
  if (!input || typeof input !== 'object') {
    return { url: null, field: null, host: '', hostAllowed: null, hasAvatarField: false, receivedFields: [] };
  }
  const candidates = [];
  const receivedFields = [];
  const seen = new WeakSet();
  let order = 0;
  const markField = (field) => {
    if (!receivedFields.includes(field)) receivedFields.push(field);
  };
  const add = (value, rank, field, width = 0, height = 0, depth = 0) => {
    if (value == null || depth > 6 || candidates.length >= 128) return;
    if (typeof value === 'string') {
      const url = extractedUrl(value);
      if (!url) return;
      candidates.push({
        url, rank, field, area: imageDimension(width) * imageDimension(height), order: order++,
        trusted: isTrustedAvatarUrl(url), heic: /\.(heic|heif)(?:\?|$)/i.test(url),
      });
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        if (candidates.length >= 128) break;
        add(item, rank, field, width, height, depth + 1);
      }
      return;
    }
    if (typeof value !== 'object' || seen.has(value)) return;
    seen.add(value);
    const w = value.width ?? width;
    const h = value.height ?? height;
    for (const name of IMAGE_LIST_FIELDS) {
      if (value[name] != null) add(value[name], rank, field, w, h, depth + 1);
    }
    for (const name of IMAGE_SINGLE_FIELDS) {
      if (value[name] != null) add(value[name], rank, field, w, h, depth + 1);
    }
    for (const name of IMAGE_NESTED_FIELDS) {
      if (value[name] != null && value[name] !== value) add(value[name], rank, field, w, h, depth + 1);
    }
  };

  // Raw proto events have data.user; simplified legacy events have flattened
  // fields plus userDetails. Inspect both without losing either shape.
  const sources = [];
  if (input.user && typeof input.user === 'object') sources.push(input.user);
  sources.push(input);
  for (const source of sources) {
    for (const [field, rank] of AVATAR_FIELD_RANKS) {
      const value = source[field];
      if (value == null || value === '') continue;
      markField(field);
      add(value, rank, field, source.width, source.height);
    }
    const details = source.userDetails;
    if (details && typeof details === 'object') {
      // Legacy conversion can retain every modern/legacy avatar field here,
      // not just the three fields handled by older connector releases.
      for (const [field, rank] of AVATAR_FIELD_RANKS) {
        const value = details[field];
        if (value == null || value === '') continue;
        const qualified = `userDetails.${field}`;
        markField(qualified);
        add(value, rank, qualified, details.width, details.height);
      }
    }
  }

  if (!candidates.length) {
    return {
      url: null, field: receivedFields[0] || null, host: '', hostAllowed: null,
      hasAvatarField: receivedFields.length > 0, receivedFields,
    };
  }
  // Prefer a trusted HTTPS candidate even if a lower-quality field was listed
  // first. Within that set retain large/medium/thumb priority and dimensions.
  candidates.sort((a, b) => (Number(b.trusted) - Number(a.trusted))
    || (a.rank - b.rank) || (b.area - a.area)
    || (Number(a.heic) - Number(b.heic)) || (a.order - b.order));
  const selected = candidates[0];
  return {
    url: selected.url,
    field: selected.field,
    host: avatarHost(selected.url),
    hostAllowed: isTrustedAvatarUrl(selected.url),
    hasAvatarField: true,
    receivedFields,
  };
}

export function extractAvatarUrl(user) {
  return extractAvatarDetails(user).url;
}

const pendingByUrl = new Map();
const downloadQueue = [];
const failedUntil = new Map();
const latestRequestedByUser = new Map();
let activeDownloads = 0;

function boundedMapSet(map, key, value, limit = 512) {
  map.set(key, value);
  while (map.size > limit) map.delete(map.keys().next().value);
}

function isGeneratedAvatarFile(name, userKey) {
  const generatedPrefix = `${userKey}-`;
  return name.startsWith(generatedPrefix)
    && /^[a-f0-9]{16}\.(webp|png|jpe?g|gif)$/i.test(name.slice(generatedPrefix.length));
}

function isOwnedAvatarFile(name, userKey) {
  if (!AVATAR_FILE_NAME.test(name)) return false;
  if (isGeneratedAvatarFile(name, userKey)) return true;
  // Legacy dot-format names remain readable but are never pruned by the
  // content-generation cleanup below.
  return !name.startsWith(`${userKey}-`) && name.startsWith(`${userKey}.`);
}

function cachedFile(userKey, url) {
  const file = `${userKey}-${sourceHash(url)}.webp`;
  const full = path.join(avatarDirectory(), file);
  try {
    // A directory, broken symlink, or partially written temp file is not a
    // usable cached avatar. Treat it as a miss so the download can repair it.
    return fs.lstatSync(full).isFile() ? `/avatars/${file}` : null;
  } catch {
    return null;
  }
}

function nodeAvatarResponse(response, body) {
  const headers = new Headers();
  for (const [name, value] of Object.entries(response.headers || {})) {
    if (value == null) continue;
    for (const item of Array.isArray(value) ? value : [value]) headers.append(name, String(item));
  }
  const status = response.statusCode || 0;
  return {
    status,
    ok: status >= 200 && status < 300,
    headers,
    body: null,
    arrayBuffer: async () => body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength),
  };
}

/**
 * Connect directly to an address that was validated immediately beforehand.
 * The original hostname is retained for TLS SNI/certificate checks and Host,
 * so this does not disable certificate verification or change the CDN origin.
 */
function pinnedHttpsRequest(value, signal, addresses) {
  const parsed = new URL(value);
  const address = addresses[0]?.address;
  if (!address || !isPublicAvatarIp(address)) {
    return Promise.reject(Object.assign(new Error('avatar resolved address is not public'), { code: 'SSRF_BLOCKED' }));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    let req;
    const onAbort = () => {
      const error = Object.assign(new Error('avatar download aborted'), { code: 'ABORT_ERR' });
      req?.destroy(error);
    };
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      if (error) reject(error);
      else resolve(result);
    };
    try {
      req = https.request({
        protocol: 'https:',
        hostname: address,
        port: 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        // Do not reuse a connection created before this URL was validated.
        agent: false,
        servername: parsed.hostname,
        rejectUnauthorized: true,
        headers: {
          Host: parsed.host,
          'User-Agent': 'Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36',
          Accept: 'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8',
        },
      }, (response) => {
        const status = response.statusCode || 0;
        if (status < 200 || status >= 300) {
          // Redirect and error bodies are irrelevant to the cache. Drain them
          // without buffering, but keep the abort/timeout listeners attached
          // until the response actually finishes.
          const result = nodeAvatarResponse(response, Buffer.alloc(0));
          response.on('end', () => finish(null, result));
          response.on('error', (error) => finish(error));
          response.on('aborted', () => finish(new Error('avatar response aborted')));
          response.resume();
          return;
        }
        const chunks = [];
        let total = 0;
        let tooLarge = false;
        response.on('data', (chunk) => {
          if (tooLarge) return;
          total += chunk.length;
          if (total > MAX_SOURCE_BYTES) {
            tooLarge = true;
            req.destroy(Object.assign(new Error('avatar too large'), { code: 'AVATAR_TOO_LARGE' }));
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () => {
          if (!tooLarge) finish(null, nodeAvatarResponse(response, Buffer.concat(chunks, total)));
        });
        response.on('error', (error) => finish(error));
        response.on('aborted', () => finish(new Error('avatar response aborted')));
      });
      req.on('error', (error) => finish(error));
      req.setTimeout(DOWNLOAD_TIMEOUT_MS, () => {
        req.destroy(Object.assign(new Error('avatar download timeout'), { code: 'ETIMEDOUT' }));
      });
      signal?.addEventListener('abort', onAbort, { once: true });
      if (signal?.aborted) onAbort();
      else req.end();
    } catch (error) {
      finish(error);
    }
  });
}

async function requestAvatar(value, signal, addresses) {
  const init = {
    signal,
    redirect: 'manual',
    headers: {
      'User-Agent': 'Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36',
      Accept: 'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8',
    },
  };
  // Tests and other hermetic harnesses can inject a fetch-compatible
  // transport. The application's normal native-fetch path is deliberately
  // replaced by the pinned request above, never by an unpinned second DNS
  // lookup. No remote URL is ever accepted from a browser here.
  if (globalThis.fetch !== nativeFetch) return globalThis.fetch(value, init);
  return pinnedHttpsRequest(value, signal, addresses);
}

function readLimitedBody(response) {
  if (!response.body || typeof response.body.getReader !== 'function') {
    return response.arrayBuffer().then((buffer) => {
      if (buffer.byteLength > MAX_SOURCE_BYTES) throw new Error('avatar too large');
      return Buffer.from(buffer);
    });
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  return (async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value?.byteLength || 0;
        if (total > MAX_SOURCE_BYTES) throw new Error('avatar too large');
        if (value) chunks.push(Buffer.from(value));
      }
      return Buffer.concat(chunks, total);
    } finally {
      reader.releaseLock?.();
    }
  })();
}

async function fetchImage(url, diagnosticKey = null, isCurrent = () => true) {
  const diag = (patch) => {
    // A slower request for an older photo must not overwrite diagnostics for
    // the newest photo requested for this viewer.
    if (diagnosticKey && isCurrent()) updateAvatarDiagnostic(diagnosticKey, patch);
  };
  let current = url;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOWNLOAD_TIMEOUT_MS);
  try {
    diag({
      stage: 'download', status: 'started', downloadStarted: true,
      httpStatus: null, contentType: '', sharpConverted: false, lastError: null,
    });
    // Five requests allow four validated redirects plus the final image.
    for (let redirects = 0; redirects < 5; redirects++) {
      let hostname;
      let addresses;
      try {
        const validation = await validatePublicAvatarUrl(current);
        hostname = validation.hostname;
        addresses = validation.addresses;
      } catch (error) {
        diag({
          stage: 'url_validation', status: 'rejected', host: avatarHost(current),
          hostAllowed: false, lastError: sanitizeAvatarError(error),
        });
        throw error;
      }
      diag({ stage: 'download', status: 'fetching', host: hostname, hostAllowed: true });
      let response;
      try {
        response = await requestAvatar(current, controller.signal, addresses);
      } catch (error) {
        diag({ stage: 'download', status: 'network-error', lastError: sanitizeAvatarError(error) });
        throw error;
      }
      const type = diagnosticContentType(response.headers.get('content-type'));
      diag({ httpStatus: response.status, contentType: type });
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get('location');
        if (!location) {
          diag({ stage: 'redirect', status: 'error', lastError: 'redirect missing location' });
          return null;
        }
        try {
          current = new URL(location, current).toString();
        } catch (error) {
          diag({ stage: 'redirect', status: 'error', lastError: sanitizeAvatarError(error) });
          return null;
        }
        // The next loop iteration validates the new HTTPS host, port and DNS
        // addresses before any request is made to that redirect target.
        diag({ stage: 'redirect', status: 'following', httpStatus: response.status });
        continue;
      }
      if (response.status >= 300 && response.status < 400) {
        diag({ stage: 'redirect', status: 'error', lastError: `unsupported HTTP ${response.status}` });
        return null;
      }
      if (!response.ok) {
        diag({ stage: 'http_error', status: 'error', lastError: `HTTP ${response.status}` });
        return null;
      }
      if (type === 'image/svg+xml' || type === 'text/html') {
        diag({ stage: 'content_type', status: 'rejected', lastError: `unsupported content type: ${type || 'unknown'}` });
        return null;
      }
      const declaredLength = Number(response.headers.get('content-length'));
      if (Number.isFinite(declaredLength) && declaredLength > MAX_SOURCE_BYTES) {
        diag({ stage: 'download', status: 'too-large', lastError: 'avatar too large' });
        return null;
      }
      const buffer = await readLimitedBody(response);
      if (!buffer.length) {
        diag({ stage: 'download', status: 'empty', lastError: 'empty avatar response' });
        return null;
      }
      diag({ stage: 'conversion', status: 'converting' });
      try {
        // Sharp verifies the bytes instead of trusting a misleading MIME type.
        const output = await sharp(buffer, { failOn: 'error', limitInputPixels: MAX_SOURCE_PIXELS })
          .rotate()
          .resize(AVATAR_SIZE, AVATAR_SIZE, { fit: 'cover', position: 'centre' })
          .webp({ quality: 82, effort: 4 })
          .toBuffer();
        if (controller.signal.aborted) {
          throw Object.assign(new Error('avatar download timeout'), { code: 'ABORT_ERR' });
        }
        diag({ sharpConverted: true, stage: 'converted', status: 'converted', lastError: null });
        return output;
      } catch (error) {
        diag({
          sharpConverted: false, stage: 'conversion_failed', status: 'error',
          lastError: sanitizeAvatarError(error),
        });
        throw error;
      }
    }
    diag({ stage: 'redirect_limit', status: 'error', lastError: 'too many avatar redirects' });
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function runQueuedDownload(userKey, url, file, identity, diagnosticKey = userKey) {
  let tmp = null;
  const isCurrent = () => latestRequestedByUser.get(userKey) === identity;
  const diag = (patch) => {
    if (isCurrent()) updateAvatarDiagnostic(diagnosticKey, patch);
  };
  try {
    if (!isCurrent()) return null;
    const full = path.join(avatarDirectory(), file);
    const output = await fetchImage(url, diagnosticKey, isCurrent);
    if (!output) {
      if (isCurrent()) {
        boundedMapSet(failedUntil, `${userKey}:${identity}`, Date.now() + FAILURE_BACKOFF_MS);
      }
      diag({
        stage: 'download_failed', status: 'error', localEndpoint: 'failed',
        webpSaved: false, pavatarSent: false, pavatarReceived: false, phaserLoaded: false,
      });
      return null;
    }
    // A newer connector payload may have requested a different photo while
    // this response was in flight. Do not let the older bytes win on disk or
    // overwrite the newer request's diagnostics.
    if (!isCurrent()) return null;
    tmp = `${full}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, output);
    fs.renameSync(tmp, full);
    const saved = fs.statSync(full);
    if (!saved.isFile() || saved.size === 0) throw new Error('avatar file was not saved');
    const avatarPath = `/avatars/${file}`;
    diag({
      sharpConverted: true, webpSaved: true, avatarPath,
      stage: 'saved', status: 'saved', lastError: null,
    });
    // Keep at most the current and one previous generation for this user.
    // Legacy files are left intact so existing persisted players keep working.
    const old = fs.readdirSync(avatarDirectory())
      .filter((name) => isGeneratedAvatarFile(name, userKey) && name.endsWith('.webp') && name !== file)
      .map((name) => {
        try { return { name, stat: fs.statSync(path.join(avatarDirectory(), name)) }; }
        catch { return null; }
      })
      .filter(Boolean)
      .sort((a, b) => b.stat.mtimeMs - a.stat.mtimeMs)
      .slice(1);
    for (const item of old) {
      try { fs.unlinkSync(path.join(avatarDirectory(), item.name)); } catch { /* best effort */ }
    }
    failedUntil.delete(`${userKey}:${identity}`);
    return avatarPath;
  } catch (error) {
    if (tmp) {
      try { fs.unlinkSync(tmp); } catch { /* best effort */ }
    }
    diag({
      stage: 'download_failed', status: 'error', localEndpoint: 'failed',
      webpSaved: false, pavatarSent: false, pavatarReceived: false, phaserLoaded: false,
      lastError: sanitizeAvatarError(error),
    });
    boundedMapSet(failedUntil, `${userKey}:${identity}`, Date.now() + FAILURE_BACKOFF_MS);
    return null;
  }
}

function pumpQueue() {
  while (activeDownloads < MAX_CONCURRENT_DOWNLOADS && downloadQueue.length) {
    const item = downloadQueue.shift();
    activeDownloads++;
    void runQueuedDownload(item.userKey, item.url, item.file, item.identity, item.diagnosticKey)
      .catch((error) => {
        if (latestRequestedByUser.get(item.userKey) === item.identity) {
          updateAvatarDiagnostic(item.diagnosticKey, {
            stage: 'download_failed', status: 'error', localEndpoint: 'failed',
            lastError: sanitizeAvatarError(error),
          });
        }
        return null;
      })
      .then((result) => item.resolve(result))
      .finally(() => {
        activeDownloads--;
        pendingByUrl.delete(item.pendingKey);
        pumpQueue();
      });
  }
}

/**
 * Download and cache one avatar.  Concurrent requests for the same user and
 * URL share a promise; different users share a bounded global download queue.
 * Returns a same-origin /avatars/ path, or null for a clean fallback/retry.
 * The game's explicit retry timer may bypass the duplicate-event backoff.
 */
export async function cacheAvatar(userId, url, { ignoreFailureBackoff = false } = {}) {
  const diagnosticKey = String(userId ?? '').trim().slice(0, 160) || 'unknown';
  const userKey = safeUserKey(userId);
  if (!userKey) {
    updateAvatarDiagnostic(diagnosticKey, {
      stage: 'rejected', status: 'error', localEndpoint: 'failed',
      downloadStarted: false, webpSaved: false, lastError: 'invalid TikTok user ID',
    });
    return null;
  }
  if (!isTrustedAvatarUrl(url)) {
    updateAvatarDiagnostic(diagnosticKey, {
      host: avatarHost(url), hostAllowed: false, stage: 'rejected', status: 'error',
      downloadStarted: false, httpStatus: null, contentType: '', sharpConverted: false,
      webpSaved: false, localEndpoint: 'failed', pavatarSent: false,
      pavatarReceived: false, phaserLoaded: false, lastError: 'untrusted avatar URL',
    });
    return null;
  }
  const identity = sourceHash(url);
  boundedMapSet(latestRequestedByUser, userKey, identity);
  let existing;
  try {
    existing = cachedFile(userKey, url);
  } catch (error) {
    updateAvatarDiagnostic(diagnosticKey, {
      stage: 'storage', status: 'error', lastError: sanitizeAvatarError(error),
    });
    return null;
  }
  if (existing) {
    updateAvatarDiagnostic(diagnosticKey, {
      stage: 'cached', status: 'cached', downloadStarted: false,
      httpStatus: null, contentType: '', sharpConverted: true, webpSaved: true,
      avatarPath: existing, localEndpoint: 'pending', pavatarSent: false,
      pavatarReceived: false, phaserLoaded: false, lastError: null,
    });
    return existing;
  }
  const pendingKey = `${userKey}:${identity}`;
  if (pendingByUrl.has(pendingKey)) return pendingByUrl.get(pendingKey);
  if (!ignoreFailureBackoff && (failedUntil.get(pendingKey) || 0) > Date.now()) {
    updateAvatarDiagnostic(diagnosticKey, { stage: 'backoff', status: 'waiting' });
    return null;
  }
  if (activeDownloads + downloadQueue.length >= MAX_QUEUED_DOWNLOADS + MAX_CONCURRENT_DOWNLOADS) {
    updateAvatarDiagnostic(diagnosticKey, {
      stage: 'queue_full', status: 'error', lastError: 'avatar download queue full',
    });
    return null;
  }

  const file = `${userKey}-${identity}.webp`;
  updateAvatarDiagnostic(diagnosticKey, {
    host: avatarHost(url), hostAllowed: true, stage: 'queued', status: 'queued',
    downloadStarted: false, httpStatus: null, contentType: '', sharpConverted: false,
    webpSaved: false, localEndpoint: 'pending', pavatarSent: false,
    pavatarReceived: false, phaserLoaded: false, avatarPath: '', lastError: null,
  });
  const promise = new Promise((resolve) => {
    downloadQueue.push({ userKey, url, file, identity, pendingKey, diagnosticKey, resolve });
    pumpQueue();
  });
  // Keeping the promise in the map coalesces duplicate connector events.
  pendingByUrl.set(pendingKey, promise);
  return promise;
}

/** Find the newest cached generation for a user, or an exact URL generation. */
export function avatarExists(userId, url = null) {
  const userKey = safeUserKey(userId);
  if (!userKey) return null;
  if (url) return isTrustedAvatarUrl(url) ? cachedFile(userKey, url) : null;
  const dir = avatarDirectory();
  const names = fs.readdirSync(dir).filter((name) => isOwnedAvatarFile(name, userKey));
  if (!names.length) return null;
  names.sort((a, b) => {
    try { return fs.statSync(path.join(dir, b)).mtimeMs - fs.statSync(path.join(dir, a)).mtimeMs; }
    catch { return 0; }
  });
  return `/avatars/${names[0]}`;
}

/** Only local cached images or explicit local/sim data URLs go to browsers. */
export function clientAvatarUrl(player) {
  if (!player) return null;
  if (typeof player.avatarFile === 'string' && /^\/avatars\/[a-zA-Z0-9_.-]+$/.test(player.avatarFile)) {
    return player.avatarFile;
  }
  if (typeof player.avatarUrl === 'string' && /^data:image\/(png|jpe?g|webp|gif|svg\+xml);base64,/i.test(player.avatarUrl)) {
    return player.avatarUrl;
  }
  // A real CDN URL stays on the server until its validated cache copy exists.
  // This avoids a second browser download and CORS-dependent rendering.
  return null;
}

/** Deterministic SVG avatar for simulated viewers (clearly not real photos). */
export function simAvatarDataUrl(name, team) {
  const palette = team === 'red'
    ? ['#7a1220', '#a31525', '#c31f33', '#8f1a2a']
    : ['#122a5a', '#173f8f', '#1f55c9', '#0f2450'];
  const bg = palette[Math.floor(crypto.randomInt(0, palette.length))];
  const initial = String(name || '?').trim().charAt(0).toUpperCase();
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">` +
    `<defs><clipPath id="c"><circle cx="64" cy="64" r="62"/></clipPath></defs>` +
    `<g clip-path="url(#c)"><rect width="128" height="128" fill="${bg}"/>` +
    `<circle cx="64" cy="96" r="34" fill="rgba(255,255,255,0.18)"/>` +
    `<circle cx="64" cy="50" r="22" fill="rgba(255,255,255,0.25)"/>` +
    `<text x="64" y="86" font-family="Arial, sans-serif" font-size="56" font-weight="bold" fill="#ffffff" text-anchor="middle">${initial}</text></g></svg>`;
  return 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64');
}

/** Generic placeholder data URL used until a real avatar loads. */
export function genericAvatarDataUrl(team) {
  const bg = team === 'red' ? '#3a0d14' : '#0d1c3a';
  const fg = team === 'red' ? '#ff6070' : '#5a9bff';
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">` +
    `<rect width="128" height="128" fill="${bg}"/>` +
    `<circle cx="64" cy="50" r="24" fill="${fg}" opacity="0.85"/>` +
    `<path d="M20 118 Q64 66 108 118 Z" fill="${fg}" opacity="0.85"/></svg>`;
  return 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64');
}

/** Express middleware serving only cached image files, never URL metadata. */
export function avatarStaticMiddleware(req, res, next) {
  const name = String(req.params.file || '');
  if (!AVATAR_FILE_NAME.test(name)) return next();
  let file;
  let stat;
  try {
    file = path.join(avatarDirectory(), name);
    stat = fs.lstatSync(file);
  } catch {
    return res.status(404).end();
  }
  if (!stat.isFile()) return res.status(404).end();
  const ext = path.extname(file).toLowerCase();
  const types = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.gif': 'image/gif' };
  res.setHeader('Content-Type', types[ext] || 'application/octet-stream');
  res.setHeader('Content-Length', String(stat.size));
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const stream = fs.createReadStream(file);
  stream.on('error', () => {
    if (!res.headersSent) res.status(404).end();
    else res.destroy();
  });
  stream.pipe(res);
}
