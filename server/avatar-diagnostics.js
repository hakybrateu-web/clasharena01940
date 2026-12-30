// Sanitized, in-memory avatar diagnostics for the authenticated admin panel.
// Never store a remote avatar URL here: TikTok URLs are temporary and may
// contain signatures, refresh tokens, or other sensitive query parameters.

const records = new Map();
const MAX_RECORDS = 200;
const TEXT_FIELDS = new Set([
  'username', 'userId', 'avatarFieldDetected', 'host', 'contentType',
  'lastError', 'avatarPath', 'stage', 'status',
]);
const BOOLEAN_FIELDS = new Set([
  'avatarFieldReceived', 'urlExtracted', 'downloadStarted', 'sharpConverted',
  'webpSaved', 'pavatarSent', 'pavatarReceived', 'phaserLoaded',
]);
const NULLABLE_BOOLEAN_FIELDS = new Set(['hostAllowed']);

function cleanText(value, limit = 240) {
  let text = String(value ?? '').trim();
  // Defense in depth for errors supplied by a browser or a network library.
  text = text.replace(/https?:\/\/[^\s"'<>]+/gi, '[redacted URL]');
  text = text.replace(/[?&][a-z0-9_.-]+=[^&\s]*/gi, '');
  return text.slice(0, limit);
}

/** Convert network/image errors to a bounded, non-sensitive diagnostic. */
export function sanitizeAvatarError(error) {
  const raw = String(error?.message || error || 'unknown avatar error');
  const code = String(error?.cause?.code || error?.code || error?.name || '').toUpperCase();
  const combined = `${code} ${raw}`.toUpperCase();
  if (/ABORT|TIMEOUT|TIMEDOUT/.test(combined)) return 'download timeout';
  if (/UNTRUSTED|REDIRECT.*HOST|SSRF/.test(combined)) return 'untrusted avatar URL or redirect';
  if (/TOO LARGE|TOO MANY PIXELS|LIMITINPUTPIXELS/.test(combined)) return 'avatar image exceeds size/pixel limit';
  if (/ENOTFOUND|EAI_AGAIN|DNS/.test(combined)) return `DNS lookup failed${code ? ` (${code})` : ''}`;
  if (/ECONNRESET|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|FETCH FAILED/.test(combined)) {
    return `network error${code ? ` (${code})` : ''}`;
  }
  if (/SHARP|HEIF|AVIF|IMAGE|CONVERSION/.test(combined)) {
    return `image conversion failed${code ? ` (${code})` : ''}`;
  }
  return cleanText(raw || code || 'unknown avatar error');
}

function emptyRecord(key) {
  const now = new Date().toISOString();
  return {
    key,
    userId: '',
    username: '',
    avatarFieldReceived: false,
    avatarFieldDetected: null,
    urlExtracted: false,
    hostAllowed: null,
    host: '',
    downloadStarted: false,
    httpStatus: null,
    contentType: '',
    sharpConverted: false,
    webpSaved: false,
    localEndpoint: 'pending',
    pavatarSent: false,
    pavatarReceived: false,
    phaserLoaded: false,
    lastError: null,
    avatarPath: '',
    stage: 'extraction',
    status: 'waiting',
    createdAt: now,
    updatedAt: now,
  };
}

/** Update only explicitly allowed, sanitized diagnostic fields. */
export function updateAvatarDiagnostic(key, patch = {}) {
  const id = cleanText(key, 160) || 'unknown';
  const previous = records.get(id) || emptyRecord(id);
  const next = { ...previous };
  for (const [field, value] of Object.entries(patch || {})) {
    if (TEXT_FIELDS.has(field)) {
      if (value == null) next[field] = field === 'lastError' || field === 'avatarFieldDetected' ? null : '';
      else next[field] = cleanText(value);
    } else if (BOOLEAN_FIELDS.has(field)) {
      next[field] = value === true;
    } else if (NULLABLE_BOOLEAN_FIELDS.has(field)) {
      next[field] = value == null ? null : value === true;
    } else if (field === 'httpStatus') {
      const status = Number(value);
      next.httpStatus = Number.isInteger(status) && status >= 100 && status <= 599 ? status : null;
    } else if (field === 'localEndpoint') {
      next.localEndpoint = ['pending', 'ok', 'failed'].includes(value) ? value : 'pending';
    }
  }
  next.updatedAt = new Date().toISOString();
  records.set(id, next);
  while (records.size > MAX_RECORDS) records.delete(records.keys().next().value);
  return next;
}

/** Record metadata learned while normalizing a real connector event. */
export function recordAvatarExtraction(user, details = {}) {
  const id = String(user?.userId || user?.id || user?.idStr || user?.uniqueId || user?.secUid || '').trim();
  if (!id) return null;
  const existing = records.get(id);
  const username = user?.nickname || user?.uniqueId || user?.displayId || id;
  const identityPatch = {
    userId: String(user?.userId || user?.id || user?.idStr || user?.uniqueId || user?.secUid || ''),
    username,
  };
  // Later events often omit the photo or contain an empty proto ImageModel.
  // Update identity without erasing a previously learned URL/host, and never
  // move the record back to an earlier pipeline stage.
  if (existing && !details.url) {
    if (!existing.avatarFieldReceived && details.hasAvatarField) {
      identityPatch.avatarFieldReceived = true;
      identityPatch.avatarFieldDetected = details.field || details.receivedFields?.[0] || null;
    }
    return updateAvatarDiagnostic(id, identityPatch);
  }
  const patch = {
    ...identityPatch,
    avatarFieldReceived: !!details.hasAvatarField,
    avatarFieldDetected: details.field || (details.hasAvatarField ? details.receivedFields?.[0] || null : null),
    urlExtracted: !!details.url,
    hostAllowed: details.url ? details.hostAllowed === true : null,
    host: details.host || '',
  };
  // Repeated chat/like/gift events must not move a saved/loaded record back
  // to extraction. A new cache request will set the next stage explicitly.
  if (!existing) {
    patch.stage = details.url ? 'extraction' : 'no-avatar-field';
    patch.status = details.url ? 'url-extracted' : 'waiting';
  }
  return updateAvatarDiagnostic(id, patch);
}

export function avatarDiagnosticsView() {
  return [...records.values()]
    .sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)))
    .map((record) => ({ ...record }));
}

/** Test/operator reset; does not delete cached image files. */
export function clearAvatarDiagnostics() {
  records.clear();
}
