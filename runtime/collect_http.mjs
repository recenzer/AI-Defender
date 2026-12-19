import { nowSeconds, observationsFresh, signObservation, validChallenge, validObservationDescriptor }
  from './snapshot_attestation.mjs';

const routeId = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const token = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;
const media = /^[a-z0-9][a-z0-9.+_-]*\/[a-z0-9][a-z0-9.+_-]*$/u;
const folded = /,[ \t]*[!#$%&'*+.^_`|~0-9A-Za-z-]+[ \t]*=/u;
const unsafe = /[\u0000-\u0008\u000a-\u001f\u007f]/u;
const html = new Set(['text/html', 'application/xhtml+xml']);
const presence = new Set(['cross-origin-opener-policy', 'cross-origin-resource-policy', 'cross-origin-embedder-policy',
  'permissions-policy', 'x-permitted-cross-domain-policies']);
const siteFields = new Set(['cross-origin-opener-policy', 'cross-origin-resource-policy', 'cross-origin-embedder-policy',
  'access-control-allow-methods', 'access-control-allow-headers', 'access-control-expose-headers',
  'timing-allow-origin', 'x-xss-protection',
  'referrer-policy', 'permissions-policy', 'x-permitted-cross-domain-policies', 'x-dns-prefetch-control']);
const retained = new Set(['strict-transport-security', 'content-type', 'content-security-policy', 'x-frame-options',
  'x-content-type-options', 'cache-control', 'access-control-allow-origin', 'access-control-allow-credentials']);
const settings = ['version', 'route', 'status', 'media_type', 'require_hsts', 'block_embedding',
  'session_cookie_names', 'require_cookie_fields'];

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every((name) => Object.hasOwn(value, name));
}

function prepare(policy) {
  if (!exact(policy, settings) || policy.version !== 1 || typeof policy.route !== 'string' ||
      !routeId.test(policy.route) || !Number.isInteger(policy.status) || policy.status < 200 ||
      policy.status >= 300 || policy.status === 206 ||
      (policy.media_type !== null && (typeof policy.media_type !== 'string' ||
        policy.media_type.length > 128 || !media.test(policy.media_type))) ||
      !['require_hsts', 'block_embedding', 'require_cookie_fields'].every((name) => typeof policy[name] === 'boolean') ||
      (policy.block_embedding && (!html.has(policy.media_type) || [204, 205].includes(policy.status))) ||
      !Array.isArray(policy.session_cookie_names) || policy.session_cookie_names.length > 64 ||
      policy.session_cookie_names.some((name) => typeof name !== 'string' || name.length > 128 || !token.test(name))) {
    throw new Error('Invalid HTTP observation policy');
  }
  const names = new Set(policy.session_cookie_names);
  if (names.size !== policy.session_cookie_names.length || (policy.require_cookie_fields && !names.size)) {
    throw new Error('Invalid expected cookie fields');
  }
  return { ...policy, names };
}

const trimOws = (value) => value.replace(/^[ \t]+|[ \t]+$/gu, '');

function pair(value) {
  const equals = value.indexOf('=');
  if (equals === -1) return [trimOws(value), null];
  return [trimOws(value.slice(0, equals)), trimOws(value.slice(equals + 1))];
}

function scopeId(scopes, key) {
  if (!scopes.has(key)) scopes.set(key, scopes.size + 1);
  return scopes.get(key);
}

function selectedCookie(raw, names, seen, scopes) {
  if (folded.test(raw)) return 'omitted=x, folded=y';
  const [first, ...attributes] = raw.split(';');
  const [name, value] = pair(first);
  if (value === null || !names.has(name)) return null;
  seen.add(name);
  const result = [`${name}=${!value.trim() || value.trim() === '""' ? '' : 'redacted'}`];
  for (const fragment of attributes) {
    const [field, argument] = pair(fragment);
    const key = field.toLowerCase();
    const payload = argument ?? '';
    if (['secure', 'httponly', 'partitioned'].includes(key)) result.push(key);
    else if (key === 'samesite') {
      const option = payload.toLowerCase();
      result.push(`samesite=${['lax', 'strict', 'none'].includes(option) ? option : 'unknown'}`);
    } else if (key === 'expires') result.push('expires=redacted');
    else if (key === 'max-age') {
      const marker = payload === '0' ? '0' : /^-[1-9][0-9]*$/u.test(payload) ? '-1' : 'redacted';
      result.push(`max-age=${marker}`);
    } else if (key === 'path') {
      const marker = payload.startsWith('/') ? `/scope${scopeId(scopes, `path:${payload}`)}` : '';
      result.push(`path=${marker}`);
    } else if (key === 'domain') {
      const domain = payload.toLowerCase().replace(/^\.+/u, '');
      result.push(`domain=${domain ? `scope${scopeId(scopes, `domain:${domain}`)}.invalid` : ''}`);
    }
  }
  return result.join('; ');
}

export async function collectHttpSnapshot(observer, policy, { includePresence = false, site = false } = {}) {
  const expected = prepare(policy);
  const result = await observer.observe({ route: expected.route });
  if (result?.status !== 'ok' || result.code !== expected.status || !Array.isArray(result.rawHeaders) ||
      result.rawHeaders.length > 512 || result.rawHeaders.length % 2 !== 0) {
    throw new Error('Expected HTTP response was not observed');
  }
  const headers = [];
  const mediaTypes = [];
  const seen = new Set();
  const scopes = new Map();
  for (let i = 0; i < result.rawHeaders.length; i += 2) {
    const name = result.rawHeaders[i];
    const value = result.rawHeaders[i + 1];
    if (typeof name !== 'string' || name.length > 128 || !token.test(name) || typeof value !== 'string' ||
        value.length > 8192 || unsafe.test(value)) throw new Error('Invalid response header field');
    const lower = name.toLowerCase();
    if (lower === 'content-type') mediaTypes.push(trimOws(value.split(';', 1)[0]).toLowerCase());
    if (retained.has(lower)) headers.push([name, value]);
    else if (site && siteFields.has(lower)) headers.push([name, value]);
    else if (site && lower === 'content-security-policy-report-only' && trimOws(value)) headers.push([name, 'present']);
    else if (includePresence && presence.has(lower) && trimOws(value)) headers.push([name, 'present']);
    else if (lower === 'set-cookie' && expected.names.size) {
      const projected = selectedCookie(value, expected.names, seen, scopes);
      if (projected?.length > 8192) throw new Error('Projected cookie field is too long');
      if (projected !== null) headers.push([name, projected]);
    }
  }
  const mediaMatches = expected.media_type === null ? mediaTypes.length === 0
    : mediaTypes.length === 1 && mediaTypes[0] === expected.media_type;
  if (!mediaMatches || (expected.require_cookie_fields && seen.size !== expected.names.size)) {
    throw new Error('Expected HTTP representation was not observed');
  }
  const capture = { scheme: 'https', status: result.code, headers, session_cookie_names: [...expected.names],
    require_hsts: expected.require_hsts, block_embedding: expected.block_embedding };
  if (site) {
    const { protocol, expires } = result.transport ?? {};
    const transport = {
      protocol: ['TLSv1.2', 'TLSv1.3'].includes(protocol) ? protocol : null,
      expires: Number.isSafeInteger(expires) && expires > 0 ? expires : null,
    };
    return { capture, transport };
  }
  return capture;
}

export async function signHttpSnapshot({ context, check, target, key, observer, policy }, now = nowSeconds) {
  const started = now();
  if (!validChallenge(context) || !observationsFresh(context, [], started) ||
      !validObservationDescriptor(check, 'http', target) || key?.type !== 'private' ||
      key.asymmetricKeyType !== 'ed25519') throw new Error('Invalid HTTP observation request');
  const snapshot = await collectHttpSnapshot(observer, policy);
  if (!observationsFresh(context, [started], now())) throw new Error('HTTP observation expired');
  return signObservation(context, check, 'http', target, Buffer.from(JSON.stringify(snapshot)), key, started);
}
