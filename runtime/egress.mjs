// Read-only HTTPS capability. Request data selects a route ID, never a URL.
import { Resolver } from 'node:dns/promises';
import { Agent, request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import { checkServerIdentity } from 'node:tls';

const routeId = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const safePath = /^\/[A-Za-z0-9._~/-]{0,511}$/u;
const maxActive = 8;

const special = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['168.63.129.16', 32], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.31.196.0', 24], ['192.52.193.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['192.175.48.0', 24],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
];

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key));
}

function ipv4(value) {
  if (typeof value !== 'string' || isIP(value) !== 4) return null;
  return value.split('.').reduce((result, part) => result * 256 + Number(part), 0);
}

function compileBlock(address, bits) {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { mask, start: (ipv4(address) & mask) >>> 0 };
}

function loadBlocks(values) {
  if (!Array.isArray(values) || values.length > 128) throw new Error('Invalid deny ranges');
  return [...special.map(([address, bits]) => compileBlock(address, bits)), ...values.map((entry) => {
    if (typeof entry !== 'string' || !/^\d{1,3}(?:\.\d{1,3}){3}\/(?:[0-9]|[12][0-9]|3[012])$/u.test(entry)) {
      throw new Error('Invalid deny range');
    }
    const [address, bits] = entry.split('/');
    if (ipv4(address) === null) throw new Error('Invalid deny range address');
    return compileBlock(address, Number(bits));
  })];
}

function validDestination(address, blocked) {
  const value = ipv4(address);
  return value !== null && !blocked.some(({ mask, start }) => ((value & mask) >>> 0) === start);
}

function loadRoute(value) {
  if (!exact(value, ['id', 'url', 'maxBytes', 'timeoutMs']) || typeof value.id !== 'string' ||
      !routeId.test(value.id) || typeof value.url !== 'string' || value.url.length > 800 ||
      !Number.isInteger(value.maxBytes) || value.maxBytes < 1 || value.maxBytes > 1024 * 1024 ||
      !Number.isInteger(value.timeoutMs) || value.timeoutMs < 100 || value.timeoutMs > 5000) {
    throw new Error('Invalid route');
  }
  const url = new URL(value.url);
  const hostParts = url.hostname.split('.');
  if (url.protocol !== 'https:' || url.username || url.password || url.port || url.search || url.hash ||
      value.url !== `https://${url.hostname}${url.pathname}` || isIP(url.hostname) ||
      hostParts.length < 2 || url.hostname.length > 253 ||
      !hostParts.every((label) => dnsLabel.test(label)) ||
      ['localhost', 'local', 'internal', 'onion'].includes(hostParts.at(-1)) ||
      !safePath.test(url.pathname) || url.pathname.startsWith('//')) throw new Error('Unsupported HTTPS destination');
  return Object.freeze({ addressName: url.hostname, path: url.pathname, maxBytes: value.maxBytes,
                         timeoutMs: value.timeoutMs });
}

async function lookupA(name, signal, timeoutMs) {
  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  const stop = () => resolver.cancel();
  signal.throwIfAborted();
  signal.addEventListener('abort', stop, { once: true });
  try { return await resolver.resolve4(name); } finally {
    signal.removeEventListener('abort', stop);
  }
}

function pinnedRequest(destination, signal, accept, receive, { ca, port = 443 } = {}) {
  if (ipv4(destination.address) === null) return Promise.resolve({ status: 'destination_denied' });
  return new Promise((resolve) => {
    const agent = new Agent({ keepAlive: false, maxSockets: 1 });
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      agent.destroy();
      resolve(result);
    };
    const connectionFailed = () => finish({ status: 'connection_failed' });
    const req = httpsRequest({
      hostname: destination.address, family: 4, port, path: destination.path, method: 'GET', agent, signal,
      servername: destination.addressName, rejectUnauthorized: true, minVersion: 'TLSv1.2', ca,
      maxHeaderSize: 8 * 1024,
      checkServerIdentity: (_server, cert) => checkServerIdentity(destination.addressName, cert),
      headers: { Host: destination.addressName, Accept: accept, 'Accept-Encoding': 'identity' },
    }, (res) => {
      const status = res.statusCode;
      if (res.socket.remoteAddress !== destination.address) return finish({ status: 'destination_denied' });
      if (status >= 300 && status < 400) return finish({ status: 'redirect_denied' });
      if (status < 200 || status >= 300) return finish({ status: 'upstream_rejected' });
      res.once('error', connectionFailed);
      res.once('aborted', connectionFailed);
      receive(res, finish, () => settled);
    });
    req.maxHeadersCount = 0; // Bound bytes in the parser, without silently dropping field lines.
    req.once('error', connectionFailed);
    req.once('close', connectionFailed);
    req.once('upgrade', (_res, socket) => {
      // Node detaches upgraded sockets from the HTTP agent.
      socket.destroy();
      finish({ status: 'upstream_rejected' });
    });
    req.end();
  });
}

// Test harnesses may supply a private fixture CA and port. Production uses Node's default TLS trust and port 443.
export function pinnedGet(destination, signal, options) {
  return pinnedRequest(destination, signal, 'application/json', (res, finish, settled) => {
    const enc = res.headersDistinct['content-encoding'];
    const length = res.headersDistinct['content-length']?.[0];
    if (enc && (enc.length !== 1 || enc[0].toLowerCase() !== 'identity')) return finish({ status: 'encoding_denied' });
    if (length && Number(length) > destination.maxBytes) return finish({ status: 'response_too_large' });
    const chunks = [];
    let total = 0;
    res.on('data', (chunk) => {
      total += chunk.byteLength;
      if (total > destination.maxBytes) finish({ status: 'response_too_large' });
      else if (!settled()) chunks.push(chunk);
    });
    res.once('end', () => finish(res.complete ? { status: 'ok', body: Buffer.concat(chunks) }
      : { status: 'connection_failed' }));
  }, options);
}

export function pinnedObserve(destination, signal, options) {
  const accept = 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8';
  return pinnedRequest(destination, signal, accept, (res, finish) => {
    if (res.rawHeaders.length > 512) return finish({ status: 'response_too_large' });
    const metadata = {};
    if (options?.includeTransport) {
      // Only the active HTTPS connection. No retry, version negotiation probe or certificate export.
      const protocol = res.socket.getProtocol();
      const until = Date.parse(res.socket.getPeerCertificate()?.valid_to ?? '');
      metadata.transport = {
        protocol: ['TLSv1.2', 'TLSv1.3'].includes(protocol) ? protocol : null,
        expires: Number.isFinite(until) ? Math.floor(until / 1000) : null,
      };
    }
    return finish({ status: 'ok', code: res.statusCode, rawHeaders: res.rawHeaders, ...metadata });
  }, options);
}

function routedRequest(policy, lookup, transport) {
  if (!exact(policy, ['version', 'routes', 'denyCidrs']) || policy.version !== 1 ||
      !Array.isArray(policy.routes) || policy.routes.length > 64) throw new Error('Invalid egress policy');
  const blocked = loadBlocks(policy.denyCidrs);
  const routes = new Map();
  for (const value of policy.routes) {
    const route = loadRoute(value);
    if (routes.has(value.id)) throw new Error('Duplicate route');
    routes.set(value.id, route);
  }
  let active = 0;
  return async (input, cancellation) => {
    if (!exact(input, ['route']) || typeof input.route !== 'string') return { status: 'denied' };
    const route = routes.get(input.route);
    if (!route) return { status: 'denied' };
    if (active >= maxActive) return { status: 'busy' };
    active++;
    const controller = new AbortController();
    const deadline = performance.now() + route.timeoutMs;
    const timer = setTimeout(() => controller.abort(), route.timeoutMs);
    const expired = () => {
      // Promise continuations can run before a due timer callback.
      if (!controller.signal.aborted && performance.now() >= deadline) controller.abort();
      return controller.signal.aborted || cancellation?.aborted === true;
    };
    try {
      const signal = cancellation ? AbortSignal.any([controller.signal, cancellation]) : controller.signal;
      if (expired()) return { status: 'deadline' };
      let addresses;
      try { addresses = await lookup(route.addressName, signal, route.timeoutMs); } catch {
        return { status: expired() ? 'deadline' : 'dns_failed' };
      }
      if (expired()) return { status: 'deadline' };
      if (!Array.isArray(addresses) || !addresses.length || addresses.length > 16 ||
          !addresses.every((address) => validDestination(address, blocked))) return { status: 'destination_denied' };
      if (expired()) return { status: 'deadline' };
      const reply = await transport(Object.freeze({ ...route, address: addresses[0] }), signal);
      return expired() ? { status: 'deadline' } : reply;
    } catch {
      return { status: expired() ? 'deadline' : 'connection_failed' };
    } finally {
      clearTimeout(timer);
      active--;
    }
  };
}

export function createEgressBroker(policy, { lookup = lookupA, transport = pinnedGet } = {}) {
  return Object.freeze({ get: routedRequest(policy, lookup, transport) });
}

export function createEgressObserver(policy, { lookup = lookupA, transport = pinnedObserve } = {}) {
  return Object.freeze({ observe: routedRequest(policy, lookup, transport) });
}
