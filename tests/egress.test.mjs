import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { setGlobalProxyFromEnv } from 'node:http';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { collectHttpSnapshot } from '../runtime/collect_http.mjs';
import { createEgressBroker, createEgressObserver, pinnedGet, pinnedObserve } from '../runtime/egress.mjs';

const approved = { id: 'status', url: 'https://fixture.example.com/status', maxBytes: 64, timeoutMs: 2000 };
const policy = { version: 1, routes: [approved], denyCidrs: [] };
const publicA = '93.184.216.34';

test('invalid route requests generate no lookup or connection', async () => {
  const unexpected = () => assert.fail('Unexpected network activity');
  const broker = createEgressBroker(policy, { lookup: unexpected, transport: unexpected });
  for (const input of [null, [], { route: 'missing' }, { route: '__proto__' },
    { route: 'status', url: 'https://example.com/' }, { route: 'status', method: 'POST' },
    { route: 'status', headers: {} }, { route: 'status', body: 'extra' }]) {
    assert.deepEqual(await broker.get(input), { status: 'denied' });
  }
});

test('trusted policy rejects ambiguous URLs, duplicate IDs and invalid bounds', () => {
  for (const url of ['http://fixture.example.com/status', 'https://127.0.0.1/status',
    'https://[::1]/status', 'https://localhost/status', 'https://fixture.internal/status',
    'https://fixture.example.com:8443/status', 'https://fixture.example.com:443/status',
    'https://user@fixture.example.com/status', 'https://fixture.example.com/status?x',
    'https://fixture.example.com/status#x', 'https://fixture.example.com/status?', 'https://fixture.example.com/status#',
    'https://fixture.example.com/a/../status',
    'https://fixture.example.com//status', 'https://fixture.example.com/%2Fstatus']) {
    assert.throws(() => createEgressBroker({ ...policy, routes: [{ ...approved, url }] }));
  }
  assert.throws(() => createEgressBroker({ ...policy, routes: [approved, approved] }));
  assert.throws(() => createEgressBroker({ ...policy, routes: [{ ...approved, maxBytes: 0 }] }));
  assert.throws(() => createEgressBroker({ ...policy, routes: [{ ...approved, timeoutMs: 6000 }] }));
  assert.throws(() => createEgressBroker({ ...policy, denyCidrs: ['1.2.3.4/33'] }));
});

test('any prohibited A answer prevents all connections', async () => {
  const guarded = { ...policy, denyCidrs: ['91.2.0.0/16'] };
  const unexpected = () => assert.fail('Unexpected connection');
  for (const addresses of [[], new Array(17).fill(publicA), ...[
    '0.1.2.3', '10.0.0.2', '100.64.0.1', '127.0.0.1', '168.63.129.16', '169.254.169.254',
    '172.20.0.1', '192.0.0.9', '192.168.10.1', '198.18.0.1', '203.0.113.1', '224.0.0.1',
    '255.255.255.255', '91.2.3.4', '::ffff:127.0.0.1', '127.1', '01.2.3.4',
  ].map((address) => [publicA, address])]) {
    const broker = createEgressBroker(guarded, { lookup: async () => addresses, transport: unexpected });
    assert.deepEqual(await broker.get({ route: 'status' }), { status: 'destination_denied' }, String(addresses));
  }
});

test('operator observation uses the same address rules and is absent from the guest API', async () => {
  assert.equal(createEgressBroker(policy).observe, undefined);
  const operator = createEgressObserver(policy, { lookup: async () => [publicA, '127.0.0.1'],
    transport: () => assert.fail('Unexpected connection') });
  assert.deepEqual(await operator.observe({ route: 'status' }), { status: 'destination_denied' });
});

test('the broker fixes one validated address, trusted hostname and path without re-resolution', async () => {
  const body = Buffer.from('{"ok":true}');
  let queries = 0;
  let connections = 0;
  const broker = createEgressBroker(policy, {
    async lookup(name) {
      queries++;
      assert.equal(name, 'fixture.example.com');
      return [publicA, '1.1.1.1'];
    },
    async transport(destination) {
      connections++;
      assert.deepEqual(destination, { address: publicA, addressName: 'fixture.example.com',
        path: '/status', maxBytes: 64, timeoutMs: 2000 });
      assert.equal(Object.isFrozen(destination), true);
      return { status: 'ok', body };
    },
  });
  assert.deepEqual(await broker.get({ route: 'status' }), { status: 'ok', body });
  assert.equal(queries, 1);
  assert.equal(connections, 1);
});

test('lookup failure is redacted and the deadline cancels pending lookup', async () => {
  const failing = createEgressBroker(policy, { lookup: async () => { throw new Error('fixture metadata'); } });
  assert.deepEqual(await failing.get({ route: 'status' }), { status: 'dns_failed' });
  let cancelled = false;
  const short = { ...policy, routes: [{ ...approved, timeoutMs: 100 }] };
  const broker = createEgressBroker(short, {
    lookup: (_name, signal) => new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => { cancelled = true; reject(signal.reason); }, { once: true });
    }),
    transport: () => assert.fail('Unexpected connection'),
  });
  assert.deepEqual(await broker.get({ route: 'status' }), { status: 'deadline' });
  assert.equal(cancelled, true);
});

test('the elapsed deadline applies even before the abort timer callback runs', async (t) => {
  let now = 0;
  t.mock.method(performance, 'now', () => now);
  const short = { ...policy, routes: [{ ...approved, timeoutMs: 100 }] };
  const request = { route: 'status' };
  let connections = 0;
  let lookupSignal;
  const lateLookup = createEgressBroker(short, {
    lookup: (_name, signal) => {
      lookupSignal = signal;
      now += 100;
      assert.equal(signal.aborted, false);
      return Promise.resolve([publicA]);
    },
    transport: () => { connections++; return { status: 'ok' }; },
  });
  assert.deepEqual(await lateLookup.get(request), { status: 'deadline' });
  assert.equal(lookupSignal.aborted, true);
  assert.equal(connections, 0);

  let transportSignal;
  const lateTransport = createEgressObserver(short, {
    lookup: () => Promise.resolve([publicA]),
    transport: (_destination, signal) => {
      transportSignal = signal;
      now += 100;
      assert.equal(signal.aborted, false);
      return Promise.resolve({ status: 'ok', code: 200, rawHeaders: [] });
    },
  });
  assert.deepEqual(await lateTransport.observe(request), { status: 'deadline' });
  assert.equal(transportSignal.aborted, true);
});

test('the ninth simultaneous request is rejected and completed requests release capacity', async () => {
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  let queries = 0;
  const broker = createEgressBroker(policy, {
    async lookup() { queries++; await pending; return [publicA]; },
    async transport() { return { status: 'ok', body: Buffer.alloc(0) }; },
  });
  const request = { route: 'status' };
  const running = Array.from({ length: 8 }, () => broker.get(request));
  assert.deepEqual(await broker.get(request), { status: 'busy' });
  assert.equal(queries, 8);
  release();
  assert.equal((await Promise.all(running)).every(({ status }) => status === 'ok'), true);
  assert.equal((await broker.get(request)).status, 'ok');
  assert.equal(queries, 9);
});

const openssl = process.env.AIDEFENDER_TEST_OPENSSL;
test('real loopback HTTPS validates identity, restricts the reply and never follows redirects',
  { skip: !openssl && 'Set AIDEFENDER_TEST_OPENSSL to a trusted local OpenSSL executable' }, async (t) => {
    const root = mkdtempSync(join(tmpdir(), 'aidefender-egress-'));
    const keyFile = join(root, 'fixture.key');
    const certFile = join(root, 'fixture.pem');
    const snapshotFile = join(root, 'fixture.json');
    t.after(() => {
      for (const file of [keyFile, certFile, snapshotFile]) {
        try { unlinkSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
      rmdirSync(root);
    });
    const generated = spawnSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes',
      '-keyout', keyFile, '-out', certFile, '-days', '1', '-subj', '/CN=fixture.example.com',
      '-addext', 'subjectAltName=DNS:fixture.example.com'], { stdio: 'ignore' });
    assert.equal(generated.status, 0, String(generated.error ?? 'Synthetic certificate creation failed'));
    const ca = readFileSync(certFile);
    const observed = [];
    const pendingClose = new Map();
    const server = createServer({ cert: ca, key: readFileSync(keyFile) }, (req, res) => {
      observed.push({ path: req.url, method: req.method, sni: req.socket.servername, host: req.headers.host,
        authorization: req.headers.authorization, cookie: req.headers.cookie });
      switch (req.url) {
        case '/redirect': res.writeHead(302, { Location: '/final' }).end(); break;
        case '/declared': res.writeHead(200, { 'Content-Length': 100 }).end('a'.repeat(100)); break;
        case '/streamed': res.writeHead(200).write('a'.repeat(40)); res.end('b'.repeat(40)); break;
        case '/encoded': res.writeHead(200, { 'Content-Encoding': 'gzip' }).end('fixture'); break;
        case '/slow': res.writeHead(200).write('a'); break;
        case '/upgrade':
          pendingClose.set(req.url, once(res.socket, 'close'));
          res.writeHead(101, { Connection: 'Upgrade', Upgrade: 'websocket' }).end();
          break;
        case '/closed': req.socket.destroy(); break;
        case '/header-overflow':
          res.writeHead(200, Array.from({ length: 257 }, () => ['X-Test', 'a']).flat()).end();
          break;
        case '/safe-page':
        case '/unsafe-page': {
          const safe = req.url === '/safe-page';
          const fields = ['Content-Type', 'text/html', 'X-Content-Type-Options', 'nosniff',
            'Strong-Only-Fictional-Header', 'excluded-marker', 'Strict-Transport-Security', safe ? 'max-age=3600' : 'max-age=0',
            'Content-Security-Policy', safe ? "default-src 'self'; frame-ancestors 'none'" : "default-src 'self'",
            'Set-Cookie', 'session=initial-fixture-secret; Path=/private; Secure; HttpOnly; SameSite=Lax',
            'Cache-Control', safe ? 'private, no-store' : 'public'];
          if (!safe) fields.push('Strict-Transport-Security', 'max-age=3600',
            'Set-Cookie', 'session=later-fixture-secret; Path=/private; SameSite=Lax');
          pendingClose.set(req.url, once(res, 'close'));
          res.writeHead(200, fields).flushHeaders();
          break;
        }
        default: res.writeHead(200).end('{"ok":true}');
      }
    });
    t.after(() => new Promise((resolve) => server.close(resolve)));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const destination = { address: '127.0.0.1', addressName: 'fixture.example.com', maxBytes: 64 };
    const options = { ca, port: server.address().port };
    const get = (path, target = destination, tls = options, signal = new AbortController().signal) =>
      pinnedGet({ ...target, path }, signal, tls);
    const restoreProxy = setGlobalProxyFromEnv({ HTTPS_PROXY: 'http://127.0.0.1:1' });
    try { assert.deepEqual(await get('/status'), { status: 'ok', body: Buffer.from('{"ok":true}') }); }
    finally { restoreProxy(); }
    assert.deepEqual(observed, [{ path: '/status', method: 'GET', sni: 'fixture.example.com',
      host: 'fixture.example.com', authorization: undefined, cookie: undefined }]);
    assert.equal((await get('/status', { ...destination, addressName: 'mismatch.example.com' })).status,
      'connection_failed');
    assert.equal((await get('/status', destination, { port: options.port })).status, 'connection_failed');
    assert.equal(observed.length, 1);
    assert.equal((await get('/redirect')).status, 'redirect_denied');
    assert.equal((await get('/declared')).status, 'response_too_large');
    assert.equal((await get('/streamed')).status, 'response_too_large');
    assert.equal((await get('/encoded')).status, 'encoding_denied');
    assert.equal((await get('/slow', destination, options, AbortSignal.timeout(150))).status, 'connection_failed');
    assert.deepEqual(observed.map(({ path }) => path), ['/status', '/redirect', '/declared', '/streamed', '/encoded', '/slow']);

    await t.test('captures checked HTML headers without waiting for a body or keeping cookie values',
      { timeout: 5000 }, async () => {
        const routes = ['safe-page', 'unsafe-page', 'redirect', 'header-overflow'];
        const collector = createEgressObserver({ ...policy, routes: routes.map((id) =>
          ({ ...approved, id, url: `https://fixture.example.com/${id}` })) }, {
          lookup: async () => [publicA],
          transport: (route, signal) => pinnedObserve({ ...route, address: '127.0.0.1' }, signal, options),
        });
        const expected = { version: 1, status: 200, media_type: 'text/html', require_hsts: true, block_embedding: true,
          session_cookie_names: ['session'], require_cookie_fields: true };
        const captured = [];
        for (const route of ['safe-page', 'unsafe-page']) {
          const snapshot = await collectHttpSnapshot(collector, { ...expected, route });
          captured.push(snapshot);
          assert.ok(!/fixture-secret|excluded-marker|\/private/u.test(JSON.stringify(snapshot)));
          await pendingClose.get(`/${route}`);
        }
        const [safe, unsafe] = captured;
        assert.deepEqual(safe.headers.filter(([name]) => name === 'Strict-Transport-Security').map(([, value]) => value),
          ['max-age=3600']);
        assert.deepEqual(unsafe.headers.filter(([name]) => name === 'Strict-Transport-Security').map(([, value]) => value),
          ['max-age=0', 'max-age=3600']);
        assert.equal((await collector.observe({ route: 'redirect' })).status, 'redirect_denied');
        assert.equal((await collector.observe({ route: 'header-overflow' })).status, 'response_too_large');
        assert.equal((await pinnedObserve({ ...destination, path: '/safe-page', addressName: 'mismatch.example.com' },
          AbortSignal.timeout(1000), options)).status, 'connection_failed');
        assert.deepEqual(observed.slice(6).map(({ path }) => path), ['/safe-page', '/unsafe-page', '/redirect', '/header-overflow']);

        const python = process.env.AIDEFENDER_TEST_PYTHON;
        if (python && isAbsolute(python)) {
          for (const [snapshot, status] of [[safe, 0], [unsafe, 1]]) {
            writeFileSync(snapshotFile, JSON.stringify(snapshot));
            const checked = spawnSync(python, ['-B', '-m', 'aidefender', 'http-snapshot', snapshotFile], { encoding: 'utf8' });
            assert.equal(checked.status, status, checked.stderr);
            if (status === 1) {
              const issues = new Set(JSON.parse(checked.stdout).findings.map(({ rule }) => rule));
              for (const issue of ['HTTP-HSTS-ZERO', 'HTTP-HTML-FRAME-POLICY', 'HTTP-SESSION-SECURE-MISSING',
                'HTTP-SESSION-HTTPONLY-REMOVED', 'HTTP-SESSION-CACHE-PUBLIC']) assert.ok(issues.has(issue), issue);
            }
          }
        }
      });

    await t.test('rejects protocol upgrades, closes the connection and finishes the request',
      { timeout: 5000 }, async () => {
        const routes = ['upgrade', 'closed', 'status'];
        const broker = createEgressBroker({ ...policy, routes: routes.map((id) =>
          ({ ...approved, id, url: `https://fixture.example.com/${id}` })) }, {
          lookup: async () => [publicA],
          transport: (route, signal) => pinnedGet({ ...route, address: '127.0.0.1' }, signal, options),
        });
        assert.deepEqual(await broker.get({ route: 'upgrade' }), { status: 'upstream_rejected' });
        await pendingClose.get('/upgrade');
        assert.deepEqual(await broker.get({ route: 'closed' }), { status: 'connection_failed' });
        assert.deepEqual(await broker.get({ route: 'status' }), { status: 'ok', body: Buffer.from('{"ok":true}') });
      });
  });
