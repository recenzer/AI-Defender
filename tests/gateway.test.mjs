import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { NotificationGateway, listenLocalGateway } from '../runtime/gateway.mjs';
import { issueTicket, signPresentation } from '../runtime/operation_ticket.mjs';
import { createRelease } from '../runtime/release_manifest.mjs';
import { revokeIssuedTicket } from '../runtime/ticket_store.mjs';

const wasmHeader = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0];
const section = (id, bytes) => [id, bytes.length, ...bytes];
const name = (value) => [value.length, ...Buffer.from(value, 'ascii')];
const notifyGuest = Uint8Array.from([
  ...wasmHeader,
  ...section(1, [1, 0x60, 1, 0x7f, 1, 0x7f]),
  ...section(2, [1, ...name('defender'), ...name('notify_owner'), 0, 0]),
  ...section(3, [1, 0]),
  ...section(7, [1, ...name('run'), 0, 1]),
  ...section(10, [1, 6, 0, 0x20, 0, 0x10, 0, 0x0b]),
]);

function fixture(t, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'aidefender-gateway-'));
  const root = join(dir, 'release');
  const modulePath = 'guest.wasm';
  const databasePath = join(dir, 'test.db');
  mkdirSync(root);
  writeFileSync(join(root, modulePath), notifyGuest);
  const scope = 'shop.notifications';
  const signer = generateKeyPairSync('ed25519');
  const issuer = generateKeyPairSync('ed25519');
  const presenter = generateKeyPairSync('ed25519');
  const release = { scope, revision: 3, key: signer.publicKey };
  const envelope = createRelease(root, scope, release.revision, signer.privateKey);
  let timestamp = 115;
  const config = { databasePath, root, modulePath, envelope, release, issuer: issuer.publicKey,
                  now: () => timestamp, ...options };
  let gateway = new NotificationGateway(config);
  const extraFiles = [];
  const db = new DatabaseSync(databasePath);
  db.exec(`INSERT INTO orders VALUES
    ('one', 5, 'owner', 1, 'fixture/a', 1), ('two', 5, 'another', 1, 'fixture/b', 1),
    ('one', 6, 'owner', 1, 'fixture/a', 1)`);
  t.after(() => {
    db.close();
    gateway.close();
    unlinkSync(databasePath);
    unlinkSync(join(root, modulePath));
    for (const file of extraFiles) unlinkSync(file);
    rmdirSync(root);
    rmdirSync(dir);
  });
  function make(overrides = {}, holder = presenter, signing = issuer) {
    const ticket = issueTicket({ scope, revision: release.revision, tenant: 'one', user: 'owner',
      order: 5, nonce: randomBytes(16).toString('base64url'), issued: 110, expires: 140, ...overrides },
    signing.privateKey, holder.publicKey);
    return [ticket, signPresentation(ticket, holder.privateKey)];
  }
  return { db, make, submit: (...args) => gateway.submit(...args),
           withoutArtifact: (work) => {
             unlinkSync(join(root, modulePath));
             rmdirSync(root);
             try { return work(); } finally { mkdirSync(root); writeFileSync(join(root, modulePath), notifyGuest); }
           },
           currentGateway: () => gateway, setTime: (now) => { timestamp = now; },
           revoke: (ticket) => revokeIssuedTicket(db, ticket, issuer.publicKey, release, timestamp),
           ticketFile: (value) => {
             const path = join(dir, 'ticket.txt');
             writeFileSync(path, value);
             extraFiles.push(path);
             return path;
           },
           cliConfiguration: () => {
             const write = (filename, raw) => {
               const path = join(dir, filename);
               writeFileSync(path, raw);
               extraFiles.push(path);
               return path;
             };
             return write('gateway.json', JSON.stringify({ database: databasePath, artifactRoot: root,
               manifest: write('manifest.json', JSON.stringify(envelope)), module: modulePath, scope,
               revision: release.revision, port: 0,
               issuerPublicKey: write('issuer.pem', issuer.publicKey.export({ type: 'spki', format: 'pem' })),
               releasePublicKey: write('release.pem', signer.publicKey.export({ type: 'spki', format: 'pem' })) }));
           },
           restart: () => { gateway.close(); gateway = new NotificationGateway(config); } };
}

test('one valid receipt yields one durable effect across simultaneous use and restart', async (t) => {
  const { db, make, restart, submit } = fixture(t);
  const receipt = make();
  const results = await Promise.all([submit(...receipt), submit(...receipt)]);
  assert.deepEqual(results.sort(), ['queued', 'replayed']);
  restart();
  assert.equal(await submit(...receipt), 'replayed');
  assert.deepEqual(db.prepare('SELECT recipient FROM outbox').all().map(({ recipient }) => recipient), ['fixture/a']);
});

test('wrong trust key, release, scope, time, tenant or presenter fails closed', async (t) => {
  const { db, make, submit } = fixture(t);
  assert.equal(await submit(...make({ revision: 2 })), 'unauthorized');
  assert.equal(await submit(...make({ scope: 'different.scope' })), 'unauthorized');
  assert.equal(await submit(...make({ issued: 116 })), 'unauthorized');
  assert.equal(await submit(...make({ issued: 105, expires: 115 })), 'unauthorized');
  assert.equal(await submit(...make({}, undefined, generateKeyPairSync('ed25519'))), 'unauthorized');
  const ticket = make()[0];
  assert.equal(await submit(ticket, signPresentation(ticket, generateKeyPairSync('ed25519').privateKey)),
               'unauthorized');
  assert.equal(await submit(...make({ tenant: 'two' })), 'denied');
  assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 0);
});

test('a clock rollback does not reopen the ticket acceptance window', async (t) => {
  const { db, make, restart, setTime, submit } = fixture(t);
  assert.equal(await submit(...make()), 'queued');
  restart();
  setTime(110);
  assert.equal(await submit(...make({ order: 6 })), 'unavailable');
  assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 1);
});

test('a late successful enqueue preserves the completion time across restart and clock rollback', async (t) => {
  const { db, make, restart, setTime, submit } = fixture(t);
  const delayed = submit(...make());
  assert.equal(db.prepare('SELECT floor FROM ticket_clock WHERE id = 1').get().floor, 115);
  setTime(135);
  assert.equal(await delayed, 'queued');
  assert.equal(db.prepare('SELECT floor FROM ticket_clock WHERE id = 1').get().floor, 135);

  restart();
  setTime(120);
  assert.equal(await submit(...make({ order: 6, expires: 125 })), 'unavailable');
  assert.deepEqual(db.prepare('SELECT order_id FROM outbox').all().map(({ order_id }) => order_id), [5]);

  setTime(136);
  assert.equal(await submit(...make({ order: 6 })), 'queued');
});

test('a ticket expiring during execution preserves the completion time without queuing an effect', async (t) => {
  const { db, make, restart, setTime, submit } = fixture(t);
  const delayed = submit(...make({ expires: 125 }));
  setTime(135);
  assert.equal(await delayed, 'expired');
  assert.equal(db.prepare('SELECT floor FROM ticket_clock WHERE id = 1').get().floor, 135);

  restart();
  setTime(120);
  assert.equal(await submit(...make({ order: 6, expires: 130 })), 'unavailable');
  assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 0);
});

test('revocations survive restart and reject receipts that have not yet been claimed', async (t) => {
  const { db, make, submit, revoke, restart } = fixture(t);
  const cancelled = make();
  assert.equal(revoke(cancelled[0]), 'revoked');
  restart();
  assert.equal(await submit(...cancelled), 'revoked');
  assert.equal(db.prepare('SELECT count(*) AS n FROM used_tickets').get().n, 0);
  assert.equal(await submit(...make()), 'queued');
});

test('a newer verified release cuts off old admissions and already admitted writes on a shared database', async (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'aidefender-cutover-'));
  const root = join(directory, 'release');
  const databasePath = join(directory, 'state.db');
  const modulePath = 'guest.wasm';
  mkdirSync(root);
  const module = join(root, modulePath);
  writeFileSync(module, notifyGuest);
  const gateways = [];
  const db = new DatabaseSync(databasePath);
  t.after(() => {
    for (const gateway of gateways) gateway.close();
    db.close();
    unlinkSync(databasePath);
    unlinkSync(module);
    rmdirSync(root);
    rmdirSync(directory);
  });
  const issuer = generateKeyPairSync('ed25519');
  const signer = generateKeyPairSync('ed25519');
  const presenter = generateKeyPairSync('ed25519');
  const scope = 'shop.cutover';
  const options = (revision) => ({ databasePath, root, modulePath, issuer: issuer.publicKey, now: () => 115,
    envelope: createRelease(root, scope, revision, signer.privateKey), release: { scope, revision, key: signer.publicKey } });
  const receipt = (revision, order) => {
    const ticket = issueTicket({ scope, revision, tenant: 'one', user: 'owner', order,
      nonce: randomBytes(16).toString('base64url'), issued: 110, expires: 140 }, issuer.privateKey, presenter.publicKey);
    return [ticket, signPresentation(ticket, presenter.privateKey)];
  };

  const oldConfig = options(1);
  const old = new NotificationGateway(oldConfig);
  gateways.push(old);
  db.exec(`INSERT INTO orders VALUES ('one', 5, 'owner', 1, 'fixture/a', 1), ('one', 6, 'owner', 1, 'fixture/b', 1)`);
  const inFlight = old.submit(...receipt(1, 5));
  assert.equal(db.prepare('SELECT count(*) AS n FROM used_tickets').get().n, 1);

  const newest = new NotificationGateway(options(2));
  gateways.push(newest);
  assert.equal(await inFlight, 'release_rollback');
  assert.equal(await old.submit(...receipt(1, 5)), 'release_rollback');
  assert.equal(db.prepare('SELECT count(*) AS n FROM used_tickets').get().n, 1);
  assert.throws(() => new NotificationGateway(oldConfig), /Configured release rejected/u);
  assert.equal(await newest.submit(...receipt(2, 6)), 'queued');
  assert.deepEqual(db.prepare('SELECT order_id FROM outbox').all().map(({ order_id }) => order_id), [6]);
});

test('final transaction blocks an already admitted ticket when a separate writer revokes it', async (t) => {
  const { db, make, revoke, submit } = fixture(t);
  const receipt = make();
  const operation = submit(...receipt);
  assert.equal(db.prepare('SELECT count(*) AS n FROM used_tickets').get().n, 1);
  assert.equal(revoke(receipt[0]), 'revoked');
  assert.equal(await operation, 'revoked');
  assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 0);
});

test('late revocation does not undo a committed effect', async (t) => {
  const { db, make, revoke, submit } = fixture(t);
  const receipt = make();
  assert.equal(await submit(...receipt), 'queued');
  assert.equal(revoke(receipt[0]), 'revoked');
  assert.equal(await submit(...receipt), 'revoked');
  assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 1);
});

test('operator CLI revokes an admitted ticket even after release files are quarantined', async (t) => {
  const { db, make, submit, cliConfiguration, setTime, ticketFile, withoutArtifact } = fixture(t);
  const now = Math.floor(Date.now() / 1000);
  setTime(now);
  const receipt = make({ issued: now - 1, expires: now + 30 });
  const cli = fileURLToPath(new URL('../runtime/revoke_ticket.mjs', import.meta.url));
  const pending = submit(...receipt);
  assert.equal(db.prepare('SELECT count(*) AS n FROM used_tickets').get().n, 1);
  const arguments_ = ['--no-warnings', cli, cliConfiguration(), ticketFile(receipt[0])];
  const result = withoutArtifact(() => spawnSync(process.execPath, arguments_));
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout), { result: 'revoked' });
  // The CLI uses wall time and may have advanced the floor across a seconds boundary.
  setTime(db.prepare('SELECT floor FROM ticket_clock WHERE id = 1').get().floor);
  assert.equal(await pending, 'revoked');
  assert.equal(await submit(...receipt), 'revoked');
  assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 0);
});

function localPost(server, path, headers, body) {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port: server.address().port, method: 'POST', path, headers },
      (res) => {
        const chunks = [];
        res.on('data', (part) => chunks.push(part));
        res.on('end', () => resolve([res.statusCode, JSON.parse(Buffer.concat(chunks).toString('utf8'))]));
      });
    req.on('error', reject);
    req.end(body);
  });
}

test('loopback HTTP route accepts only one bound, bodyless, signed operation', async (t) => {
  const { currentGateway, make } = fixture(t);
  let server;
  try { server = await listenLocalGateway(currentGateway()); } catch (error) {
    if (['EACCES', 'EPERM'].includes(error.code)) return t.skip('loopback unavailable');
    throw error;
  }
  try {
    assert.equal(server.address().address, '127.0.0.1');
    const [ticket, proof] = make();
    const headers = { Authorization: `Bearer ${ticket}`, 'Defender-Proof': proof };
    assert.deepEqual(await localPost(server, '/notify?target=6', headers), [404, { result: 'not_found' }]);
    assert.deepEqual(await localPost(server, '/notify', { ...headers, 'Content-Length': 1 }, 'x'),
                     [400, { result: 'invalid_request' }]);
    assert.deepEqual(await localPost(server, '/notify', { ...headers, Authorization: [`Bearer ${ticket}`, 'unused'] }),
                     [401, { result: 'unauthorized' }]);
    assert.deepEqual(await localPost(server, '/notify', headers), [202, { result: 'queued' }]);
    assert.deepEqual(await localPost(server, '/notify', headers), [409, { result: 'already_processed' }]);
  } catch (error) {
    if (error.syscall === 'connect' && ['EACCES', 'EPERM'].includes(error.code)) {
      t.skip('loopback connections unavailable');
    } else {
      throw error;
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('one connection submits at most one bodyless operation while the first is pending', async (t) => {
  for (const version of ['1.0', '1.1']) {
    await t.test(`HTTP/${version}`, async (t) => {
      const submitted = [];
      let finish;
      const result = new Promise((resolve) => { finish = resolve; });
      let server;
      let socket;
      try {
        server = await listenLocalGateway({
          submit(ticket, proof) {
            submitted.push([ticket, proof]);
            return result;
          },
        });
        let received = 0;
        const bothRequests = new Promise((resolve) => {
          server.on('request', () => { if (++received === 2) resolve(); });
        });
        socket = createConnection({ host: '127.0.0.1', port: server.address().port });
        socket.setTimeout(3000, () => socket.destroy(new Error('Loopback test timed out')));
        await once(socket, 'connect');
        let reply = '';
        socket.setEncoding('utf8');
        socket.on('data', (text) => { reply += text; });
        const closed = once(socket, 'close');
        const post = (ticket) => [
          `POST /notify HTTP/${version}`, 'Host: 127.0.0.1', 'Connection: keep-alive', 'Content-Length: 0',
          `Authorization: Bearer ${ticket}`, 'Defender-Proof: fixture', '', '',
        ].join('\r\n');
        socket.write(post('first') + post('second'));
        await Promise.race([bothRequests, closed.then(() => assert.fail('Connection closed before both test requests arrived'))]);
        assert.deepEqual(submitted, [['first', 'fixture']]);
        finish('queued');
        await closed;
        assert.match(reply, /^HTTP\/1\.[01] 202\b/u);

        assert.deepEqual(await localPost(server, '/notify', {
          Authorization: 'Bearer separate', 'Defender-Proof': 'fixture',
        }), [202, { result: 'queued' }]);
        assert.deepEqual(submitted, [['first', 'fixture'], ['separate', 'fixture']]);
      } catch (error) {
        if (['EACCES', 'EPERM'].includes(error.code)) t.skip('loopback unavailable');
        else throw error;
      } finally {
        finish('queued');
        socket?.destroy();
        if (server) await new Promise((resolve) => server.close(resolve));
      }
    });
  }
});

test('operator CLI boots with public trust keys and serves a signed operation', async (t) => {
  const { cliConfiguration, db, make } = fixture(t);
  const cli = fileURLToPath(new URL('../runtime/listen_gateway.mjs', import.meta.url));
  const child = spawn(process.execPath, ['--no-warnings', cli, cliConfiguration()], { windowsHide: true });
  const closed = once(child, 'close');
  const timer = setTimeout(() => child.kill('SIGKILL'), 4000);
  try {
    const [chunk] = await Promise.race([once(child.stdout, 'data'), closed.then(() => {
      throw new Error('gateway exited before startup');
    })]);
    const match = /listening on 127\.0\.0\.1:(\d+)/u.exec(chunk.toString('utf8'));
    assert.ok(match);
    const now = Math.floor(Date.now() / 1000);
    const [ticket, proof] = make({ issued: now - 1, expires: now + 30 });
    const endpoint = { address: () => ({ port: Number(match[1]) }) };
    const value = await localPost(endpoint, '/notify', { Authorization: `Bearer ${ticket}`, 'Defender-Proof': proof });
    assert.deepEqual(value, [202, { result: 'queued' }]);
    assert.equal(db.prepare('SELECT count(*) AS n FROM outbox').get().n, 1);
  } catch (error) {
    if (error.syscall === 'connect' && ['EACCES', 'EPERM'].includes(error.code)) {
      t.skip('loopback connections unavailable');
    } else {
      throw error;
    }
  } finally {
    clearTimeout(timer);
    child.kill('SIGTERM');
    await closed;
  }
});
