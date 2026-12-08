import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { MAX_ACTIVE_GUESTS, runModule } from '../runtime/supervisor.mjs';
import { NotificationHost } from '../runtime/outbox.mjs';
import { createRelease } from '../runtime/release_manifest.mjs';

const wasmHeader = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0];
const section = (id, bytes) => [id, bytes.length, ...bytes];
const text = (value) => [value.length, ...Buffer.from(value, 'ascii')];

function build({ scope, command, instructions }) {
  const imports = scope ? section(2, [1, ...text(scope), ...text(command), 0, 0]) : [];
  const body = [0, ...instructions, 0x0b];
  return Uint8Array.from([
    ...wasmHeader,
    ...section(1, [1, 0x60, 1, 0x7f, 1, 0x7f]),
    ...imports,
    ...section(3, [1, 0]),
    ...section(7, [1, ...text('run'), 0, scope ? 1 : 0]),
    ...section(10, [1, body.length, ...body]),
  ]);
}

test('only the authorized handle can yield a notification intent', async () => {
  const guest = { scope: 'defender', command: 'notify_owner' };
  const same = build({ ...guest, instructions: [0x20, 0, 0x10, 0] });
  const different = build({ ...guest, instructions: [0x41, 5, 0x10, 0] });
  assert.deepEqual(await runModule(same, 4, 3000), { status: 'ok', notify: true });
  const denied = await runModule(different, 4, 3000);
  assert.equal(denied.notify, false);
  assert.ok(['ok', 'denied'].includes(denied.status));
});

test('denied modules and trapped modules never publish effects', async () => {
  const missing = build({ scope: 'host', command: 'filesystem', instructions: [0x41, 0] });
  const trapped = build({
    scope: 'defender', command: 'notify_owner', instructions: [0x20, 0, 0x10, 0, 0x1a, 0],
  });
  assert.deepEqual(await runModule(missing, 1, 3000), { status: 'denied', notify: false });
  assert.deepEqual(await runModule(trapped, 1, 3000), { status: 'denied', notify: false });
});

test('time-limited child does not release a staged effect', async () => {
  // Stage a synthetic effect, then loop locally until the supervisor kills the child.
  const looping = build({ scope: 'defender', command: 'notify_owner', instructions: [
    0x20, 0, 0x10, 0, 0x1a, 0x03, 0x40, 0x0c, 0, 0x0b, 0x41, 1,
  ] });
  assert.deepEqual(await runModule(looping, 1, 850), { status: 'deadline', notify: false });
});

test('malformed launcher inputs fail before process launch', async () => {
  assert.deepEqual(await runModule(Uint8Array.from(wasmHeader), -1), {
    status: 'invalid_request', notify: false,
  });
  assert.deepEqual(await runModule(new Uint8Array(64 * 1024 + 1), 0), {
    status: 'invalid_request', notify: false,
  });
});

test('one node admits at most four simultaneous guests and recovers after deadlines', async () => {
  const looping = build({ instructions: [0x03, 0x40, 0x0c, 0, 0x0b, 0x41, 0] });
  const operations = Array.from({ length: MAX_ACTIVE_GUESTS }, () => runModule(looping, 1, 850));
  const normal = build({ instructions: [0x41, 0] });
  assert.deepEqual(await runModule(normal, 1), { status: 'busy', notify: false });
  for (const result of await Promise.all(operations)) {
    assert.deepEqual(result, { status: 'deadline', notify: false });
  }
  assert.deepEqual(await runModule(normal, 1, 3000), { status: 'ok', notify: false });
});

test('only the correct tenant and owner can queue a fixed effect, exactly once', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ai-defender-outbox-'));
  const path = join(dir, 'sample.db');
  const service = new NotificationHost(path);
  const fixture = new DatabaseSync(path);
  try {
    fixture.exec(`INSERT INTO orders VALUES
      ('one', 5, 'owner', 1, 'fixture/a', 1), ('two', 5, 'another', 1, 'fixture/b', 1),
      ('one', 6, 'owner', 1, 'fixture/a', 1), ('one', 7, 'owner', 2, 'fixture/a', 1)`);
    const module = build({ scope: 'defender', command: 'notify_owner', instructions: [0x20, 0, 0x10, 0] });
    const principal = { tenant: 'one', user: 'owner' };
    assert.equal(await service.notify(module, { ...principal, tenant: 'two' }, 5, 3000), 'denied');
    assert.equal(await service.notify(module, { ...principal, user: 'another' }, 5, 3000), 'denied');
    const submitted = await Promise.all([service.notify(module, principal, 5, 3000),
                                       service.notify(module, principal, 5, 3000)]);
    assert.deepEqual(submitted.sort(), ['duplicate', 'queued']);

    const stale = service.notify(module, principal, 6, 3000);
    fixture.exec("UPDATE orders SET recipient = 'fixture/c' WHERE tenant = 'one' AND id = 6");
    assert.equal(await stale, 'stale');
    const reassigned = service.notify(module, principal, 7, 3000);
    fixture.exec("UPDATE orders SET owner = 'another', version = 3 WHERE tenant = 'one' AND id = 7");
    assert.equal(await reassigned, 'stale');
    const rows = fixture.prepare('SELECT recipient, template FROM outbox').all();
    assert.deepEqual(rows.map((row) => ({ ...row })), [{ recipient: 'fixture/a', template: 'order-ready' }]);
  } finally {
    fixture.close();
    service.close();
    unlinkSync(path);
    rmdirSync(dir);
  }
});

test('a tampered release cannot reach the outbox even with a valid order and principal', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ai-defender-delivery-'));
  const path = join(dir, 'sample.db');
  const releaseRoot = join(dir, 'release');
  const modulePath = join(releaseRoot, 'guest.wasm');
  mkdirSync(releaseRoot);
  const service = new NotificationHost(path);
  const fixture = new DatabaseSync(path);
  try {
    fixture.exec(`INSERT INTO orders VALUES
      ('one', 5, 'owner', 1, 'fixture/a', 1), ('one', 6, 'owner', 1, 'fixture/b', 1)`);
    const principal = { tenant: 'one', user: 'owner' };
    const module = build({ scope: 'defender', command: 'notify_owner', instructions: [0x20, 0, 0x10, 0] });
    writeFileSync(modulePath, module);
    const keys = generateKeyPairSync('ed25519');
    const policy = { scope: 'outbox', revision: 1, key: keys.publicKey };
    const signed = createRelease(releaseRoot, policy.scope, policy.revision, keys.privateKey);
    assert.equal(await service.notifyReleased(releaseRoot, signed, policy, 'guest.wasm', principal, 5, 3000),
                 'queued');
    writeFileSync(modulePath, Buffer.concat([module, Buffer.from([0, 1, 0])]));
    assert.equal(await service.notifyReleased(releaseRoot, signed, policy, 'guest.wasm', principal, 6, 3000),
                 'unverified_release');
    assert.deepEqual(fixture.prepare('SELECT order_id FROM outbox').all().map(({ order_id }) => order_id), [5]);
  } finally {
    fixture.close();
    service.close();
    unlinkSync(path);
    unlinkSync(modulePath);
    rmdirSync(releaseRoot);
    rmdirSync(dir);
  }
});
