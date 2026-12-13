import assert from 'node:assert/strict';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { NotificationHost } from '../runtime/outbox.mjs';

// (func (export "run") (param i32) (result i32) (call $notify_owner (local.get 0)))
const notifyOwner = Uint8Array.from([
  0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
  1, 6, 1, 0x60, 1, 0x7f, 1, 0x7f,
  2, 25, 1, 8, ...Buffer.from('defender'), 12, ...Buffer.from('notify_owner'), 0, 0,
  3, 2, 1, 0,
  7, 7, 1, 3, ...Buffer.from('run'), 0, 1,
  10, 8, 1, 6, 0, 0x20, 0, 0x10, 0, 0x0b,
]);

test('outbox reports duplicate only for a matching, still authorized notification', async (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'aidefender-outbox-consistency-'));
  const path = join(directory, 'fixture.db');
  const host = new NotificationHost(path);
  const editor = new DatabaseSync(path);
  t.after(() => {
    editor.close();
    host.close();
    unlinkSync(path);
    rmdirSync(directory);
  });
  editor.exec("INSERT INTO orders VALUES ('shop', 1, 'owner', 1, 'fixture/a', 1)");
  const request = () => host.notify(notifyOwner, { tenant: 'shop', user: 'owner' }, 1, 3000);
  assert.equal(await request(), 'queued');
  assert.equal(await request(), 'duplicate');

  const changedVersion = request();
  editor.exec("UPDATE orders SET version = 2, recipient = 'fixture/b'");
  assert.equal(await changedVersion, 'stale');
  assert.equal(await request(), 'queued');

  editor.exec("UPDATE orders SET recipient = 'fixture/c'");
  assert.equal(await request(), 'stale');

  editor.exec("UPDATE orders SET recipient = 'fixture/b'");
  const changedOwner = request();
  editor.exec("UPDATE orders SET owner = 'new-owner'");
  assert.equal(await changedOwner, 'stale');
  assert.equal(await request(), 'denied');

  const rows = editor.prepare('SELECT version, recipient FROM outbox ORDER BY version').all();
  assert.deepEqual(rows.map(({ version, recipient }) => [version, recipient]), [[1, 'fixture/a'], [2, 'fixture/b']]);
});
