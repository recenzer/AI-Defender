import assert from 'node:assert/strict';
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadLocalFileBroker } from '../runtime/local_file_broker.mjs';

const approved = { route: 'instructions', bodyBase64: Buffer.from('approved text\n').toString('base64') };

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'aidefender-local-files-'));
  const file = join(directory, 'files.json');
  t.after(() => {
    try { unlinkSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    rmdirSync(directory);
  });
  return file;
}

test('only approved bytes survive deletion of the prepared input', (t) => {
  const file = fixture(t);
  writeFileSync(file, JSON.stringify({ version: 1, files: [approved] }) + '\n');
  const broker = loadLocalFileBroker(file);
  unlinkSync(file);

  const reply = broker.get({ route: 'instructions' });
  assert.deepEqual(reply, { status: 'ok', body: Buffer.from('approved text\n') });
  reply.body.fill(0);
  assert.deepEqual(broker.get({ route: 'instructions' }).body, Buffer.from('approved text\n'));
  for (const request of [{ route: 'private' }, { route: 'instructions', path: 'other.txt' }, { route: 'INSTRUCTIONS' }]) {
    assert.deepEqual(broker.get(request), { status: 'denied' });
  }
  const controller = new AbortController();
  controller.abort();
  assert.deepEqual(broker.get({ route: 'instructions' }, controller.signal), { status: 'denied' });
});

test('snapshot rejects ambiguous fields, repeated routes and oversized decoded data', (t) => {
  const file = fixture(t);
  const invalid = [
    '{"version":1,"version":1,"files":[]}',
    JSON.stringify({ version: 1, files: [approved, approved] }),
    JSON.stringify({ version: 1, files: [{ ...approved, bodyBase64: 'Zg==' + '\n' }] }),
    JSON.stringify({ version: 1, files: [{ ...approved, bodyBase64: Buffer.alloc(128 * 1024 + 1).toString('base64') }] }),
  ];
  for (const contents of invalid) {
    writeFileSync(file, contents);
    assert.throws(() => loadLocalFileBroker(file));
  }
});
