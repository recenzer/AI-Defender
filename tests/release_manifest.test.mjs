import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createRelease, loadVerifiedModule, verifyRelease } from '../runtime/release_manifest.mjs';

const scope = 'samples.production';
const keys = generateKeyPairSync('ed25519');

function deployment(t) {
  const scratch = mkdtempSync(join(tmpdir(), 'aidefender-release-'));
  const root = join(scratch, 'artifact');
  const dirs = [scratch, root, join(root, 'assets')];
  mkdirSync(dirs[2], { recursive: true });
  const files = [];
  function artifact(name, bytes) {
    const path = join(root, name);
    if (!files.includes(path)) files.push(path);
    writeFileSync(path, bytes);
    return path;
  }
  t.after(() => {
    for (const file of files) {
      try { unlinkSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    for (const dir of dirs.reverse()) rmdirSync(dir);
  });
  artifact('index.txt', 'data');
  artifact('assets/app.dat', Buffer.alloc(100_000, 0x7f));
  return { root, scratch, artifact, files };
}

test('exact files, scope, revision and verified public key are all required', (t) => {
  const { root } = deployment(t);
  const release = createRelease(root, scope, 12, keys.privateKey);
  assert.deepEqual(release, createRelease(root, scope, 12, keys.privateKey));
  assert.deepEqual(verifyRelease(root, release, scope, 12, keys.publicKey), { verified: true, files: 2 });
  assert.equal(verifyRelease(root, release, scope, 13, keys.publicKey).reason, 'scope_or_revision_mismatch');
  assert.equal(verifyRelease(root, release, 'samples.staging', 12, keys.publicKey).reason, 'scope_or_revision_mismatch');
  assert.equal(verifyRelease(root, release, scope, 12, generateKeyPairSync('ed25519').publicKey).reason,
               'signature_invalid');
});

test('rejects changed bytes, additions and missing files', (t) => {
  const { root, artifact } = deployment(t);
  const release = createRelease(root, scope, 1, keys.privateKey);
  const check = () => verifyRelease(root, release, scope, 1, keys.publicKey);
  const small = artifact('index.txt', 'diff');
  assert.equal(check().reason, 'contents_mismatch');
  artifact('index.txt', 'data');
  const extra = artifact('new.js', 'synthetic');
  assert.equal(check().reason, 'contents_mismatch');
  unlinkSync(extra);
  assert.equal(check().verified, true);
  unlinkSync(small);
  assert.equal(check().reason, 'contents_mismatch');
});

test('signed metadata cannot direct the verifier to open outside the release', (t) => {
  const { root } = deployment(t);
  const release = createRelease(root, scope, 1, keys.privateKey);
  const claimed = JSON.parse(Buffer.from(release.payload, 'base64'));
  claimed.files[0].path = '../outside';
  const payload = Buffer.from(JSON.stringify(claimed));
  assert.equal(verifyRelease(root, { ...release, payload: payload.toString('base64') }, scope, 1, keys.publicKey).reason,
               'signature_invalid');
  const signed = { payload: payload.toString('base64'), signature: sign(null, payload, keys.privateKey).toString('base64') };
  assert.equal(verifyRelease(root, signed, scope, 1, keys.publicKey).reason, 'contents_mismatch');
});

test('rejects a symbolic link even when it points within the release', (t) => {
  const { root, files } = deployment(t);
  const release = createRelease(root, scope, 1, keys.privateKey);
  const target = join(root, 'alias.txt');
  try { symlinkSync('index.txt', target, 'file'); } catch (error) {
    if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) return t.skip('symbolic link not available');
    throw error;
  }
  files.push(target);
  assert.throws(() => createRelease(root, scope, 1, keys.privateKey));
  assert.equal(verifyRelease(root, release, scope, 1, keys.publicKey).reason, 'contents_unavailable');
});

test('CLI round trip with separate keys and expected revision', (t) => {
  const { root, scratch, files } = deployment(t);
  const privatePath = join(scratch, 'sign.pem');
  const publicPath = join(scratch, 'verify.pem');
  const manifestPath = join(scratch, 'release.json');
  files.push(privatePath, publicPath, manifestPath);
  writeFileSync(privatePath, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(publicPath, keys.publicKey.export({ type: 'spki', format: 'pem' }));
  const cli = fileURLToPath(new URL('../runtime/release_cli.mjs', import.meta.url));
  const output = execFileSync(process.execPath, [cli, 'create', root, scope, '1', privatePath]);
  writeFileSync(manifestPath, output);
  const verified = spawnSync(process.execPath, [cli, 'verify', root, scope, '1', publicPath, manifestPath]);
  assert.equal(verified.status, 0);
  assert.deepEqual(JSON.parse(verified.stdout), { verified: true, files: 2 });
  const stale = spawnSync(process.execPath, [cli, 'verify', root, scope, '2', publicPath, manifestPath]);
  assert.equal(stale.status, 1);
  assert.equal(JSON.parse(stale.stdout).reason, 'scope_or_revision_mismatch');
});

test('operator acceptance remembers verified bytes across processes and key rotation', (t) => {
  const { root, scratch, artifact, files } = deployment(t);
  const publicPath = join(scratch, 'verify.pem');
  const manifestPath = join(scratch, 'release.json');
  const statePath = join(scratch, 'state.db');
  files.push(publicPath, manifestPath, statePath);
  const cli = fileURLToPath(new URL('../runtime/release_cli.mjs', import.meta.url));
  function accept(revision, manifest, publicKey = keys.publicKey, state = statePath) {
    writeFileSync(publicPath, publicKey.export({ type: 'spki', format: 'pem' }));
    writeFileSync(manifestPath, JSON.stringify(manifest));
    const result = spawnSync(process.execPath,
      [cli, 'accept', root, scope, String(revision), publicPath, manifestPath, state], { encoding: 'utf8' });
    return { exit: result.status, body: result.stdout ? JSON.parse(result.stdout) : null };
  }
  const initial = createRelease(root, scope, 1, keys.privateKey);
  const higher = createRelease(root, scope, 9, keys.privateKey);
  const rejected = accept(9, { ...higher, signature: Buffer.alloc(64).toString('base64') });
  assert.equal(rejected.body.reason, 'signature_invalid');
  assert.equal(existsSync(statePath), false);
  assert.equal(accept(1, initial).body.status, 'activated');
  assert.equal(accept(1, initial).body.status, 'current');

  artifact('index.txt', 'new bytes');
  assert.equal(accept(9, higher).body.reason, 'contents_mismatch');
  const repeated = accept(1, createRelease(root, scope, 1, keys.privateKey));
  assert.deepEqual(repeated, { exit: 1, body: { verified: true, accepted: false,
    status: 'release_revision_conflict', files: 2 } });
  const second = createRelease(root, scope, 2, keys.privateKey);
  assert.equal(accept(2, second).body.status, 'activated');
  const rotated = generateKeyPairSync('ed25519');
  assert.equal(accept(2, createRelease(root, scope, 2, rotated.privateKey), rotated.publicKey).body.status, 'current');
  artifact('index.txt', 'data');
  assert.deepEqual(accept(1, initial), { exit: 1, body: { verified: true, accepted: false,
    status: 'release_rollback', files: 2 } });
  assert.equal(accept(3, createRelease(root, scope, 3, keys.privateKey)).body.status, 'activated');

  const inTree = join(root, 'state.db');
  assert.equal(accept(3, createRelease(root, scope, 3, keys.privateKey), keys.publicKey, inTree).exit, 2);
  assert.equal(existsSync(inTree), false);
});

test('module loader returns exactly the checked bytes and never opens a relative escape', (t) => {
  const { root, artifact } = deployment(t);
  const module = Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
  artifact('assets/module.wasm', module);
  const release = createRelease(root, scope, 1, keys.privateKey);
  const policy = { scope, revision: 1, key: keys.publicKey };
  assert.equal(loadVerifiedModule(root, release, policy, '../module.wasm'), null);
  assert.equal(loadVerifiedModule(root, release, policy, 'assets/app.dat'), null);
  const checked = loadVerifiedModule(root, release, policy, 'assets/module.wasm');
  assert.deepEqual(checked, module);
  artifact('assets/module.wasm', Buffer.from('new data'));
  assert.equal(loadVerifiedModule(root, release, policy, 'assets/module.wasm'), null);
  assert.deepEqual(checked, module);
});
