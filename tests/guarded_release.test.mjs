import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { collectSshContexts } from '../runtime/collect_ssh.mjs';
import { createRelease, verifyRelease, withArtifactSnapshot } from '../runtime/release_manifest.mjs';
import { signObservation, verifyObservation } from '../runtime/snapshot_attestation.mjs';

const python = process.env.AIDEFENDER_TEST_PYTHON;
const scope = 'shop.production';
const revision = 17;
const cli = fileURLToPath(new URL('../runtime/guarded_release.mjs', import.meta.url));

function fixture(t) {
  const home = mkdtempSync(join(tmpdir(), 'aidefender-gate-tests-'));
  const artifact = join(home, 'artifact');
  const evidence = join(home, 'evidence');
  mkdirSync(artifact);
  mkdirSync(evidence);
  const dirs = [artifact, evidence, home];
  const files = new Set();
  const keys = generateKeyPairSync('ed25519');
  function track(directory, name) {
    const path = join(directory, name);
    files.add(path);
    return path;
  }
  function write(directory, name, contents) {
    const path = track(directory, name);
    writeFileSync(path, typeof contents === 'string' ? contents : JSON.stringify(contents));
    return path;
  }
  const keyPath = write(home, 'sign.pem', keys.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  chmodSync(keyPath, 0o600);
  const planPath = write(evidence, 'plan.json', { version: 1, scope, revision, checks: [
    { id: 'release-text', kind: 'scan', threshold: 'high' },
    { id: 'trusted-http', kind: 'http', file: 'http.json', threshold: 'high' },
  ] });
  const app = write(artifact, 'worker.py', 'value = 1\n');
  const original = { scheme: 'https', status: 204, require_hsts: true,
                     headers: [['Strict-Transport-Security', 'max-age=300']] };
  const trusted = write(evidence, 'http.json', original);
  const runGate = (nodeOptions, options) => spawnSync(process.execPath, [
    ...nodeOptions, cli, python, artifact, evidence, planPath, scope, String(revision), keyPath, ...options,
  ], { encoding: 'utf8' });
  const run = (...options) => runGate([], options);
  t.after(() => {
    for (const file of files) {
      try { unlinkSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    for (const dir of dirs) rmdirSync(dir);
  });
  return { artifact, evidence, keys, write, track, app, original, trusted, run, runGate, home, planPath };
}

function cleanupFailurePreload(home, write, prefix) {
  return write(home, 'cleanup-failure.cjs', `
const fs = require('node:fs');
const { syncBuiltinESMExports } = require('node:module');
const { basename } = require('node:path');
const remove = fs.rmdirSync;
fs.rmdirSync = (path, ...args) => {
  remove(path, ...args);
  if (basename(path).startsWith(${JSON.stringify(prefix)})) {
    // Model a late cleanup failure without leaving the test snapshot on disk.
    throw new Error('Synthetic snapshot cleanup failure');
  }
};
syncBuiltinESMExports();
`);
}

test('a changing original cannot alter the captured bytes or get an approval for new bytes', (t) => {
  const { artifact, app, keys } = fixture(t);
  withArtifactSnapshot(artifact, (snapshot) => {
    writeFileSync(app, 'value = 2\n');
    assert.equal(readFileSync(join(snapshot, 'worker.py'), 'utf8'), 'value = 1\n');
    const envelope = createRelease(snapshot, scope, revision, keys.privateKey);
    assert.equal(verifyRelease(artifact, envelope, scope, revision, keys.publicKey).reason, 'contents_mismatch');
  });
});

test('CLI emits a verified signature only after all trusted checks pass',
  { skip: !python || !isAbsolute(python) ? 'set AIDEFENDER_TEST_PYTHON to a trusted absolute executable' : false }, (t) => {
    const { artifact, app, keys, run, write, original, trusted } = fixture(t);
    // This would stop Python if candidate code ran on startup. It is just scanned text.
    write(artifact, 'sitecustomize.py', 'raise RuntimeError("candidate code must never run")\n');
    const pass = run();
    assert.equal(pass.status, 0, pass.stderr);
    assert.equal(verifyRelease(artifact, JSON.parse(pass.stdout), scope, revision, keys.publicKey).verified, true);

    const marker = 'npm_' + 'Vf2'.repeat(12);
    const address = write(artifact, marker + '.txt', 'ordinary release fixture');
    const blockedPath = run();
    assert.equal(blockedPath.status, 1, blockedPath.stderr);
    assert.equal(blockedPath.stdout, '');
    assert.ok(!blockedPath.stderr.includes(marker));
    unlinkSync(address);

    writeFileSync(app, 'token = "ghp_' + 'X'.repeat(36) + '"\n');
    const blocked = run();
    assert.equal(blocked.status, 1, blocked.stderr);
    assert.equal(blocked.stdout, '');
    assert.ok(!blocked.stderr.includes('ghp_'));

    writeFileSync(app, 'value = 1\n');
    write(artifact, 'http.json', original);
    unlinkSync(trusted);
    const incomplete = run();
    assert.equal(incomplete.status, 2);
    assert.equal(incomplete.stdout, '');
  });

test('a failed snapshot cleanup cannot publish a signature',
  { skip: !python || !isAbsolute(python) ? 'set AIDEFENDER_TEST_PYTHON to a trusted absolute executable' : false }, (t) => {
    const { run, runGate, home, write } = fixture(t);
    const preload = cleanupFailurePreload(home, write, 'aidefender-promotion-');
    const ordinary = run();
    assert.equal(ordinary.status, 0, ordinary.stderr);
    assert.ok(JSON.parse(ordinary.stdout).signature);

    const failed = runGate(['--require', preload], []);
    assert.equal(failed.status, 2, failed.stderr);
    assert.equal(failed.stdout.length, 0);
    assert.match(failed.stderr, /release assessment could not authorize signing/u);
  });

test('attested release requires fresh collector bytes for the exact target and artifact',
  { skip: !python || !isAbsolute(python) ? 'set AIDEFENDER_TEST_PYTHON to a trusted absolute executable' : false }, (t) => {
    const { artifact, app, evidence, keys, run, runGate, write, original, trusted, home, planPath } = fixture(t);
    write(artifact, 'package-lock.json', { lockfileVersion: 3, packages: {
      'node_modules/release-fixture': { version: '1.0.0' },
    } });
    const dependencyEvidence = JSON.stringify({
      version: 1, source: 'https://api.osv.dev/v1/querybatch', started_at: Math.floor(Date.now() / 1000),
      queries: [{ ecosystem: 'npm', name: 'release-fixture', version: '1.0.0', advisories: [] }],
    });
    const dependencyFile = write(evidence, 'dependencies.json', dependencyEvidence);
    const plan = JSON.parse(readFileSync(planPath, 'utf8'));
    plan.checks.push({ id: 'release-deps', kind: 'advisories', file: 'dependencies.json',
      sha256: createHash('sha256').update(dependencyEvidence).digest('hex') });
    writeFileSync(planPath, JSON.stringify(plan));
    const collector = generateKeyPairSync('ed25519');
    const privatePath = write(home, 'collector-secret.pem', collector.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    write(evidence, 'collector.pem', collector.publicKey.export({ type: 'spki', format: 'pem' }));
    const tool = fileURLToPath(new URL('../runtime/snapshot_cli.mjs', import.meta.url));
    const invoke = (...args) => spawnSync(process.execPath, [tool, ...args], { encoding: 'utf8' });
    const prepared = invoke('prepare', artifact, planPath, scope, String(revision));
    assert.equal(prepared.status, 0, prepared.stderr);
    const context = write(evidence, 'challenge.json', prepared.stdout);
    const signed = invoke('sign', context, 'trusted-http', 'http', 'web-one', trusted,
                          privatePath, String(Math.floor(Date.now() / 1000)));
    assert.equal(signed.status, 0, signed.stderr);
    const control = {
      version: 1, challenge: 'challenge.json', snapshots: [
        { check: 'trusted-http', target: 'web-one', key: 'collector.pem', envelope: 'signed.json' },
      ],
    };
    const controls = write(evidence, 'control.json', control);
    let response = run('--attested', controls);
    assert.equal(response.status, 2);
    assert.equal(response.stdout, '');
    write(evidence, 'signed.json', signed.stdout);

    // The ordinary evidence file can differ; only the verified bytes feed the gate.
    write(evidence, 'http.json', { ...original, headers: [] });
    response = run('--attested', controls);
    assert.equal(response.status, 0, response.stderr);
    assert.equal(verifyRelease(artifact, JSON.parse(response.stdout), scope, revision, keys.publicKey).verified, true);

    // Both modes must compare the exact dependency evidence bytes pinned in the plan.
    writeFileSync(dependencyFile, dependencyEvidence + '\n');
    for (const options of [[], ['--attested', controls]]) {
      const changed = run(...options);
      assert.equal(changed.status, 2, changed.stderr);
      assert.equal(changed.stdout, '');
      assert.match(changed.stderr, /dependency_evidence_digest_mismatch/u);
    }
    writeFileSync(dependencyFile, dependencyEvidence);

    const preload = cleanupFailurePreload(home, write, 'aidefender-evidence-');
    const cleanupFailed = runGate(['--require', preload], ['--attested', controls]);
    assert.equal(cleanupFailed.status, 2, cleanupFailed.stderr);
    assert.equal(cleanupFailed.stdout, '');

    write(evidence, 'control.json', { ...control, snapshots: [{ ...control.snapshots[0], target: 'web-two' }] });
    response = run('--attested', controls);
    assert.equal(response.status, 2);
    assert.equal(response.stdout, '');
    write(evidence, 'control.json', control);
    writeFileSync(app, 'value = 2\n');
    response = run('--attested', controls);
    assert.equal(response.status, 2);
    assert.equal(response.stdout, '');
  });

const liveWindows = process.platform === 'win32' && process.env.AIDEFENDER_TEST_WINDOWS_SNAPSHOT === '1' &&
  python && isAbsolute(python);
test('the actual local Windows policy can produce signed evidence for the release gate',
  { skip: !liveWindows && 'set AIDEFENDER_TEST_WINDOWS_SNAPSHOT=1 and AIDEFENDER_TEST_PYTHON on Windows' }, (t) => {
    const { artifact, evidence, keys, run, write, home, planPath } = fixture(t);
    const collector = generateKeyPairSync('ed25519');
    const target = 'fixture-win';
    const check = 'win-at-release';
    const key = write(home, 'collector-secret.pem', collector.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    write(evidence, 'collector.pem', collector.publicKey.export({ type: 'spki', format: 'pem' }));
    write(evidence, 'plan.json', { version: 1, scope, revision, checks: [
      { id: 'release-text', kind: 'scan', threshold: 'high' },
      { id: check, kind: 'windows', file: 'windows.json', threshold: 'high' },
    ] });
    const tool = fileURLToPath(new URL('../runtime/snapshot_cli.mjs', import.meta.url));
    const invoke = (...args) => spawnSync(process.execPath, [tool, ...args], { encoding: 'utf8', timeout: 25000 });
    const prepared = invoke('prepare', artifact, planPath, scope, String(revision));
    assert.equal(prepared.status, 0, prepared.stderr);
    const context = write(evidence, 'challenge.json', prepared.stdout);
    const result = invoke('collect-windows', context, check, target, key);
    assert.equal(result.status, 0, result.stderr);
    const envelope = JSON.parse(result.stdout);
    const body = verifyObservation(JSON.parse(prepared.stdout), check, 'windows', target, envelope, collector.publicKey);
    const snapshot = JSON.parse(body);
    assert.deepEqual(snapshot.firewall.profiles.map(({ Name }) => Name), ['Domain', 'Private', 'Public']);
    assert.ok(Object.hasOwn(snapshot.defender, 'AMRunningMode'));

    write(evidence, 'windows.json', body.toString('utf8'));
    const ordinary = run();
    assert.ok([0, 1, 2].includes(ordinary.status), ordinary.stderr);
    const controls = write(evidence, 'control.json', { version: 1, challenge: 'challenge.json', snapshots: [
      { check, target, key: 'collector.pem', envelope: 'signed.json' },
    ] });
    write(evidence, 'signed.json', envelope);
    write(evidence, 'windows.json', { invalid: 'fixture' });
    const signed = run('--attested', controls);
    assert.equal(signed.status, ordinary.status, signed.stderr);
    t.diagnostic(`Live Windows evidence gate status: ${signed.status}`);
    if (signed.status === 0) {
      assert.equal(verifyRelease(artifact, JSON.parse(signed.stdout), scope, revision, keys.publicKey).verified, true);
    } else assert.equal(signed.stdout, '');

    // Whitespace leaves the policy result unchanged and still has to invalidate the signature.
    const altered = Buffer.concat([body, Buffer.from('\n')]);
    write(evidence, 'signed.json', { ...envelope, contents: altered.toString('base64') });
    const corrupted = run('--attested', controls);
    assert.equal(corrupted.status, 2, corrupted.stderr);
    assert.equal(corrupted.stdout, '');

    const fixtureFile = fileURLToPath(new URL('../examples/windows-snapshot.json', import.meta.url));
    const bad = JSON.parse(readFileSync(fixtureFile, 'utf8'));
    bad.firewall.profiles[0].Enabled = false;
    const badFile = write(evidence, 'bad-fixture.json', bad);
    const signedBad = invoke('sign', context, check, 'windows', target, badFile, key,
      String(Math.floor(Date.now() / 1000)));
    assert.equal(signedBad.status, 0, signedBad.stderr);
    write(evidence, 'signed.json', signedBad.stdout);
    const blocked = run('--attested', controls);
    assert.equal(blocked.status, 1, blocked.stderr);
    assert.equal(blocked.stdout, '');
  });

const sshd = process.env.AIDEFENDER_TEST_SSHD;
const keygen = process.env.AIDEFENDER_TEST_SSH_KEYGEN;
const liveSsh = sshd && keygen && python && [sshd, keygen, python].every(isAbsolute);
test('a fresh SSH collector rejects missing LogLevel', (t) => {
  const { home, write } = fixture(t);
  const config = write(home, 'sshd_config', 'PasswordAuthentication no\n');
  const check = 'ssh-at-release';
  const plan = { version: 1, checks: [{ id: check, kind: 'ssh-contexts',
    platform: process.platform === 'win32' ? 'windows' : 'unix',
    contexts: [{ id: 'one', user: 'fixture', host: '192.0.2.10', addr: '192.0.2.10', laddr: '192.0.2.1', lport: 22 }] }] };
  const output = () => ({ status: 0, stdout: Buffer.from('passwordauthentication no\n'), stderr: Buffer.alloc(0) });
  assert.throws(() => collectSshContexts(process.execPath, config, Buffer.from(JSON.stringify(plan)), check, output),
    /OpenSSH did not report LogLevel/u);
});

test('real sshd test mode blocks a release when only one required Match context is unsafe',
  { skip: !liveSsh && 'Set AIDEFENDER_TEST_SSHD, AIDEFENDER_TEST_SSH_KEYGEN and AIDEFENDER_TEST_PYTHON' }, (t) => {
    const { artifact, evidence, keys, run, write, track, home, planPath } = fixture(t);
    const target = 'fixture-ssh';
    const check = 'ssh-at-release';
    const collector = generateKeyPairSync('ed25519');
    const signer = write(home, 'collector-secret.pem', collector.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    write(evidence, 'collector.pem', collector.publicKey.export({ type: 'spki', format: 'pem' }));
    const hostKey = track(home, 'host.key');
    track(home, 'host.key.pub');
    const generated = spawnSync(keygen, ['-q', '-t', 'ed25519', '-N', '', '-f', hostKey], { encoding: 'utf8' });
    assert.equal(generated.status, 0, 'Fixture host key generation failed');
    function configFile(unsafe, logLevel = 'INFO') {
      return write(home, 'sshd_config', [`HostKey "${hostKey.replaceAll('\\', '/')}"`, 'PasswordAuthentication no',
        'PermitEmptyPasswords no', 'PubkeyAuthentication yes', 'AuthenticationMethods any', 'DisableForwarding yes',
        `LogLevel ${logLevel}`,
        ...(process.platform !== 'win32' ? ['KbdInteractiveAuthentication no'] : []),
        'KexAlgorithms curve25519-sha256', 'Ciphers chacha20-poly1305@openssh.com',
        'MACs hmac-sha2-256-etm@openssh.com', 'HostKeyAlgorithms ssh-ed25519', 'PubkeyAcceptedAlgorithms ssh-ed25519',
        'GatewayPorts no', 'AllowTcpForwarding no', 'PermitListen none', 'Match Address 198.51.100.0/24',
        `    PasswordAuthentication ${unsafe ? 'yes' : 'no'}`, ''].join('\n'));
    }
    const context = (id, addr) => ({ id, user: 'fixture', host: addr, addr, laddr: '192.0.2.1', lport: 22 });
    const plan = { version: 1, scope, revision, checks: [{ id: 'release-text', kind: 'scan', threshold: 'high' },
      { id: check, kind: 'ssh-contexts', file: 'ssh.json', threshold: 'medium',
        platform: process.platform === 'win32' ? 'windows' : 'unix',
        contexts: [context('regular', '192.0.2.10'), context('exception', '198.51.100.10')] }] };
    write(evidence, 'plan.json', plan);
    const controls = write(evidence, 'control.json', { version: 1, challenge: 'challenge.json', snapshots: [
      { check, target, key: 'collector.pem', envelope: 'signed.json' },
    ] });
    const tool = fileURLToPath(new URL('../runtime/snapshot_cli.mjs', import.meta.url));
    const invoke = (...args) => spawnSync(process.execPath, [tool, ...args], { encoding: 'utf8', timeout: 25000 });
    function capture(config) {
      const prepared = invoke('prepare', artifact, planPath, scope, String(revision));
      assert.equal(prepared.status, 0, prepared.stderr);
      const request = write(evidence, 'challenge.json', prepared.stdout);
      const result = invoke('collect-ssh-contexts', request, check, target, sshd, config, planPath, signer);
      assert.equal(result.status, 0, result.stderr);
      const challenge = JSON.parse(prepared.stdout);
      const envelope = JSON.parse(result.stdout);
      const content = verifyObservation(challenge, check, 'ssh-contexts', target, envelope, collector.publicKey);
      assert.ok(!content.toString().includes('host.key'));
      assert.ok(!content.toString().includes('198.51.100.10'));
      write(evidence, 'signed.json', envelope);
      return { challenge, bundle: JSON.parse(content) };
    }
    const good = capture(configFile(false));
    assert.equal(good.bundle.contexts.length, 2);
    for (const { settings } of good.bundle.contexts) assert.match(settings, /^loglevel info$/imu);
    const passed = run('--attested', controls);
    assert.equal(passed.status, 0, passed.stderr);
    assert.equal(verifyRelease(artifact, JSON.parse(passed.stdout), scope, revision, keys.publicKey).verified, true);

    // Both substitutions are signed with the enrolled key and still fail exact plan binding.
    const [regular, exception] = good.bundle.contexts;
    for (const contexts of [[regular], [regular, { ...exception, digest: regular.digest }]]) {
      const bytes = Buffer.from(JSON.stringify({ ...good.bundle, contexts }));
      write(evidence, 'signed.json', signObservation(good.challenge, check, 'ssh-contexts', target, bytes,
        collector.privateKey));
      const incomplete = run('--attested', controls);
      assert.equal(incomplete.status, 2, incomplete.stderr);
      assert.equal(incomplete.stdout, '');
    }

    const bad = capture(configFile(true));
    assert.match(bad.bundle.contexts[0].settings, /^passwordauthentication no$/mu);
    assert.match(bad.bundle.contexts[1].settings, /^passwordauthentication yes$/mu);
    const blocked = run('--attested', controls);
    assert.equal(blocked.status, 1, blocked.stderr);
    assert.equal(blocked.stdout, '');
    const read = invoke('read-ssh-contexts', sshd, configFile(true), planPath, check);
    assert.equal(read.status, 0, read.stderr);
    const diagnosticFile = write(evidence, 'diagnostic.json', read.stdout);
    const diagnostic = spawnSync(python, ['-B', '-m', 'aidefender', 'ssh-contexts', diagnosticFile,
      '--plan', planPath, '--check', check], { encoding: 'utf8' });
    assert.equal(diagnostic.status, 1, diagnostic.stderr);
    assert.deepEqual(JSON.parse(diagnostic.stdout).findings.map(({ path, rule }) => [path, rule]),
      [['ssh-contexts/exception', 'SSH-SNAPSHOT-PASSWORD-ONLY']]);

    const quiet = capture(configFile(false, 'QUIET'));
    for (const { settings } of quiet.bundle.contexts) assert.match(settings, /^loglevel quiet$/imu);
    const loggingBlocked = run('--attested', controls);
    assert.equal(loggingBlocked.status, 1, loggingBlocked.stderr);
    assert.equal(loggingBlocked.stdout, '');
  });
