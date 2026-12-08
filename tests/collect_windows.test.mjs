import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { collectWindowsSnapshot, signWindowsSnapshot } from '../runtime/collect_windows.mjs';
import { createChallenge, verifyObservation } from '../runtime/snapshot_attestation.mjs';

const snapshot = {
  firewall: { policy_store: 'ActiveStore', profiles: ['Domain', 'Private', 'Public'].map((Name) =>
    ({ Name, Enabled: true, DefaultInboundAction: 'Block' })) },
  defender: { AMRunningMode: 'Normal', AMServiceEnabled: true, AntivirusEnabled: true, RealTimeProtectionEnabled: true },
};
const bytes = (value) => Buffer.from(JSON.stringify(value), 'utf8');
const local = (value) => () => bytes(value);
const keys = generateKeyPairSync('ed25519');
const request = {
  context: createChallenge('release.win', 17, '1'.repeat(64), '2'.repeat(64), 1000),
  check: 'windows-at-release', target: 'fixture-win', key: keys.privateKey,
};

test('Windows collection returns normalized status and rejects malformed or excessive input', () => {
  assert.deepEqual(collectWindowsSnapshot(local(snapshot)), snapshot);
  const impossible = structuredClone(snapshot);
  impossible.firewall.profiles[1].Name = 'Domain';
  const wrongType = structuredClone(snapshot);
  wrongType.defender.RealTimeProtectionEnabled = 'False';
  for (const acquire of [() => Buffer.from([255]), () => Buffer.alloc(17 * 1024),
    local(impossible), local(wrongType), local({ ...snapshot, ComputerID: 'synthetic-only' }),
    local({ firewall: null, defender: null })]) assert.throws(() => collectWindowsSnapshot(acquire));
});

test('one missing provider is available for diagnostics but cannot produce an observation', () => {
  const partial = { ...snapshot, defender: null };
  assert.deepEqual(collectWindowsSnapshot(local(partial)), partial);
  const now = () => 1001;
  assert.throws(() => signWindowsSnapshot(request, { acquire: local(partial), now }));
  assert.throws(() => signWindowsSnapshot(request, { acquire: () => { throw new Error('fixture unavailable'); }, now }));
});

test('the collector signs explicit unsafe state and uses the beginning of collection as its timestamp', () => {
  const observed = structuredClone(snapshot);
  observed.firewall.profiles[0].Enabled = false;
  observed.firewall.profiles[2].DefaultInboundAction = null;
  const times = [1001, 1008];
  const envelope = signWindowsSnapshot(request, { acquire: local(observed), now: () => times.shift() });
  assert.equal(envelope.observed, 1001);
  const verify = (target) => verifyObservation(request.context, request.check, 'windows', target, envelope,
    keys.publicKey, 1009);
  assert.deepEqual(verify(request.target), bytes(observed));
  assert.throws(() => verify('other-win'));
});

test('stale or invalid requests fail before acquisition, and collection cannot renew a challenge', () => {
  const notCalled = () => assert.fail('Unexpected provider access');
  for (const [options, start] of [[request, 999], [request, 1300], [{ ...request, target: '../host' }, 1001],
    [{ ...request, key: keys.publicKey }, 1001]]) {
    assert.throws(() => signWindowsSnapshot(options, { acquire: notCalled, now: () => start }),
      /Invalid Windows observation request/u);
  }
  for (const stop of [1000, 1300]) {
    const ticks = [1299, stop];
    assert.throws(() => signWindowsSnapshot(request, { acquire: local(snapshot), now: () => ticks.shift() }),
      /expired/u);
  }
});
