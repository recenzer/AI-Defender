import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { createChallenge, signObservation, verifyObservation } from '../runtime/snapshot_attestation.mjs';

const collector = generateKeyPairSync('ed25519');
const context = createChallenge('shop.production', 12, 'a'.repeat(64), 'b'.repeat(64), 100);
const observation = Buffer.from('synthetic observation', 'utf8');
const fixture = signObservation(context, 'api-policy', 'http', 'api-one', observation, collector.privateKey, 110);
const verify = (packet = fixture, options = {}) =>
  verifyObservation(options.context ?? context, options.check ?? 'api-policy', options.kind ?? 'http',
                    options.target ?? 'api-one', packet, options.key ?? collector.publicKey, options.now ?? 115);

test('observation verifies and returns exact bytes only under the intended context', () => {
  assert.deepEqual(verify(), observation);
  for (const options of [{ target: 'api-two' }, { check: 'another-check' }, { kind: 'ssh' },
    { key: generateKeyPairSync('ed25519').publicKey }, { context: { ...context, revision: 13 } },
    { context: { ...context, artifact: 'b'.repeat(64) } }, { context: { ...context, plan: 'c'.repeat(64) } },
    { context: createChallenge(context.scope, 12, context.artifact, context.plan, 100) }]) {
    assert.throws(() => verify(fixture, options));
  }
});

test('altered bytes, altered time and invalid freshness fail closed', () => {
  assert.throws(() => verify({ ...fixture, contents: Buffer.from('different').toString('base64') }));
  assert.throws(() => verify({ ...fixture, observed: fixture.observed + 1 }));
  assert.throws(() => verify(fixture, { now: 109 }));
  assert.throws(() => verify(fixture, { now: 230 }));
  assert.throws(() => signObservation(context, 'api-policy', 'http', 'api-one',
                                      observation, collector.privateKey, 99));
  const late = signObservation(context, 'api-policy', 'http', 'api-one', observation, collector.privateKey, 390);
  assert.throws(() => verify(late, { now: 400 }));
});
