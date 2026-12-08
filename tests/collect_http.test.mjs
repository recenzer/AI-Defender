import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { collectHttpSnapshot, signHttpSnapshot } from '../runtime/collect_http.mjs';
import { createChallenge, verifyObservation } from '../runtime/snapshot_attestation.mjs';

const policy = { version: 1, route: 'page', status: 200, media_type: 'text/html', require_hsts: true,
  block_embedding: true, session_cookie_names: ['session'], require_cookie_fields: true };
const base = ['Content-Type', 'text/html; charset=utf-8', 'Set-Cookie', 'session=synthetic; Secure'];
const observer = (rawHeaders, code = 200) => ({ async observe() { return { status: 'ok', code, rawHeaders }; } });

test('capture keeps wire order and analyzer-relevant cookie properties while redacting values', async () => {
  const raw = ['Content-Type', 'text/html; charset=utf-8', 'X-Dropped', 'hidden-marker',
    'Strict-Transport-Security', 'malformed', 'strict-transport-security', 'max-age=123',
    'Set-Cookie', 'other=other-secret', 'Set-Cookie', 'session=old-secret; Path=/private; Domain=.inside.example; Secure; HttpOnly',
    'Set-Cookie', 'session=new-secret; Path=/private; Domain=inside.example; Secure; SameSite=None; Custom=attr-secret',
    'Set-Cookie', 'session=""; Path=/private; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    'Set-Cookie', 'session=folded-secret, other=other-secret', 'Cache-Control', 'public'];
  const projected = await collectHttpSnapshot(observer(raw), policy);
  assert.deepEqual(projected.headers, [
    raw.slice(0, 2), raw.slice(4, 6), raw.slice(6, 8),
    ['Set-Cookie', 'session=redacted; path=/scope1; domain=scope2.invalid; secure; httponly'],
    ['Set-Cookie', 'session=redacted; path=/scope1; domain=scope2.invalid; secure; samesite=none'],
    ['Set-Cookie', 'session=; path=/scope1; max-age=0; expires=redacted'],
    ['Set-Cookie', 'omitted=x, folded=y'], ['Cache-Control', 'public'],
  ]);
});

test('capture refuses incomplete or substituted response representations', async () => {
  for (const [headers, status] of [[base, 302], [base, 204], [base, 401], [base.slice(2), 200],
    [[...base, 'Content-Type', 'application/json'], 200], [base.slice(0, 2), 200],
    [base.concat(Array.from({ length: 255 }, () => ['X-Extra', 'a']).flat()), 200]]) {
    await assert.rejects(collectHttpSnapshot(observer(headers, status), policy));
  }
  await assert.rejects(collectHttpSnapshot({ observe() { assert.fail('Unexpected outbound request'); } },
    { ...policy, media_type: 'application/json' }), /Invalid/u);
});

test('signed capture is bound to the exact route policy output and keeps the start time', async () => {
  const keys = generateKeyPairSync('ed25519');
  const context = createChallenge('release.web', 17, '1'.repeat(64), '2'.repeat(64), 1000);
  const request = { context, check: 'http-at-release', target: 'fixture-web', key: keys.privateKey, policy };
  const times = [1001, 1002];
  const proof = await signHttpSnapshot({ ...request, observer: observer(base) }, () => times.shift());
  const body = verifyObservation(context, request.check, 'http', request.target, proof, keys.publicKey, 1005);
  assert.equal(proof.observed, 1001);
  assert.deepEqual(JSON.parse(body), await collectHttpSnapshot(observer(base), policy));
  assert.throws(() => verifyObservation(context, request.check, 'http', 'other-web', proof, keys.publicKey, 1005));
  await assert.rejects(signHttpSnapshot({ ...request,
    observer: { observe() { assert.fail('Unexpected outbound request'); } } }, () => 1300), /Invalid/u);
});
