// Defensive continuity fixture. No network, real sites, or real user data.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';

const context = 'defender-continuity:sample-shop:v1';
const actions = new Set(['read-status', 'read-public-instructions']);
const states = new Set(['maintenance', 'read-only']);
const response = Object.freeze({ status: 'unverified', actions: [] });
const keys = generateKeyPairSync('ed25519');

function manifest(fields) {
  const contents = Buffer.from(JSON.stringify({ context, ...fields }));
  return { contents, signature: sign(null, contents, keys.privateKey) };
}

function check(packet, now, checkpoint) {
  if (!packet || !Buffer.isBuffer(packet.contents) || !Buffer.isBuffer(packet.signature)) return;
  if (packet.contents.length > 1024) return;
  if (!verify(null, packet.contents, keys.publicKey, packet.signature)) return;
  let data;
  try {
    data = JSON.parse(packet.contents.toString('utf8'));
  } catch {
    return;
  }
  if (!data || data.context !== context || !states.has(data.status)) return;
  if (!Number.isSafeInteger(data.version) || data.version < 1) return;
  if (!Number.isSafeInteger(data.expires) || now >= data.expires) return;
  if (!Array.isArray(data.actions) || !data.actions.every((action) => actions.has(action))) return;
  const hash = createHash('sha256').update(packet.contents).digest('hex');
  if (checkpoint && (data.version < checkpoint.version ||
      (data.version === checkpoint.version && hash !== checkpoint.hash))) return;
  return { data, hash };
}

function safeView(packets, now, checkpoint) {
  const valid = packets.flatMap((packet) => {
    const candidate = check(packet, now, checkpoint);
    return candidate ? [candidate] : [];
  });
  const latest = Math.max(...valid.map(({ data }) => data.version));
  const newest = valid.filter(({ data }) => data.version === latest);
  if (!newest.length || new Set(newest.map(({ hash }) => hash)).size !== 1) return response;
  const { status, actions } = newest[0].data;
  return { status, actions };
}

function ordinaryFallback(primary, fallback) {
  return primary?.code === 200 ? primary.status : fallback?.status ?? response.status;
}

const now = 100;
const readOnly = manifest({ version: 3, expires: 200, status: 'read-only', actions: [...actions] });
const maintenance = manifest({ version: 2, expires: 200, status: 'maintenance', actions: [] });
const approved = check(readOnly, now);
const pinned = { version: approved.data.version, hash: approved.hash };
const forged = { ...readOnly, contents: Buffer.from('{"status":"normal"}') };
const old = manifest({ version: 2, expires: 100, status: 'maintenance', actions: [] });
const conflict = manifest({ version: 3, expires: 200, status: 'maintenance', actions: [] });
const invalidAction = manifest({ version: 4, expires: 200, status: 'read-only', actions: ['write'] });
const falseHealthy = { code: 200, status: 'normal' };

const fixtures = [
  ['ordinary outage, prepublished copy accessible', null, [readOnly], pinned, 'read-only'],
  ['primary claims healthy, prepublished copy accessible', falseHealthy, [readOnly], pinned, 'read-only'],
  ['one mirror returns altered copy, the other stays honest', falseHealthy, [forged, readOnly], pinned, 'read-only'],
  ['only altered copy remains', falseHealthy, [forged], pinned, 'unverified'],
  ['mirror returns an older signed release', falseHealthy, [maintenance], pinned, 'unverified'],
  ['only expired signed release remains', falseHealthy, [old], undefined, 'unverified'],
  ['two signed releases conflict at the same version', falseHealthy, [readOnly, conflict], undefined, 'unverified'],
  ['signed document asks for a write action', falseHealthy, [invalidAction], pinned, 'unverified'],
  ['every publication channel is unreachable', falseHealthy, [], pinned, 'unverified'],
  ['new viewer sees only older but unexpired signed release', falseHealthy, [maintenance], undefined, 'maintenance'],
];

let verified = 0;
let baselineFalseHealthy = 0;
for (const [label, primary, packets, checkpoint, expected] of fixtures) {
  const baseline = ordinaryFallback(primary, { status: 'read-only' });
  if (baseline === 'normal') baselineFalseHealthy++;
  const view = safeView(packets, now, checkpoint);
  assert.equal(view.status, expected, label);
  assert(view.actions.every((action) => actions.has(action)), label);
  if (view.status === 'read-only') verified++;
  console.log(`${label}: ${baseline} -> ${view.status}`);
}
assert.equal(verified, 3);
assert.equal(baselineFalseHealthy, fixtures.length - 1);
console.log(`Checked ${fixtures.length} cases; verified read-only continuity in ${verified}.`);
