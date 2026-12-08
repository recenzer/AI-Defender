// Local defensive experiment. All actions and effects are synthetic.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const fields = ['id', 'tenant', 'kind', 'resource', 'destination', 'count'];
const kinds = ['export', 'delete', 'transfer'];
const domain = 'ai-defender:lab:v1';
const identities = ['first', 'second', 'third'];

function normalized(action) {
  if (!action || Object.keys(action).length !== fields.length) return null;
  for (const field of fields.slice(0, -1)) {
    if (typeof action[field] !== 'string' || !action[field]) return null;
  }
  if (!Number.isSafeInteger(action.count) || action.count < 1) return null;
  if (!kinds.includes(action.kind)) return null;
  return Buffer.from(JSON.stringify([domain, ...fields.map((field) => action[field])]));
}

// Alternative implementations of the same rule, using a trusted fixture receipt.
// They intentionally share the receipt source so the experiment can test that risk.
const rules = [
  (request, receipt) =>
    request.id === receipt.id && request.tenant === receipt.tenant &&
    request.kind === receipt.kind && request.resource === receipt.resource &&
    request.destination === receipt.destination && request.count === receipt.count,
  (request, receipt) => fields.every((field) => Object.is(request[field], receipt[field])),
  (request, receipt) => normalized(request).equals(normalized(receipt)),
];

function makeVoters() {
  return identities.map((id, index) => ({
    id,
    rule: rules[index],
    ...generateKeyPairSync('ed25519'),
  }));
}

function ballot(voter, action) {
  return { id: voter.id, signature: sign(null, normalized(action), voter.privateKey) };
}

function votesFor(voters, action, trustedReceipt, altered = new Map()) {
  return voters.flatMap((voter) => {
    const simulated = altered.get(voter.id);
    if (simulated === 'silent') return [];
    if (simulated === 'always_accept' || voter.rule(action, trustedReceipt)) {
      return [ballot(voter, action)];
    }
    return [];
  });
}

class ActionGate {
  constructor(voters, location = ':memory:') {
    // The effect handler only receives public keys, never signing keys.
    this.keys = new Map(voters.map(({ id, publicKey }) => [id, publicKey]));
    this.db = new DatabaseSync(location);
    this.db.exec('CREATE TABLE IF NOT EXISTS effects (id TEXT PRIMARY KEY, receipt TEXT NOT NULL)');
    this.insert = this.db.prepare('INSERT OR IGNORE INTO effects VALUES (?, ?)');
  }

  apply(action, ballots) {
    const message = normalized(action);
    if (!message) return 'denied';
    const approvals = new Set();
    for (const { id, signature } of ballots) {
      const key = this.keys.get(id);
      if (key && Buffer.isBuffer(signature) && verify(null, message, key, signature)) {
        approvals.add(id);
      }
    }
    if (approvals.size < 2) return 'denied';
    // The uniqueness check and the simulated durable effect are one database write.
    return this.insert.run(action.id, message.toString('utf8')).changes === 1
      ? 'committed' : 'duplicate';
  }

  count() {
    return this.db.prepare('SELECT COUNT(*) AS n FROM effects').get().n;
  }
}

function verifyReopen(voters, action) {
  const directory = mkdtempSync(join(tmpdir(), 'ai-defender-quorum-'));
  const location = join(directory, 'effects.db');
  let gate;
  try {
    const approvals = votesFor(voters, action, action);
    gate = new ActionGate(voters, location);
    assert.equal(gate.apply(action, approvals), 'committed');
    gate.db.close();
    gate = null;

    gate = new ActionGate(voters, location);
    assert.equal(gate.apply(action, approvals), 'duplicate');
    assert.equal(gate.count(), 1);
  } finally {
    if (gate) gate.db.close();
    unlinkSync(location);
    rmdirSync(directory);
  }
}

function main() {
  const voters = makeVoters();
  const gate = new ActionGate(voters);
  const totals = { denied: 0, allowed: 0, replayed: 0 };
  const changed = {
    id: 'alternate-id', tenant: 'another-tenant', kind: 'delete',
    resource: 'another-record', destination: 'another-recipient', count: 99,
  };

  for (const kind of kinds) {
    for (const voter of voters) {
      const receipt = {
        id: `${kind}-${voter.id}`, tenant: 'demo', kind,
        resource: 'record-1', destination: 'approved-place', count: 1,
      };
      const compromised = new Map([[voter.id, 'always_accept']]);
      const authorizedVotes = votesFor(voters, receipt, receipt);
      const unauthorizedChanges = fields.map((field) => ({
        ...receipt, [field]: field === 'kind' && kind === 'delete' ? 'export' : changed[field],
      }));

      for (const variant of unauthorizedChanges) {
        const oneVote = votesFor(voters, variant, receipt, compromised);
        assert.equal(oneVote.length, 1);
        // Present one authentic but wrong vote alongside approvals for the original.
        assert.equal(gate.apply(variant, [...oneVote, ...authorizedVotes]), 'denied');
        totals.denied++;
      }

      const lone = ballot(voter, receipt);
      const impersonation = { ...lone, id: voters.find((other) => other.id !== voter.id).id };
      assert.equal(gate.apply(receipt, [lone, lone, impersonation]), 'denied');
      totals.denied++;

      const missing = new Map([[voter.id, 'silent']]);
      const remaining = votesFor(voters, receipt, receipt, missing);
      assert.equal(remaining.length, 2);
      assert.equal(gate.apply(receipt, remaining), 'committed');
      totals.allowed++;
      assert.equal(gate.apply(receipt, remaining), 'duplicate');
      totals.replayed++;
    }
  }

  assert.equal(gate.count(), 9);
  const valid = {
    id: 'test-fault-boundary', tenant: 'demo', kind: 'delete',
    resource: 'record-1', destination: 'approved-place', count: 1,
  };
  const invalid = { ...valid, resource: 'unapproved-record' };
  const twoFaults = new Map(identities.slice(0, 2).map((id) => [id, 'always_accept']));
  assert.equal(gate.apply(invalid, votesFor(voters, invalid, valid, twoFaults)), 'committed');
  const sharedWrongReceipt = { ...invalid, id: 'test-shared-source' };
  assert.equal(gate.apply(sharedWrongReceipt, votesFor(voters, sharedWrongReceipt, sharedWrongReceipt)),
    'committed');
  assert.equal(gate.count(), 11);
  gate.db.close();
  verifyReopen(voters, valid);

  console.log(`Denied cases: ${totals.denied}; authorized effects with one absent voter: ${totals.allowed}`);
  console.log(`Duplicate effects prevented: ${totals.replayed + 1} (one after reopening the database)`);
  console.log('Boundary failures reproduced: 2');
}

main();
