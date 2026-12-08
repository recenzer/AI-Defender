import { lstatSync, realpathSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { artifactContains } from './release_manifest.mjs';
import { writeTransaction } from './write_transaction.mjs';

const scopeName = /^[a-z0-9][a-z0-9._-]{0,95}$/u;
const digest = /^[a-f0-9]{64}$/u;

export function releaseStatePath(root, path) {
  const absolute = resolve(path);
  const database = join(realpathSync(dirname(absolute)), basename(absolute));
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const file = database + suffix;
    const entry = lstatSync(file, { throwIfNoEntry: false });
    if (artifactContains(root, file) || (entry && (!entry.isFile() || entry.nlink !== 1))) {
      throw new Error('Release state requires a separate regular file');
    }
  }
  return database;
}

// Invoke only with identities returned by manifest verification on this host.
export class ReleaseLedger {
  constructor(db) {
    this.db = db;
    db.exec(`
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS trusted_release_heads (
        scope TEXT PRIMARY KEY NOT NULL,
        revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
        digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^a-f0-9]*')
      ) STRICT, WITHOUT ROWID;
    `);
    this.get = db.prepare('SELECT revision, digest FROM trusted_release_heads WHERE scope = ?');
    this.advance = db.prepare(`INSERT INTO trusted_release_heads VALUES (?, ?, ?)
      ON CONFLICT(scope) DO UPDATE SET revision = excluded.revision, digest = excluded.digest`);
  }

  activate(identity) {
    const { scope, revision, digest: payloadDigest } = identity;
    if (typeof scope !== 'string' || !scopeName.test(scope) || !Number.isSafeInteger(revision) || revision < 1 ||
        typeof payloadDigest !== 'string' || !digest.test(payloadDigest)) throw new Error('Invalid release identity');
    return writeTransaction(this.db, () => {
      const current = this.get.get(scope);
      if (current && revision < current.revision) return 'release_rollback';
      if (current && revision === current.revision) {
        return payloadDigest === current.digest ? 'current' : 'release_revision_conflict';
      }
      this.advance.run(scope, revision, payloadDigest);
      return 'activated';
    });
  }

  isCurrent({ scope, revision, digest: payloadDigest }) {
    const current = this.get.get(scope);
    return current?.revision === revision && current.digest === payloadDigest;
  }
}

export function isAcceptedRelease(status) { return status === 'activated' || status === 'current'; }
