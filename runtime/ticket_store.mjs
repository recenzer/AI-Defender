import { verifyIssuedTicket } from './operation_ticket.mjs';
import { writeTransaction } from './write_transaction.mjs';

const maxActiveTickets = 10_000;
export const unixSeconds = () => Math.floor(Date.now() / 1000);

export class TicketStore {
  constructor(db) {
    this.db = db;
    db.exec(`
      CREATE TABLE IF NOT EXISTS ticket_clock (id INTEGER PRIMARY KEY CHECK(id = 1), floor INTEGER NOT NULL);
      INSERT OR IGNORE INTO ticket_clock VALUES (1, 0);
      CREATE TABLE IF NOT EXISTS used_tickets (
        scope TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (scope, nonce)
      );
      CREATE TABLE IF NOT EXISTS revoked_tickets (
        scope TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (scope, nonce)
      );
      CREATE INDEX IF NOT EXISTS used_ticket_expiry ON used_tickets (expires);
      CREATE INDEX IF NOT EXISTS revoked_ticket_expiry ON revoked_tickets (expires);
    `);
    this.floor = db.prepare('SELECT floor FROM ticket_clock WHERE id = 1');
    this.advance = db.prepare('UPDATE ticket_clock SET floor = ? WHERE id = 1');
    this.expireUsed = db.prepare('DELETE FROM used_tickets WHERE expires <= ?');
    this.expireRevoked = db.prepare('DELETE FROM revoked_tickets WHERE expires <= ?');
    this.count = db.prepare('SELECT count(*) AS total FROM used_tickets');
    this.countRevoked = db.prepare('SELECT count(*) AS total FROM revoked_tickets');
    this.seen = db.prepare('SELECT 1 FROM used_tickets WHERE scope = ? AND nonce = ?');
    this.seenRevoked = db.prepare('SELECT 1 FROM revoked_tickets WHERE scope = ? AND nonce = ?');
    this.use = db.prepare('INSERT INTO used_tickets VALUES (?, ?, ?)');
    // Merge repeated revocations of the same nonce without shortening the tombstone.
    this.record = db.prepare(`INSERT INTO revoked_tickets VALUES (?, ?, ?)
      ON CONFLICT (scope, nonce) DO UPDATE SET expires = max(expires, excluded.expires)`);
  }

  currentAt(now) {
    return Number.isSafeInteger(now) && now >= this.floor.get().floor;
  }

  #prune(now) {
    this.advance.run(now);
    this.expireUsed.run(now);
    this.expireRevoked.run(now);
  }

  claim(claims, now, blockClaim = () => null) {
    return writeTransaction(this.db, () => {
      const blocked = blockClaim();
      if (blocked !== null) return blocked;
      if (!this.currentAt(now)) return 'unavailable';
      this.#prune(now);
      if (this.seenRevoked.get(claims.scope, claims.nonce)) return 'revoked';
      if (this.seen.get(claims.scope, claims.nonce)) return 'replayed';
      if (this.count.get().total >= maxActiveTickets) return 'busy';
      this.use.run(claims.scope, claims.nonce, claims.expires);
      return 'accepted';
    });
  }

  revoke(claims, now) {
    return writeTransaction(this.db, () => {
      if (!this.currentAt(now)) return 'unavailable';
      this.#prune(now);
      if (this.countRevoked.get().total >= maxActiveTickets && !this.seenRevoked.get(claims.scope, claims.nonce)) {
        return 'unavailable';
      }
      this.record.run(claims.scope, claims.nonce, claims.expires);
      return 'revoked';
    });
  }

  // Called under the same BEGIN IMMEDIATE that either records the effect or blocks it.
  blockEnqueue(claims, start, current) {
    if (!this.currentAt(current) || current < start) return 'expired';
    // Preserve the clock observed at completion even if the operation has expired.
    this.#prune(current);
    if (current >= claims.expires) return 'expired';
    if (this.seenRevoked.get(claims.scope, claims.nonce)) return 'revoked';
    return null;
  }
}

export function revokeIssuedTicket(db, ticket, issuer, release, now = unixSeconds()) {
  const issued = verifyIssuedTicket(ticket, issuer, release);
  if (!issued || !Number.isSafeInteger(now) || now < issued.claims.issued || now >= issued.claims.expires) {
    return 'unauthorized';
  }
  return new TicketStore(db).revoke(issued.claims, now);
}
