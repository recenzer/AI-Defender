// Synthetic application adapter. The caller must supply an authenticated principal.
import { DatabaseSync } from 'node:sqlite';
import { runModule } from './supervisor.mjs';
import { loadVerifiedReleaseModule } from './release_manifest.mjs';
import { isAcceptedRelease, ReleaseLedger } from './release_ledger.mjs';
import { writeTransaction } from './write_transaction.mjs';

const template = 'order-ready';

export function initializeDatabase(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS orders (
      tenant TEXT NOT NULL, id INTEGER NOT NULL, owner TEXT NOT NULL,
      version INTEGER NOT NULL, recipient TEXT NOT NULL, ready INTEGER NOT NULL,
      PRIMARY KEY (tenant, id)
    );
    CREATE TABLE IF NOT EXISTS outbox (
      tenant TEXT NOT NULL, order_id INTEGER NOT NULL, version INTEGER NOT NULL,
      template TEXT NOT NULL, recipient TEXT NOT NULL,
      PRIMARY KEY (tenant, order_id, version, template)
    );
  `);
}

export class NotificationHost {
  constructor(databasePath) {
    this.db = new DatabaseSync(databasePath);
    this.db.exec('PRAGMA busy_timeout = 1000');
    initializeDatabase(this.db);
    this.ledger = new ReleaseLedger(this.db);
    this.snapshot = this.db.prepare(`
      SELECT version, recipient FROM orders WHERE tenant = ? AND id = ? AND owner = ? AND ready = 1
    `);
    // Both the final authorization check and capture of the recipient happen on this write.
    this.enqueue = this.db.prepare(`
      INSERT INTO outbox SELECT tenant, id, version, ?, recipient FROM orders
      WHERE tenant = ? AND id = ? AND owner = ? AND ready = 1 AND version = ? AND recipient = ?
      ON CONFLICT (tenant, order_id, version, template) DO NOTHING
    `);
    this.existing = this.db.prepare(`
      SELECT 1 FROM outbox WHERE tenant = ? AND order_id = ? AND version = ? AND template = ? AND recipient = ?
    `);
  }

  async notify(bytes, principal, orderId, timeoutMs, blockEnqueue = () => null) {
    const tenant = principal?.tenant;
    const user = principal?.user;
    if (typeof tenant !== 'string' || !tenant.length || tenant.length > 128 ||
        typeof user !== 'string' || !user.length || user.length > 128 ||
        !Number.isInteger(orderId) || orderId < 1 || orderId > 0x7fff_ffff) return 'denied';
    const order = this.snapshot.get(tenant, orderId, user);
    if (!order) return 'denied';

    const reply = await runModule(bytes, orderId, timeoutMs);
    if (reply.status !== 'ok') return reply.status;
    if (!reply.notify) return 'no_intent';
    return writeTransaction(this.db, () => {
      const blocked = blockEnqueue();
      if (blocked !== null) return blocked;

      // Version changes require a fresh execution. Never use guest-provided recipient data.
      if (this.enqueue.run(template, tenant, orderId, user, order.version, order.recipient).changes === 1) {
        return 'queued';
      }
      // Check the current authorization and the recorded delivery before treating this as a retry.
      const current = this.snapshot.get(tenant, orderId, user);
      if (current?.version === order.version && current.recipient === order.recipient &&
          this.existing.get(tenant, orderId, order.version, template, order.recipient)) return 'duplicate';
      return 'stale';
    });
  }

  activateRelease(root, envelope, releasePolicy, modulePath) {
    const module = loadVerifiedReleaseModule(root, envelope, releasePolicy, modulePath);
    if (!module) return { status: 'unverified_release' };
    const status = this.ledger.activate(module.identity);
    return isAcceptedRelease(status) ? { status, ...module } : { status };
  }

  async notifyReleased(root, envelope, releasePolicy, modulePath, principal, orderId, timeoutMs,
                      blockEnqueue = () => null) {
    const accepted = this.activateRelease(root, envelope, releasePolicy, modulePath);
    if (!isAcceptedRelease(accepted.status)) return accepted.status;
    return this.notify(accepted.bytes, principal, orderId, timeoutMs, () =>
      this.ledger.isCurrent(accepted.identity) ? blockEnqueue() : 'release_rollback');
  }

  close() {
    this.db.close();
  }
}
