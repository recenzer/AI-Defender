// Local restricted HTTP entry point. No endpoint issues tickets or sends a message.
import { createServer } from 'node:http';
import { once } from 'node:events';
import { NotificationHost } from './outbox.mjs';
import { isAcceptedRelease } from './release_ledger.mjs';
import { loadVerifiedReleaseModule } from './release_manifest.mjs';
import { verifyTicket } from './operation_ticket.mjs';
import { TicketStore, unixSeconds } from './ticket_store.mjs';

export class NotificationGateway {
  constructor({ databasePath, root, modulePath, envelope, release, issuer, now = unixSeconds }) {
    if (issuer?.type !== 'public' || issuer.asymmetricKeyType !== 'ed25519' ||
        release?.key?.type !== 'public' || release.key.asymmetricKeyType !== 'ed25519' ||
        issuer.export({ format: 'der', type: 'spki' }).equals(release.key.export({ format: 'der', type: 'spki' }))) {
      throw new Error('Distinct trust keys required');
    }
    this.root = root;
    this.modulePath = modulePath;
    this.envelope = Object.freeze({ ...envelope });
    this.release = Object.freeze({ ...release });
    this.issuer = issuer;
    this.now = now;
    const initial = loadVerifiedReleaseModule(this.root, this.envelope, this.release, this.modulePath);
    if (!initial) throw new Error('Configured release rejected');
    this.identity = initial.identity;
    this.host = new NotificationHost(databasePath);
    try {
      this.tickets = new TicketStore(this.host.db);
      const status = this.host.ledger.activate(this.identity);
      if (!isAcceptedRelease(status)) throw new Error('Configured release rejected');
    } catch (error) {
      this.host.close();
      throw error;
    }
  }

  async submit(ticket, proof) {
    try {
      const start = this.now();
      const claims = verifyTicket(ticket, proof, this.issuer, this.release, start);
      if (!claims) return 'unauthorized';
      const accepted = this.tickets.claim(claims, start, () =>
        this.host.ledger.isCurrent(this.identity) ? null : 'release_rollback');
      if (accepted !== 'accepted') return accepted;
      const principal = { tenant: claims.tenant, user: claims.user };
      return await this.host.notifyReleased(this.root, this.envelope, this.release, this.modulePath,
        principal, claims.order, 1000, () => this.tickets.blockEnqueue(claims, start, this.now()));
    } catch {
      return 'unavailable';
    }
  }

  close() {
    this.host.close();
  }
}

const response = {
  queued: [202, 'queued'], no_intent: [200, 'no_effect'], duplicate: [409, 'already_processed'],
  stale: [409, 'request_changed'], replayed: [409, 'already_processed'],
  busy: [503, 'unavailable'], deadline: [503, 'unavailable'],
  denied: [403, 'denied'], revoked: [401, 'unauthorized'], unauthorized: [401, 'unauthorized'],
  expired: [401, 'unauthorized'],
};

function send(res, status, result) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
                          'X-Content-Type-Options': 'nosniff', Connection: 'close' });
  res.end(JSON.stringify({ result }) + '\n');
}

export async function listenLocalGateway(gateway, port = 0) {
  const submittedSockets = new WeakSet();
  const server = createServer({ headersTimeout: 2500, requestTimeout: 3500, keepAliveTimeout: 1000,
                                connectionsCheckingInterval: 1000, maxHeaderSize: 4096 }, async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/notify') return send(res, 404, 'not_found');
    const header = req.headersDistinct;
    if (header['transfer-encoding'] || (header['content-length'] &&
        (header['content-length'].length !== 1 || header['content-length'][0] !== '0'))) {
      return send(res, 400, 'invalid_request');
    }
    const authorization = header.authorization;
    const proof = header['defender-proof'];
    if (authorization?.length !== 1 || proof?.length !== 1 || !authorization[0].startsWith('Bearer ')) {
      return send(res, 401, 'unauthorized');
    }
    // A buffered second request can arrive before the first response closes the socket.
    if (submittedSockets.has(req.socket)) return send(res, 503, 'unavailable');
    submittedSockets.add(req.socket);
    const status = await gateway.submit(authorization[0].slice(7), proof[0]);
    return send(res, ...(Object.hasOwn(response, status) ? response[status] : [503, 'unavailable']));
  });
  server.on('checkContinue', (_req, res) => send(res, 400, 'invalid_request'));
  server.maxConnections = 32;
  server.setTimeout(5000, (socket) => socket.destroy());
  server.listen({ host: '127.0.0.1', port, exclusive: true });
  await once(server, 'listening');
  return server;
}
