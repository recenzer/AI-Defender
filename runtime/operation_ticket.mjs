// Application-specific signed tickets for one local notification action.
import { createPublicKey, sign, verify } from 'node:crypto';

const domain = 'aidefender.notify-ticket.v1';
const proofDomain = 'aidefender.notify-proof.v1\0POST\0/notify\0';
const identifier = /^[A-Za-z0-9][A-Za-z0-9@._-]{0,95}$/u;
const maxAge = 60;

function fromBase64url(value, limit) {
  if (typeof value !== 'string' || value.length > Math.ceil(limit * 4 / 3)) return null;
  const raw = Buffer.from(value, 'base64url');
  return raw.length <= limit && raw.toString('base64url') === value ? raw : null;
}

function publicBytes(key) {
  if (key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw new Error('Public Ed25519 key required');
  return key.export({ type: 'spki', format: 'der' });
}

function id(value) {
  return typeof value === 'string' && identifier.test(value);
}

function positive(value, ceiling = Number.MAX_SAFE_INTEGER) {
  return Number.isSafeInteger(value) && value >= 1 && value <= ceiling;
}

function valid(claims) {
  return id(claims.scope) && positive(claims.revision) && id(claims.tenant) && id(claims.user) &&
    positive(claims.order, 0x7fff_ffff) && fromBase64url(claims.nonce, 16)?.length === 16 &&
    positive(claims.issued) && positive(claims.expires) && claims.expires > claims.issued &&
    claims.expires - claims.issued <= maxAge;
}

export function issueTicket(claims, issuer, presenterPublicKey) {
  if (!claims || !valid(claims) || issuer?.type !== 'private' || issuer.asymmetricKeyType !== 'ed25519') {
    throw new Error('Invalid ticket claims or key');
  }
  const value = Buffer.from(JSON.stringify([
    domain, claims.scope, claims.revision, claims.tenant, claims.user, claims.order,
    claims.nonce, claims.issued, claims.expires, publicBytes(presenterPublicKey).toString('base64url'),
  ]));
  return `${value.toString('base64url')}.${sign(null, value, issuer).toString('base64url')}`;
}

export function signPresentation(ticket, presenter) {
  if (typeof ticket !== 'string' || ticket.length > 1500 || presenter?.type !== 'private' ||
      presenter.asymmetricKeyType !== 'ed25519') throw new Error('Invalid presentation');
  return sign(null, Buffer.from(proofDomain + ticket), presenter).toString('base64url');
}

export function verifyIssuedTicket(ticket, issuer, release) {
  if (typeof ticket !== 'string' || ticket.length > 1500 ||
      issuer?.type !== 'public' || issuer.asymmetricKeyType !== 'ed25519' || !release) return null;
  const pieces = ticket.split('.');
  if (pieces.length !== 2) return null;
  const raw = fromBase64url(pieces[0], 1024);
  const signature = fromBase64url(pieces[1], 64);
  if (!raw || signature?.length !== 64 || !verify(null, raw, issuer, signature)) return null;

  try {
    const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    if (!Array.isArray(data) || data.length !== 10 || data[0] !== domain ||
        JSON.stringify(data) !== raw.toString('utf8')) return null;
    const [, scope, revision, tenant, user, order, nonce, issued, expires, holder] = data;
    const claims = { scope, revision, tenant, user, order, nonce, issued, expires };
    if (!valid(claims) || scope !== release.scope || revision !== release.revision) return null;
    const der = fromBase64url(holder, 44);
    if (der?.length !== 44) return null;
    const presenter = createPublicKey({ key: der, type: 'spki', format: 'der' });
    if (!publicBytes(presenter).equals(der)) return null;
    return { claims, presenter };
  } catch {
    return null;
  }
}

export function verifyTicket(ticket, proof, issuer, release, now) {
  const presentation = fromBase64url(proof, 64);
  if (presentation?.length !== 64 || !positive(now)) return null;
  const issued = verifyIssuedTicket(ticket, issuer, release);
  if (!issued || now < issued.claims.issued || now >= issued.claims.expires ||
      !verify(null, Buffer.from(proofDomain + ticket), issued.presenter, presentation)) return null;
  return issued.claims;
}
